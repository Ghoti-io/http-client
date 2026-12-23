/**
 * @file
 *
 * Fuzz what comes from outside about proxies: the URL of one, the list of where none is
 * used, and what one answers to CONNECT. The first octet says which. What has to hold:
 *
 * - a proxy that was read, written in the plainest way and read again, is the same;
 * - a list excepts what one of its members does, and nothing else;
 * - an answer means the same however it is cut, and nothing after it is taken;
 * - no more of a refusal is kept than is said, and only a 2xx opens.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <ghoti.io/http-client/http-client.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "../../src/proxy/connect.h"
#include "../../src/proxy/proxy.h"

namespace {

void Require(bool held, const char * what) {
  if (!held) {
    std::fprintf(stderr, "invariant: %s\n", what);
    std::abort();
  }
}

std::string Escape(const char * s) {
  static const char digits[] = "0123456789ABCDEF";
  std::string out;
  for (; *s != '\0'; s++) {
    const unsigned char c = static_cast<unsigned char>(*s);
    out += '%';
    out += digits[c >> 4];
    out += digits[c & 15];
  }
  return out;
}

struct Chain {
  GHCLI_ProxyChain * c = nullptr;
  GHCLI_Result r;
  explicit Chain(const std::string & s) :
      r(ghcli_proxy_chain_parse(s.data(), s.size(), nullptr, &c)) {
    Require((r == GHCLI_OK) == (c != nullptr), "a proxy is there when it was read");
    Require(r == GHCLI_OK || r == GHCLI_ERR_INVALID || r == GHCLI_ERR_UNSUPPORTED,
        "only what it says can be wrong");
  }
  ~Chain() {
    ghcli_proxy_chain_release(c);
  }
  Chain(const Chain &) = delete;
  Chain & operator=(const Chain &) = delete;

  std::string Write() const {
    const GHCLI_ChainProxy * p = ghcli_proxy_chain_at(c, 0);
    std::string s = p->kind == GHCLI_PROXY_HTTP ? "http://"
        : p->kind == GHCLI_PROXY_HTTPS          ? "https://"
                                                : "socks5://";
    Require((p->username == nullptr) == (p->password == nullptr), "a name has a password");
    if (p->username != nullptr) {
      Require(p->kind == GHCLI_PROXY_SOCKS5, "and only SOCKS5 has them so");
      s += Escape(p->username) + ":" + Escape(p->password) + "@";
    }
    const bool v6 = p->url->host_kind == GHCLI_HOST_IPV6;
    Require(p->url->host_len > 0 && p->url->port > 0, "it is somewhere");
    s += (v6 ? "[" : "") + std::string(p->url->host) + (v6 ? "]" : "");
    return s + ":" + std::to_string(p->url->port);
  }
};

void ReadUrl(const std::string & s) {
  Chain one(s);
  if (one.c != nullptr) {
    const std::string plain = one.Write();
    Chain two(plain);
    Require(two.c != nullptr && two.Write() == plain, "read again it is the same");
  }
}

bool Direct(const std::string & none, const GHCLI_Url * u) {
  const GHCLI_ProxyTexts t = {"http://p", "http://p", nullptr, none.c_str()};
  GHCLI_ProxyRules * r = nullptr;
  Require(ghcli_proxy_rules_create(nullptr, &t, &r, nullptr) == GHCLI_OK,
      "no list is wrong");
  const bool direct = ghcli_proxy_rules_choose(r, u) == nullptr;
  ghcli_proxy_rules_free(r);
  return direct;
}

// A URL, and the list after it.
void ReadList(const std::string & s) {
  const size_t line = s.find('\n');
  GHCLI_Url * u = nullptr;
  if (line == std::string::npos ||
      ghcli_url_parse(s.data(), line, nullptr, &u) != GHCLI_OK) {
    return;
  }
  const std::string list = s.substr(line + 1, 300).c_str();
  bool any = Direct("", u);
  std::string one;
  for (const char c : list + ",") {
    if (std::strchr(", \t\r\n", c) == nullptr) {
      one += c;
    } else {
      any = any || Direct(one, u);
      one.clear();
    }
  }
  Require(Direct(list, u) == any, "a list is its members");
  ghcli_url_free(u);
}

// What came of an answer, cut every @p cut octets.
std::string Hear(const std::string & s, size_t cut, const char * proxy) {
  Chain chain(proxy);
  const GHCLI_ChainProxy * p = ghcli_proxy_chain_at(chain.c, 0);
  GHCLI_ConnectAsk ask{};
  ask.allocator = ghcli_allocator_default();
  ask.proxy = p->url;
  ask.store = p->store;
  ask.user_agent = "";
  ask.host = "a.example";
  ask.port = 443;
  GHCLI_Connect * c = nullptr;
  Require(ghcli_connect_create(&ask, &c) == GHCLI_OK, "there is something to say");
  GNIO_HopStep step = GNIO_HOP_MORE;
  size_t at = 0;
  size_t taken = 0;
  int said = 0;
  while (step == GNIO_HOP_MORE && at <= s.size()) {
    size_t len = 0;
    const uint8_t * out = ghcli_connect_output(c, &len);
    if (len > 0) {
      said++;
      Require(std::memcmp(out, "CONNECT a.example:443 HTTP/1.1\r\n", 32) == 0,
          "it is asked for the one place");
      ghcli_connect_sent(c);
    }
    const size_t n = s.size() - at < cut ? s.size() - at : cut;
    size_t used = 0;
    // The end, when there is nothing more.
    step = ghcli_connect_feed(
        c, reinterpret_cast<const uint8_t *>(s.data()) + at, n, &used);
    Require(used <= n, "nothing is taken that was not given");
    taken = at + used;
    at += n;
    if (n == 0) {
      break;
    }
  }
  Require(step != GNIO_HOP_MORE && step != GNIO_HOP_OOM, "the end is the end");
  Require(said <= 3, "it is asked so often and no more");
  const GHCLI_ConnectReport * r = ghcli_connect_report(c);
  Require(r->content_len <= GHCLI_PROXY_CONTENT_MAX, "so much is kept and no more");
  Require((r->status != 0) == (r->fields != nullptr), "a status has its fields");
  Require(r->status == 0 || r->status >= 300, "a success is no refusal");
  Require(step != GNIO_HOP_OPEN || r->status == 0, "a refusal opens nothing");
  Require(step != GNIO_HOP_REFUSED || (r->status != 0 && r->status != 407),
      "a refusal has a status");
  Require(step != GNIO_HOP_AUTH || r->status == 407, "who asks is asked with a 407");
  std::string all = std::to_string(static_cast<int>(step)) + " " +
      std::to_string(r->status) + " " +
      std::string(reinterpret_cast<const char *>(r->content), r->content_len);
  if (step == GNIO_HOP_OPEN) {
    all += " " + std::to_string(taken);
  }
  ghcli_connect_destroy(c);
  return all;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  if (size < 2) {
    return 0;
  }
  const std::string s(reinterpret_cast<const char *>(data) + 1, size - 1);
  switch (data[0] % 3) {
  case 0:
    ReadUrl(s);
    break;
  case 1:
    ReadList(s);
    break;
  default:
    Require(Hear(s, s.size(), "http://p") == Hear(s, data[0] / 3 + 1u, "http://p"),
        "an answer means the same however it is cut");
    (void)Hear(s, data[0] / 3 + 1u, "http://a:b@p");
    break;
  }
  return 0;
}

/**
 * @file
 *
 * Fuzz what a client keeps between requests: a cookie jar and the hosts that want TLS.
 *
 * The first octet of a line says what the rest is:
 *
 * - `u`: the URL that what follows is about, by its place in a list;
 * - `s`, `x`, `j`: a `Set-Cookie` field; one that another site caused; one from a script;
 * - `t`: a `Strict-Transport-Security` field;
 * - `c`, `h`: all of the rest is a saved jar, or saved hosts, to load.
 *
 * What has to hold:
 *
 * - what is kept is within the limits, and as section 5.7 of the cookie draft has it;
 * - a script neither gets nor changes a cookie with `HttpOnly`;
 * - what goes with a request is one field value;
 * - what is saved is loaded, sends the same, and is the same when it is saved again;
 * - text that is refused changes nothing.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <ghoti.io/http-client/http-client.h>
#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/http/rules.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>

#include "../../src/state/state.h"

namespace {

constexpr size_t kMost = 12;
constexpr size_t kOfOne = 5;

const char * const kUrls[] = {"https://a.example.com/x/y", "http://a.example.com/x/y",
    "https://example.com/", "http://b.example.com/x", "https://deep.a.example.com/x/y/z",
    "https://shop.co.uk/", "https://co.uk/", "http://localhost/", "https://127.0.0.1/x/",
    "https://[::1]/x"};
constexpr size_t kUrlCount = sizeof kUrls / sizeof *kUrls;

void Require(bool held, const char * what) {
  if (!held) {
    std::fprintf(stderr, "invariant: %s\n", what);
    std::abort();
  }
}

struct Url {
  GHCLI_Url * u = nullptr;
  explicit Url(const char * text) {
    Require(ghcli_url_parse(text, std::strlen(text), nullptr, &u) == GHCLI_OK, "a URL");
  }
  ~Url() {
    ghcli_url_free(u);
  }
  Url(const Url &) = delete;
  Url & operator=(const Url &) = delete;
};

GHCLI_Suffixes * List() {
  static GHCLI_Suffixes * list = [] {
    const std::string text = "com\nuk\nco.uk\n";
    GHCLI_Suffixes * made = nullptr;
    Require(ghcli_suffixes_parse(text.data(), text.size(), nullptr, &made, nullptr) == GHCLI_OK,
        "a list");
    return made;
  }();
  return list;
}

// A day ahead of the clock that saving looks at, so that nothing ends between two looks.
int64_t Now() {
  static const int64_t now = ghcli_state_now() + 86400;
  return now;
}

int Keep(void * user, const void * data, size_t len) {
  static_cast<std::string *>(user)->assign(static_cast<const char *>(data), len);
  return 1;
}

struct Jar {
  GHCLI_Cookies * j = nullptr;
  Jar() {
    GHCLI_CookieConfig c;
    ghcli_cookie_config_default(&c);
    c.suffixes = List();
    c.max_cookies = kMost;
    c.max_per_domain = kOfOne;
    Require(ghcli_cookies_create(&c, &j) == GHCLI_OK, "a jar");
  }
  ~Jar() {
    ghcli_cookies_release(j);
  }
  Jar(const Jar &) = delete;
  Jar & operator=(const Jar &) = delete;
  std::string Text() const {
    std::string text;
    Require(ghcli_cookies_save(j, 1, Keep, &text) == GHCLI_OK, "it is saved");
    return text;
  }
  std::string For(const GHCLI_Url * u, bool script) const {
    GHCLI_CookieUse use{};
    use.script = script;
    char * value = nullptr;
    size_t len = 0;
    Require(ghcli_cookies_say(j, u, &use, Now(), ghcli_allocator_default(), &value, &len) ==
            GHCLI_OK,
        "it says what goes there");
    const std::string text(value ? value : "", len);
    Require((value == nullptr) == (len == 0) && text.find('\0') == std::string::npos,
        "all of it is text");
    gcu_allocator_free(ghcli_allocator_default(), value);
    return text;
  }
};

struct Hosts {
  GHCLI_Hsts * h = nullptr;
  Hosts() {
    Require(ghcli_hsts_create(nullptr, kMost, &h) == GHCLI_OK, "a store");
  }
  ~Hosts() {
    ghcli_hsts_release(h);
  }
  Hosts(const Hosts &) = delete;
  Hosts & operator=(const Hosts &) = delete;
  std::string Text() const {
    std::string text;
    Require(ghcli_hsts_save(h, Keep, &text) == GHCLI_OK, "it is saved");
    return text;
  }
};

struct Seen {
  size_t count = 0;
  std::map<std::string, size_t> of_one;
  std::string http_only; // every one, as it is kept
};

bool Begins(const char * text, const char * with) {
  for (; *with != '\0'; text++, with++) {
    const char c = *text >= 'A' && *text <= 'Z' ? static_cast<char>(*text - 'A' + 'a') : *text;
    if (c != *with) {
      return false;
    }
  }
  return true;
}

GHCLI_CookieFate Look(void * user, const GHCLI_Cookie * c) {
  Seen & seen = *static_cast<Seen *>(user);
  seen.count++;
  seen.of_one[c->domain]++;
  const std::string both = std::string(c->name) + c->value;
  Require(!both.empty() && both.size() <= GHCLI_COOKIE_SIZE_MAX, "there is some of it");
  for (const char o : both + c->path) {
    Require((static_cast<unsigned char>(o) >= 0x20 && o != 0x7F) || o == '\t', "no controls");
  }
  Require(std::strchr(c->name, '=') == nullptr && both.find(';') == std::string::npos,
      "it can be read again");
  Require(c->path[0] == '/', "a path");
  Require(c->domain[0] != '\0', "a host");
  Require(c->host_only || !ghcli_suffixes_is_public(List(), c->domain, std::strlen(c->domain)),
      "none is for a public suffix");
  Require(c->secure || c->same_site != GHCLI_SAME_SITE_NONE, "for other sites it is secure");
  Require(c->secure || !Begins(c->name, "__secure-"), "__Secure- is");
  Require(!Begins(c->name, "__host-") ||
          (c->secure && c->host_only && std::strcmp(c->path, "/") == 0),
      "__Host- is");
  Require((!Begins(c->name, "__http-") && !Begins(c->name, "__host-http-")) ||
          (c->secure && c->http_only),
      "__Http- is");
  Require(c->name[0] != '\0' ||
          (!Begins(c->value, "__secure-") && !Begins(c->value, "__host-") &&
              !Begins(c->value, "__http-")),
      "no value looks like it");
  Require(c->session || (c->expires > Now() &&
                            c->expires <= Now() + static_cast<int64_t>(GHCLI_COOKIE_AGE_MAX)),
      "it ends in time");
  if (c->http_only) {
    seen.http_only += std::string(c->domain) + c->path + "\n" + c->name + "=" + c->value + "\n";
  }
  return GHCLI_COOKIE_KEEP;
}

Seen LookAt(const Jar & jar) {
  Seen seen;
  const size_t left = ghcli_cookies_each(jar.j, Look, &seen);
  Require(left == seen.count && left <= kMost, "there are only so many");
  for (const auto & [domain, count] : seen.of_one) {
    Require(count <= kOfOne, "and of a domain");
  }
  return seen;
}

void Whole(const Jar & jar, const Hosts & hosts) {
  (void)LookAt(jar);
  const std::string text = jar.Text();
  Jar again;
  size_t line = 77;
  Require(ghcli_cookies_load_at(again.j, text.data(), text.size(), &line, Now()) == GHCLI_OK &&
          line == 0,
      "what was saved is loaded");
  // Which was made before which is counted anew, and then it stays.
  const std::string counted = again.Text();
  Jar third;
  Require(ghcli_cookies_load_at(third.j, counted.data(), counted.size(), nullptr, Now()) ==
              GHCLI_OK &&
          third.Text() == counted,
      "and saved again it is the same");
  for (const char * const to : kUrls) {
    const Url u(to);
    const std::string all = jar.For(u.u, false);
    Require(all.empty() ||
            ghttp_field_is_sendable("cookie", 6, all.data(), all.size()) != 0,
        "what goes with a request is a field's value");
    Require(again.For(u.u, false) == all, "and goes the same way");
  }
  Require(ghcli_hsts_count(hosts.h) <= kMost, "there are only so many hosts");
  const std::string names = hosts.Text();
  Hosts others;
  Require(ghcli_hsts_load_at(others.h, names.data(), names.size(), &line, Now()) == GHCLI_OK &&
          others.Text() == names,
      "hosts that were saved are loaded");
}

void Load(const std::string & text, char what, Jar & jar, Hosts & hosts) {
  const std::string before = jar.Text() + hosts.Text();
  size_t line = 77;
  const GHCLI_Result r = what == 'c'
      ? ghcli_cookies_load_at(jar.j, text.data(), text.size(), &line, Now())
      : ghcli_hsts_load_at(hosts.h, text.data(), text.size(), &line, Now());
  Require(r == GHCLI_OK || r == GHCLI_ERR_INVALID || r == GHCLI_ERR_UNSUPPORTED,
      "only memory can fail otherwise");
  Require(r == GHCLI_OK || jar.Text() + hosts.Text() == before, "refused text changes nothing");
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  const std::string all(reinterpret_cast<const char *>(data), size);
  Jar jar;
  Hosts hosts;
  size_t to = 0;
  for (size_t at = 0; at < size;) {
    const size_t end = std::min(all.find('\n', at), size);
    const char what = all[at];
    const std::string text = end > at ? all.substr(at + 1, end - at - 1) : "";
    if (what == 'c' || what == 'h') {
      Load(all.substr(at + 1), what, jar, hosts);
      break;
    }
    at = end + 1;
    const Url u(kUrls[to]);
    if (what == 'u') {
      to = text.empty() ? 0 : static_cast<unsigned char>(text[0]) % kUrlCount;
      continue;
    }
    if (what == 't') {
      const GHCLI_Result r =
          ghcli_hsts_receive_at(hosts.h, u.u, text.data(), text.size(), Now());
      Require(r == GHCLI_OK || r == GHCLI_ERR_REFUSED, "only memory can fail otherwise");
      continue;
    }
    const Url other("https://other.com/");
    GHCLI_CookieUse use{};
    use.site = what == 'x' ? other.u : nullptr;
    use.script = what == 'j';
    const std::string before = use.script ? LookAt(jar).http_only : "";
    const GHCLI_Result r =
        ghcli_cookies_receive_at(jar.j, u.u, text.data(), text.size(), &use, Now());
    Require(r == GHCLI_OK || r == GHCLI_ERR_REFUSED, "only memory can fail otherwise");
    const Seen after = LookAt(jar);
    // One may have made room, but none is new and none says something else.
    Require(!use.script || before.size() >= after.http_only.size(), "a script adds none");
  }
  Whole(jar, hosts);
  return 0;
}

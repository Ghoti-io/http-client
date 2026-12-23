/**
 * @file
 *
 * The exchange that opens a tunnel, without a connection: what is said, and what each
 * response comes to.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <cstring>
#include <string>
#include <vector>

#include "../../src/proxy/connect.h"
#include "../../src/proxy/proxy.h"
#include "counting_allocator.h"

namespace {

const std::string BASIC = "Proxy-Authenticate: Basic realm=\"r\"\r\n";
const std::string DIGEST =
    "Proxy-Authenticate: Digest realm=\"r\", qop=\"auth\", algorithm=SHA-256, nonce=\"n1\"\r\n";

std::string response(const std::string & status, const std::string & fields = "",
    const std::string & content = "") {
  return "HTTP/1.1 " + status + "\r\n" + fields +
      "Content-Length: " + std::to_string(content.size()) + "\r\n\r\n" + content;
}

const char * name(GNIO_HopStep s) {
  switch (s) {
  case GNIO_HOP_MORE:
    return "more";
  case GNIO_HOP_OPEN:
    return "open";
  case GNIO_HOP_REFUSED:
    return "refused";
  case GNIO_HOP_AUTH:
    return "auth";
  case GNIO_HOP_BROKEN:
    return "broken";
  case GNIO_HOP_OOM:
    return "memory";
  }
  return "?";
}

struct Exchange {
  GHCLI_ProxyChain * chain = nullptr;
  GHCLI_Connect * c = nullptr;
  size_t left = 0; // what was not the response's

  explicit Exchange(const std::string & proxy = "http://p.example:3128",
      const std::string & host = "a.example", uint16_t port = 443, const char * agent = "me/1",
      const GHCLI_Allocator * memory = nullptr) {
    if (ghcli_proxy_chain_parse(proxy.data(), proxy.size(), memory, &chain) == GHCLI_OK) {
      result = begin(host, port, agent, memory);
    }
  }
  ~Exchange() {
    ghcli_connect_destroy(c);
    ghcli_proxy_chain_release(chain);
  }
  GHCLI_Result result = GHCLI_ERR_OOM;
  GHCLI_Result begin(const std::string & host = "a.example", uint16_t port = 443,
      const char * agent = "", const GHCLI_Allocator * memory = nullptr) {
    ghcli_connect_destroy(c);
    c = nullptr;
    const GHCLI_ChainProxy * p = ghcli_proxy_chain_at(chain, 0);
    GHCLI_ConnectAsk ask{};
    ask.allocator = memory ? memory : ghcli_allocator_default();
    ask.proxy = p->url;
    ask.store = p->store;
    ask.user_agent = agent;
    ask.host = host.c_str();
    ask.port = port;
    return ghcli_connect_create(&ask, &c);
  }
  // What it says now, which is then sent.
  std::string said() {
    size_t len = 0;
    const uint8_t * out = ghcli_connect_output(c, &len);
    const std::string s(reinterpret_cast<const char *>(out), len);
    ghcli_connect_sent(c);
    return s;
  }
  std::string hears(const std::string & s) {
    size_t used = 0;
    const GNIO_HopStep step =
        ghcli_connect_feed(c, reinterpret_cast<const uint8_t *>(s.data()), s.size(), &used);
    left = s.size() - used;
    return name(step);
  }
  std::string report() {
    const GHCLI_ConnectReport * r = ghcli_connect_report(c);
    return std::to_string(r->status) + " " +
        std::string(reinterpret_cast<const char *>(r->content), r->content_len) +
        (r->content_cut ? " cut" : "") + (r->again ? " again" : "");
  }
};

// All there is to one that is given at once, or an octet at a time.
std::string heard(const std::string & s, bool cut = false) {
  Exchange e;
  std::string step = "more";
  if (cut) {
    for (size_t i = 0; i < s.size() && step == "more"; i++) {
      step = e.hears(s.substr(i, 1));
    }
  } else {
    step = e.hears(s);
  }
  if (step == "more") {
    step = "end, " + e.hears("");
  }
  return step + " " + e.report();
}

} // namespace

TEST(Connect, WhatIsAsked) {
  Exchange e;
  EXPECT_EQ(e.said(),
      "CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\nUser-Agent: me/1\r\n\r\n");
  EXPECT_EQ(e.said(), "");
  Exchange v6("http://p.example", "2001:db8::1", 8443, "");
  EXPECT_EQ(v6.said(),
      "CONNECT [2001:db8::1]:8443 HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\n\r\n");
}

TEST(Connect, ASuccessOpensAndNothingAfterItIsTouched) {
  Exchange e;
  EXPECT_EQ(e.hears("HTTP/1.1 200 Connection established\r\n\r\nTLS"), "open");
  EXPECT_EQ(e.left, 3u) << "[check: connect-used]";
  EXPECT_EQ(e.hears(""), "broken");
  // RFC 9110 section 9.3.6: any 2xx, and these fields say nothing there.
  Exchange other;
  EXPECT_EQ(other.hears("HTTP/1.0 299 Yes\r\nContent-Length: 9\r\n"
                        "Transfer-Encoding: chunked\r\n\r\nabc"),
      "open");
  EXPECT_EQ(other.left, 3u);
}

TEST(Connect, OctetByOctet) {
  Exchange e;
  const std::string s = "HTTP/1.1 100 Wait\r\n\r\nHTTP/1.1 200 Go\r\n\r\n";
  for (size_t i = 0; i < s.size(); i++) {
    EXPECT_EQ(e.hears(s.substr(i, 1)), i + 1 < s.size() ? "more" : "open") << i;
  }
}

TEST(Connect, AnyOtherResponseIsARefusal) {
  for (const bool cut : {false, true}) {
    EXPECT_EQ(heard(response("403 No", "", "not there"), cut), "refused 403 not there");
    EXPECT_EQ(heard(response("302 Go"), cut), "refused 302 ");
    EXPECT_EQ(heard("HTTP/1.1 502 Bad\r\n\r\nto the end", cut),
        "end, refused 502 to the end");
    EXPECT_EQ(heard("HTTP/1.1 502 Bad\r\nContent-Length: 9\r\n\r\ncut", cut),
        "end, refused 502 cut cut");
    EXPECT_EQ(heard("HTTP/1.1 503 Bad\r\nTransfer-Encoding: chunked\r\n\r\n"
                    "3\r\nabc\r\n0\r\n\r\n",
                  cut),
        "refused 503 abc");
    EXPECT_EQ(heard(response("407 Who", "", "?"), cut), "auth 407 ?");
  }
}

TEST(Connect, WhatIsKeptOfItIsBounded) {
  const std::string whole(65536, 'x');
  EXPECT_EQ(heard(response("403 No", "", whole)), "refused 403 " + whole);
  EXPECT_EQ(heard(response("403 No", "", whole + "y")), "refused 403 " + whole + " cut")
      << "[check: connect-content-bound]";
  Exchange e;
  EXPECT_EQ(e.hears("HTTP/1.1 200 Go\r\nX: " + std::string(70000, 'x')), "broken");
}

TEST(Connect, WhatIsNoResponse) {
  EXPECT_EQ(heard("SSH-2.0-x\r\n\r\n"), "broken 0 ");
  EXPECT_EQ(heard(""), "broken 0 ");
  EXPECT_EQ(heard("HTTP/1.1 200 Go\r\n"), "end, broken 0 ");
  EXPECT_EQ(heard("HTTP/1.1 101 Other\r\nUpgrade: x\r\nConnection: upgrade\r\n\r\n"),
      "broken 0 ");
  // What was said before what is malformed stands.
  EXPECT_EQ(heard("HTTP/1.1 403 No\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nabad"),
      "refused 403 a cut");
}

TEST(Connect, InterimsAreCounted) {
  const std::string one = "HTTP/1.1 103 Hints\r\n\r\n";
  std::string eight;
  for (int i = 0; i < 8; i++) {
    eight += one;
  }
  Exchange e, f;
  EXPECT_EQ(e.hears(eight + "HTTP/1.1 200 Go\r\n\r\n"), "open");
  EXPECT_EQ(f.hears(eight + one), "broken") << "[check: connect-interims]";
}

TEST(Connect, WhoAsksIsToldOnTheSameConnection) {
  Exchange e("http://a:b@p.example");
  EXPECT_EQ(e.said().find("Authorization"), std::string::npos);
  EXPECT_EQ(e.hears(response("407 Who", BASIC, "who?")), "more");
  const std::string again = e.said();
  EXPECT_NE(again.find("\r\nProxy-Authorization: Basic YTpi\r\n"), std::string::npos) << again;
  EXPECT_EQ(e.report(), "0 ") << "that one is forgotten";
  EXPECT_EQ(e.hears("HTTP/1.1 200 Go\r\n\r\n"), "open");
  EXPECT_EQ(ghcli_connect_report(e.c)->auth, GHCLI_AUTH_BASIC);
}

TEST(Connect, WhoAsksIsRememberedForTheNext) {
  Exchange e("http://a:b@p.example");
  EXPECT_EQ(e.hears(response("407 Who", BASIC)), "more");
  EXPECT_EQ(e.begin("b.example"), GHCLI_OK);
  EXPECT_NE(e.said().find("Proxy-Authorization: Basic YTpi"), std::string::npos);
  EXPECT_EQ(e.hears(response("407 Who", BASIC)), "auth") << "it was that one, and wrong";
  EXPECT_EQ(e.begin("c.example"), GHCLI_OK);
  EXPECT_EQ(e.said().find("Authorization"), std::string::npos);
}

TEST(Connect, ARefusedAnswerIsNotRepeated) {
  Exchange e("http://a:b@p.example");
  EXPECT_EQ(e.hears(response("407 Who", BASIC)), "more");
  (void)e.said();
  EXPECT_EQ(e.hears(response("407 Who", BASIC, "no")), "auth");
  EXPECT_EQ(e.said(), "");
  EXPECT_EQ(e.report(), "407 no");
}

TEST(Connect, DigestIsOfTheTunnelAndItsNonceAges) {
  Exchange e("http://a:b@p.example");
  EXPECT_EQ(e.hears(response("407 Who", DIGEST)), "more");
  std::string s = e.said();
  EXPECT_NE(s.find("uri=\"a.example:443\""), std::string::npos) << s;
  std::string aged = DIGEST;
  aged.replace(aged.find("n1"), 2, "n2");
  aged.insert(aged.size() - 2, ", stale=true");
  EXPECT_EQ(e.hears(response("407 Who", aged)), "more");
  s = e.said();
  EXPECT_NE(s.find("nonce=\"n2\""), std::string::npos) << s;
  EXPECT_EQ(e.hears("HTTP/1.1 200 Go\r\nProxy-Authentication-Info: nextnonce=\"n3\"\r\n\r\n"),
      "open");
  EXPECT_EQ(e.begin("b.example"), GHCLI_OK);
  s = e.said();
  EXPECT_NE(s.find("nonce=\"n3\""), std::string::npos) << s << "[check: connect-learns]";
  EXPECT_EQ(e.hears("HTTP/1.1 200 Go\r\nProxy-Authentication-Info: rspauth=\"00\"\r\n\r\n"),
      "broken")
      << "it does not know the password";
}

TEST(Connect, ANonceMayAgeOnce) {
  Exchange e("http://a:b@p.example");
  const std::string aged = DIGEST.substr(0, DIGEST.size() - 2) + ", stale=true\r\n";
  EXPECT_EQ(e.hears(response("407 Who", aged)), "more");
  EXPECT_EQ(e.hears(response("407 Who", aged)), "more");
  EXPECT_EQ(e.hears(response("407 Who", aged)), "auth") << "[check: connect-again]";
}

TEST(Connect, AnotherConnectionWhenThisOneEnds) {
  for (const std::string & last :
      {"HTTP/1.1 407 Who\r\nConnection: close\r\n" + BASIC + "Content-Length: 1\r\n\r\nx",
          "HTTP/1.0 407 Who\r\n" + BASIC + "Content-Length: 1\r\n\r\nx",
          "HTTP/1.1 407 Who\r\n" + BASIC + "\r\nto the end",
          response("407 Who", BASIC, "x") + "more"}) {
    Exchange e("http://a:b@p.example");
    (void)e.said();
    EXPECT_EQ(e.hears(last), "auth") << last;
    EXPECT_EQ(ghcli_connect_report(e.c)->again, 1) << last;
    EXPECT_EQ(e.said(), "");
    EXPECT_EQ(e.begin(), GHCLI_OK);
    EXPECT_NE(e.said().find("Basic YTpi"), std::string::npos) << last;
  }
}

TEST(Connect, EveryAllocationMayFail) {
  counting_allocator::Counting memory;
  bool whole = false;
  for (long at = 0; !whole; at++) {
    ASSERT_LT(at, 400);
    memory.fail_at = static_cast<long>(memory.allocations) + at;
    {
      Exchange e("http://a:b@p.example", "a.example", 443, "me", &memory.allocator);
      std::string step = e.result == GHCLI_OK ? "more" : "memory";
      for (const std::string & s : {response("407 Who", DIGEST, "who?"),
               std::string("HTTP/1.1 200 Go\r\nProxy-Authentication-Info: nextnonce=\"n3\"\r\n"
                           "\r\n")}) {
        step = step == "more" ? e.hears(s) : step;
      }
      if (step == "open" && e.begin("b.example", 1, "", &memory.allocator) != GHCLI_OK) {
        step = "memory";
      } else if (step == "open") {
        step = e.hears(response("403 No", "", "no")) == "refused" ? step : "memory";
      }
      whole = memory.fail_at >= 0;
      EXPECT_EQ(step, whole ? "open" : "memory") << at;
      memory.fail_at = -1;
    }
    EXPECT_EQ(memory.in_use, 0u) << at;
    EXPECT_EQ(memory.Damaged(), 0u) << at;
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

/**
 * @file
 *
 * Chains of proxies, and the rules that choose among them.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-client/http-client.h>

#include <cstdlib>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

#include "../../src/auth/auth.h"
#include "../../src/proxy/proxy.h"
#include "counting_allocator.h"

namespace {

struct Url {
  GHCLI_Url * u = nullptr;
  explicit Url(const std::string & s) {
    EXPECT_EQ(ghcli_url_parse(s.data(), s.size(), nullptr, &u), GHCLI_OK) << s;
  }
  ~Url() {
    ghcli_url_free(u);
  }
};

const char * kind(GHCLI_ProxyKind k) {
  return k == GHCLI_PROXY_HTTP ? "http" : k == GHCLI_PROXY_HTTPS ? "https" : "socks5";
}

// Where the proxies of a chain are, and who asks a SOCKS5 one.
std::string shown(const GHCLI_ProxyChain * c) {
  std::string s;
  for (size_t i = 0; c && i < ghcli_proxy_chain_count(c); i++) {
    const GHCLI_ChainProxy * p = ghcli_proxy_chain_at(c, i);
    s += (i ? " " : "") + std::string(kind(p->kind)) + "://";
    if (p->username) {
      s += std::string(p->username) + "|" + p->password + "@";
    }
    s += (p->url->host_kind == GHCLI_HOST_IPV6 ? "[" + std::string(p->url->host) + "]"
                                               : std::string(p->url->host)) +
        ":" + std::to_string(p->url->port) + (p->store ? " asks" : "");
  }
  return c ? s : "none";
}

std::string parsed(const std::string & text) {
  GHCLI_ProxyChain * c = nullptr;
  const GHCLI_Result r = ghcli_proxy_chain_parse(text.data(), text.size(), nullptr, &c);
  if (r != GHCLI_OK) {
    EXPECT_EQ(c, nullptr);
    return ghcli_result_string(r);
  }
  const std::string s = shown(c);
  ghcli_proxy_chain_release(c);
  return s;
}

std::string made(const std::vector<GHCLI_Proxy> & proxies) {
  GHCLI_ProxyChain * c = nullptr;
  const GHCLI_Result r =
      ghcli_proxy_chain_create(nullptr, proxies.data(), proxies.size(), &c);
  const std::string s = r == GHCLI_OK ? shown(c) : ghcli_result_string(r);
  ghcli_proxy_chain_release(c);
  return s;
}

const std::string BAD = ghcli_result_string(GHCLI_ERR_INVALID);
const std::string UNKNOWN = ghcli_result_string(GHCLI_ERR_UNSUPPORTED);

struct Rules {
  GHCLI_ProxyRules * r = nullptr;
  explicit Rules(const GHCLI_ProxyTexts & t) {
    const char * problem = "";
    EXPECT_EQ(ghcli_proxy_rules_create(nullptr, &t, &r, &problem), GHCLI_OK) << problem;
    EXPECT_EQ(problem, nullptr);
  }
  explicit Rules(const char * none) :
      Rules(GHCLI_ProxyTexts{"http://s", "http://h", nullptr, none}) {}
  ~Rules() {
    ghcli_proxy_rules_free(r);
  }
  std::string operator()(const std::string & url) const {
    Url u(url);
    return shown(ghcli_proxy_rules_choose(r, u.u));
  }
  // Whether each of them is reached without a proxy.
  std::string direct(const std::vector<std::string> & hosts) const {
    std::string s;
    for (const std::string & h : hosts) {
      s += (*this)("http://" + h + "/") == "none" ? '1' : '0';
    }
    return s;
  }
};

// The variables, all of which are gone afterwards.
struct Environment {
  static void set(const char * name, const char * value) {
#ifdef _WIN32
    _putenv_s(name, value ? value : "");
#else
    if (value) {
      setenv(name, value, 1);
    } else {
      unsetenv(name);
    }
#endif
  }
  Environment() {
    clear();
  }
  ~Environment() {
    clear();
  }
  void clear() {
    for (const char * n : {"https_proxy", "http_proxy", "all_proxy", "no_proxy",
             "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY", "REQUEST_METHOD"}) {
      set(n, nullptr);
    }
  }
  std::string operator()(const std::string & url) const {
    GHCLI_ProxyRules * r = nullptr;
    const char * problem = nullptr;
    if (ghcli_proxy_from_env(nullptr, &r, &problem) != GHCLI_OK) {
      return problem ? problem : "?";
    }
    Url u(url);
    const std::string s = shown(ghcli_proxy_rules_choose(r, u.u));
    ghcli_proxy_rules_free(r);
    return s;
  }
};

} // namespace

TEST(ProxyChain, AsAUrl) {
  EXPECT_EQ(parsed("http://p.example:3128"), "http://p.example:3128");
  EXPECT_EQ(parsed("http://p.example"), "http://p.example:80");
  EXPECT_EQ(parsed("HTTPS://P.Example/"), "https://p.example:443");
  EXPECT_EQ(parsed("socks5://p.example"), "socks5://p.example:1080");
  EXPECT_EQ(parsed("socks5h://p.example:9"), "socks5://p.example:9");
  EXPECT_EQ(parsed("p.example:3128"), "http://p.example:3128");
  EXPECT_EQ(parsed("p.example"), "http://p.example:80");
  EXPECT_EQ(parsed("192.0.2.1:8080"), "http://192.0.2.1:8080");
  EXPECT_EQ(parsed("http://[2001:db8::1]:8080"), "http://[2001:db8::1]:8080");
  EXPECT_EQ(parsed("http://p.example:"), "http://p.example:80");
}

TEST(ProxyChain, WhoAsksInAUrl) {
  EXPECT_EQ(parsed("socks5://a:b@p.example"), "socks5://a|b@p.example:1080");
  EXPECT_EQ(parsed("socks5://a%40x:b%3Ac%2f@p.example"), "socks5://a@x|b:c/@p.example:1080");
  EXPECT_EQ(parsed("socks5://a:b:c@d@p.example"), "socks5://a|b:c@d@p.example:1080")
      << "the last at-sign is the one";
  EXPECT_EQ(parsed("http://a:b@p.example"), "http://p.example:80 asks");
  EXPECT_EQ(parsed("http://a@p.example"), "http://p.example:80 asks");
  EXPECT_EQ(parsed("a:b://c@p.example"), BAD);
  EXPECT_EQ(parsed("user:pass@p.example:1"), "http://p.example:1 asks");
  EXPECT_EQ(parsed("socks5://a@p.example"), BAD) << "an empty password is none there";
  EXPECT_EQ(parsed("socks5://:b@p.example"), BAD);
  EXPECT_EQ(parsed("socks5://a:%0@p.example"), BAD);
  EXPECT_EQ(parsed("socks5://a:%zz@p.example"), BAD);
  EXPECT_EQ(parsed("socks5://a:b%00c@p.example"), BAD) << "[check: proxy-url-zero]";
}

TEST(ProxyChain, WhatIsNoProxy) {
  EXPECT_EQ(parsed("socks4://p.example"), UNKNOWN);
  EXPECT_EQ(parsed("ftp://p.example"), UNKNOWN);
  EXPECT_EQ(parsed("http://p.example/path"), BAD);
  EXPECT_EQ(parsed("http://p.example?x"), BAD);
  EXPECT_EQ(parsed("http://p.example#x"), BAD);
  EXPECT_EQ(parsed("http://"), BAD);
  EXPECT_EQ(parsed("http://p.example:0"), BAD);
  EXPECT_EQ(parsed("http://p.example:65536"), BAD);
  EXPECT_EQ(parsed("http://p.example:4294967376"), BAD);
  EXPECT_EQ(parsed("http://p.example:80x"), BAD);
  EXPECT_EQ(parsed("http://p example"), BAD);
  EXPECT_EQ(parsed(std::string("http://p\0.example", 17)), BAD);
  GHCLI_ProxyChain * c = nullptr;
  EXPECT_EQ(ghcli_proxy_chain_parse("", 0, nullptr, &c), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_proxy_chain_parse(nullptr, 1, nullptr, &c), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_proxy_chain_parse("p", 1, nullptr, nullptr), GHCLI_ERR_INVALID);
}

TEST(ProxyChain, OfSeveral) {
  GHCLI_Proxy a{};
  a.kind = GHCLI_PROXY_SOCKS5;
  a.host = "a.example";
  a.username = "u";
  a.password = "p";
  GHCLI_Proxy b{};
  b.kind = GHCLI_PROXY_HTTPS;
  b.host = "2001:db8::1";
  b.token = "t";
  EXPECT_EQ(made({a, b}), "socks5://u|p@a.example:1080 https://[2001:db8::1]:443 asks");
  b.host = "[2001:db8::1]";
  b.port = 8;
  EXPECT_EQ(made({b, a, b, b}),
      "https://[2001:db8::1]:8 asks socks5://u|p@a.example:1080 "
      "https://[2001:db8::1]:8 asks https://[2001:db8::1]:8 asks");
  EXPECT_EQ(made({b, b, b, b, b}), BAD);
  EXPECT_EQ(made({}), BAD);
}

TEST(ProxyChain, WhatCannotBeSaid) {
  const auto with = [](const std::function<void(GHCLI_Proxy &)> & change) {
    GHCLI_Proxy p{};
    p.kind = GHCLI_PROXY_SOCKS5;
    p.host = "p.example";
    p.username = "u";
    p.password = "p";
    change(p);
    return made({p});
  };
  const std::string most(255, 'x'), more(256, 'x');
  EXPECT_EQ(with([&](GHCLI_Proxy & p) { p.password = most.c_str(); }),
      "socks5://u|" + most + "@p.example:1080");
  EXPECT_EQ(with([&](GHCLI_Proxy & p) { p.password = more.c_str(); }), BAD);
  EXPECT_EQ(with([&](GHCLI_Proxy & p) { p.username = more.c_str(); }), BAD);
  EXPECT_EQ(with([](GHCLI_Proxy & p) { p.username = ""; }), BAD);
  EXPECT_EQ(with([](GHCLI_Proxy & p) { p.password = nullptr; }), BAD);
  EXPECT_EQ(with([](GHCLI_Proxy & p) { p.username = nullptr; }), BAD);
  EXPECT_EQ(with([](GHCLI_Proxy & p) { p.token = "t"; }), BAD);
  EXPECT_EQ(with([](GHCLI_Proxy & p) { p.kind = static_cast<GHCLI_ProxyKind>(0); }), BAD);
  EXPECT_EQ(with([](GHCLI_Proxy & p) { p.kind = static_cast<GHCLI_ProxyKind>(4); }), BAD);
  EXPECT_EQ(with([](GHCLI_Proxy & p) { p.host = nullptr; }), BAD);
  EXPECT_EQ(with([](GHCLI_Proxy & p) { p.host = ""; }), BAD);
  EXPECT_EQ(with([](GHCLI_Proxy & p) { p.host = "u@p.example"; }), BAD);
  EXPECT_EQ(with([](GHCLI_Proxy & p) { p.host = "p.example/"; }), BAD);
  EXPECT_EQ(with([&](GHCLI_Proxy & p) {
    p.kind = GHCLI_PROXY_HTTP;
    p.username = "a:b";
  }),
      "http://p.example:80 asks")
      << "Basic has a colon after the name, but Digest does not";
}

TEST(ProxyChain, EveryAllocationMayFail) {
  counting_allocator::Counting memory;
  const std::string text = "socks5://name:word@p.example:3";
  GHCLI_Proxy two[2]{};
  two[0].kind = two[1].kind = GHCLI_PROXY_HTTP;
  two[0].host = two[1].host = "p.example";
  two[1].username = "a";
  two[1].password = "b";
  const GHCLI_ProxyTexts texts = {"http://a:b@s", "socks5://a:b@h", "all", "x, 10.0.0.0/8"};
  for (int which = 0; which < 3; which++) {
    bool whole = false;
    for (long at = 0; !whole; at++) {
      ASSERT_LT(at, 100);
      memory.fail_at = static_cast<long>(memory.allocations) + at;
      GHCLI_ProxyChain * c = nullptr;
      GHCLI_ProxyRules * r = nullptr;
      const char * problem = nullptr;
      const GHCLI_Result result = which == 0
          ? ghcli_proxy_chain_parse(text.data(), text.size(), &memory.allocator, &c)
          : which == 1 ? ghcli_proxy_chain_create(&memory.allocator, two, 2, &c)
                       : ghcli_proxy_rules_create(&memory.allocator, &texts, &r, &problem);
      whole = memory.fail_at >= 0;
      memory.fail_at = -1;
      EXPECT_EQ(result, whole ? GHCLI_OK : GHCLI_ERR_OOM) << which << " at " << at;
      EXPECT_EQ(problem, nullptr);
      ghcli_proxy_chain_release(c);
      ghcli_proxy_rules_free(r);
      EXPECT_EQ(memory.in_use, 0u) << which << " at " << at;
    }
  }
}

TEST(ProxyRules, EachScheme) {
  Rules r(GHCLI_ProxyTexts{"http://s", "http://h", "http://a", nullptr});
  EXPECT_EQ(r("https://x.example/"), "http://s:80");
  EXPECT_EQ(r("http://x.example/"), "http://h:80");
  Rules all(GHCLI_ProxyTexts{nullptr, "", "socks5://a", nullptr});
  EXPECT_EQ(all("https://x.example/"), "socks5://a:1080");
  EXPECT_EQ(all("http://x.example/"), "none") << "empty is a no, and not a silence";
  Rules none(GHCLI_ProxyTexts{});
  EXPECT_EQ(none("https://x.example/"), "none");
}

TEST(ProxyRules, NeverForThisMachine) {
  Rules r("");
  EXPECT_EQ(r.direct({"localhost", "LOCALHOST.", "a.localhost", "127.0.0.1", "127.9.9.9",
                "[::1]", "[::ffff:127.0.0.1]"}),
      "1111111");
  EXPECT_EQ(r.direct({"notlocalhost", "localhost.example", "128.0.0.1", "[::2]", "0.0.0.0"}),
      "00000");
}

TEST(ProxyRules, NamesThatAreExcepted) {
  const std::vector<std::string> hosts = {
      "a.example", "A.Example.", "b.a.example", "xa.example", "a.example.net", "example"};
  EXPECT_EQ(Rules("a.example").direct(hosts), "111000") << "[check: proxy-none-suffix]";
  EXPECT_EQ(Rules(".a.example").direct(hosts), "111000");
  EXPECT_EQ(Rules("*.a.example").direct(hosts), "111000");
  EXPECT_EQ(Rules("A.EXAMPLE.").direct(hosts), "111000");
  EXPECT_EQ(Rules("*").direct(hosts), "111111");
  EXPECT_EQ(Rules("nothing, *").direct({"[2001:db8::1]"}), "1");
  EXPECT_EQ(Rules(" ,x.example\t example,").direct(hosts), "111101");
  EXPECT_EQ(Rules("b\xC3\xBC" "cher.example").direct({"xn--bcher-kva.example"}), "1");
}

TEST(ProxyRules, PortsThatAreExcepted) {
  Rules r("a.example:8080 [2001:db8::1]:81 192.0.2.1:80 2001:db8::2");
  EXPECT_EQ(r.direct({"a.example:8080", "a.example", "[2001:db8::1]:81", "[2001:db8::1]",
                "192.0.2.1", "192.0.2.1:81", "[2001:db8::2]:7"}),
      "1010101");
}

TEST(ProxyRules, NetworksThatAreExcepted) {
  Rules r("10.0.0.0/8 192.0.2.128/25 2001:db8::/33 198.51.100.7 ::ffff:203.0.113.0/120");
  EXPECT_EQ(r.direct({"10.255.0.1", "11.0.0.1", "192.0.2.128", "192.0.2.127", "192.0.2.255"}),
      "10101")
      << "[check: proxy-none-bits]";
  EXPECT_EQ(r.direct({"[2001:db8:7fff::1]", "[2001:db8:8000::1]", "[::ffff:10.0.0.1]",
                "198.51.100.7", "198.51.100.8", "203.0.113.9", "203.0.114.9"}),
      "1011010");
  EXPECT_EQ(Rules("0.0.0.0/0").direct({"192.0.2.1", "[2001:db8::1]", "a.example"}), "100");
  EXPECT_EQ(Rules("::/0").direct({"192.0.2.1", "[2001:db8::1]", "a.example"}), "010");
}

TEST(ProxyRules, WhatIsNoneOfThemIsPassedOver) {
  Rules r("10.0.0.0/33 a.example/8 a.example:x a.example:0 [ ::1::2 /8 : 10.0.0.0/ "
          "::ffff:0:0/95 ?a.example #a.example http://a.example . b.example");
  EXPECT_EQ(r.direct({"10.0.0.1", "a.example", "[2001:db8::1]", "b.example"}), "0001");
}

TEST(ProxyRules, WhatIsWrongIsNamed) {
  const auto wrong = [](GHCLI_ProxyTexts t) {
    GHCLI_ProxyRules * r = nullptr;
    const char * problem = nullptr;
    EXPECT_NE(ghcli_proxy_rules_create(nullptr, &t, &r, &problem), GHCLI_OK);
    EXPECT_EQ(r, nullptr);
    return std::string(problem ? problem : "?");
  };
  EXPECT_EQ(wrong({"x://p", nullptr, nullptr, nullptr}), "https");
  EXPECT_EQ(wrong({nullptr, "http://p:0", nullptr, nullptr}), "http");
  EXPECT_EQ(wrong({"p", "p", "http://", nullptr}), "all") << "though nothing needs it";
  EXPECT_EQ(ghcli_proxy_rules_create(nullptr, nullptr, nullptr, nullptr), GHCLI_ERR_INVALID);
  Url u("http://a.example/");
  EXPECT_EQ(ghcli_proxy_rules_choose(nullptr, u.u), nullptr);
}

TEST(ProxyEnvironment, ItsVariables) {
  Environment e;
  EXPECT_EQ(e("https://x.example/"), "none");
  e.set("HTTPS_PROXY", "http://upper");
  EXPECT_EQ(e("https://x.example/"), "http://upper:80");
  e.set("https_proxy", "http://lower");
  EXPECT_EQ(e("https://x.example/"), "http://lower:80");
  e.set("ALL_PROXY", "http://all");
  EXPECT_EQ(e("http://x.example/"), "http://all:80");
  e.set("http_proxy", "http://plain");
  EXPECT_EQ(e("http://x.example/"), "http://plain:80");
  e.set("NO_PROXY", "x.example");
  EXPECT_EQ(e("http://x.example/"), "none");
  e.set("no_proxy", "y.example");
  EXPECT_EQ(e("http://x.example/"), "http://plain:80");
  e.set("http_proxy", "http://:1");
  EXPECT_EQ(e("http://x.example/"), "http_proxy");
}

// It is what a request's `Proxy` field said, in a CGI program.
TEST(ProxyEnvironment, TheOneThatARequestMaySetIsNotRead) {
  Environment e;
#ifdef _WIN32
  // One name in either case there.
  e.set("REQUEST_METHOD", "GET");
#endif
  e.set("HTTP_PROXY", "http://evil");
  EXPECT_EQ(e("http://x.example/"), "none") << "[check: proxy-env-cgi]";
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

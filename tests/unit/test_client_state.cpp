/**
 * @file
 *
 * What a client remembers between requests, over sockets: cookies, and which hosts want TLS.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-client/http-client.h>

#include <cstring>
#include <functional>
#include <string>
#include <vector>

#include "client_world.h"
#include "counting_allocator.h"
#include "jar.h"
#include "site.h"
#include "tls_side.h"

using namespace page;

namespace {

using Change = std::function<void(GHCLI_RequestOptions &)>;

struct Ran : Told {
  Ran(Client & c, const std::string & url, const Change & more = {}) {
    Url u(url);
    GHCLI_RequestOptions o = options(u);
    if (more) {
      more(o);
    }
    start(c, o);
    EXPECT_TRUE(finish(c.loop)) << url;
  }
};

GHCLI_ClientConfig with(const Jar & j, const Names & n) {
  GHCLI_ClientConfig c = config();
  c.cookies = j.jar;
  c.resolver = &n.r;
  return c;
}

GHCLI_ClientConfig trusting(const Names & n) {
  GHCLI_ClientConfig c;
  ghcli_client_config_default(&c);
  c.tls.trust = GHCLI_TLS_TRUST_GIVEN;
  c.tls.trust_store = root();
  c.resolver = &n.r;
  return c;
}

std::string answer(int status, const std::string & fields) {
  return "HTTP/1.1 " + std::to_string(status) + " So\r\n" + fields +
      "Content-Length: 2\r\n\r\nok";
}

// The `Cookie` fields of a request, one after the other.
std::string sent(const Asked & a) {
  std::string s;
  const std::string name = "\r\nCookie: ";
  for (size_t at = 0; (at = a.head.find(name, at)) != std::string::npos; at++) {
    const size_t from = at + name.size();
    s += "[" + a.head.substr(from, a.head.find("\r\n", from) - from) + "]";
  }
  return s;
}

GHCLI_Field field(const char * name, const char * value) {
  return {name, std::strlen(name), value, std::strlen(value), 0};
}

} // namespace

// ---- Cookies ------------------------------------------------------------------------------------

TEST(ClientCookies, GoBackToWhereTheyCameFrom) {
  Loop loop;
  Names names("127.0.0.1");
  Jar j;
  Site s(loop, [](const Asked & a) {
    return a.line.find("/set") == std::string::npos
        ? answer(200, "")
        : answer(200, "Set-Cookie: a=1; Path=/; HttpOnly\r\nSet-Cookie: b=2; Path=/\r\n"
                      "Set-Cookie: bad=3; Domain=com\r\n");
  });
  Client c(loop, with(j, names));
  Ran set(c, s.server.url("/set", "a.example.com"));
  EXPECT_EQ(set.status, 200);
  Ran back(c, s.server.url("/", "a.example.com"));
  Ran other(c, s.server.url("/", "b.example.com"));
  ASSERT_EQ(s.asked.size(), 3u);
  EXPECT_EQ(sent(s.asked[0]), "");
  EXPECT_EQ(sent(s.asked[1]), "[a=1; b=2]") << "[check: request-cookies]";
  EXPECT_EQ(sent(s.asked[2]), "");
}

TEST(ClientCookies, ThereAreNoneWithoutAJar) {
  Loop loop;
  Site s(loop, [](const Asked &) { return answer(200, "Set-Cookie: a=1\r\n"); });
  Client c(loop);
  Ran one(c, s.server.url("/"));
  Ran two(c, s.server.url("/"));
  EXPECT_EQ(sent(s.asked.at(1)), "");
}

TEST(ClientCookies, ComeWithRedirectsAndFailuresAndGoWithWhatFollows) {
  Loop loop;
  Names names("127.0.0.1");
  Jar j;
  Site s(loop, [](const Asked & a) {
    return a.line.find("/in") != std::string::npos
        ? answer(302, "Location: /home\r\nSet-Cookie: s=in; Path=/\r\n")
        : answer(503, "Set-Cookie: f=1; Path=/\r\nRetry-After: 0\r\n");
  });
  GHCLI_ClientConfig cfg = with(j, names);
  cfg.retry.count = 1;
  cfg.retry.first_delay_ms = 1;
  Client c(loop, cfg);
  Ran t(c, s.server.url("/in", "a.example.com"));
  EXPECT_EQ(t.status, 503);
  ASSERT_EQ(s.asked.size(), 3u);
  EXPECT_EQ(sent(s.asked[1]), "[s=in]") << "[check: request-cookie-redirect]";
  EXPECT_EQ(sent(s.asked[2]), "[s=in; f=1]") << "[check: request-cookie-retry]";
}

TEST(ClientCookies, ARequestsOwnFieldIsTheOnlyOneUntilItIsLeftBehind) {
  Loop loop;
  Names names("127.0.0.1");
  Jar j;
  EXPECT_EQ(j.set("http://a.example.com/", "jar=a"), GHCLI_OK);
  EXPECT_EQ(j.set("http://b.example.com/", "jar=b"), GHCLI_OK);
  std::string to;
  Site s(loop, [&](const Asked & a) {
    return a.line.find("/go") != std::string::npos
        ? answer(302, "Location: " + to + "\r\nSet-Cookie: new=1\r\n")
        : answer(200, "");
  });
  to = s.server.url("/", "b.example.com");
  Client c(loop, with(j, names));
  const GHCLI_Field own = field("cookie", "own=1");
  Ran t(c, s.server.url("/go", "a.example.com"), [&](GHCLI_RequestOptions & o) {
    o.fields = &own;
    o.field_count = 1;
  });
  ASSERT_EQ(s.asked.size(), 2u);
  EXPECT_NE(s.asked[0].head.find("\r\ncookie: own=1\r\n"), std::string::npos);
  EXPECT_EQ(sent(s.asked[0]), "") << "[check: request-cookie-own]";
  EXPECT_EQ(s.asked[1].head.find("own=1"), std::string::npos);
  EXPECT_EQ(sent(s.asked[1]), "[jar=b]");
  EXPECT_EQ(j.get("http://a.example.com/"), "jar=a; new=1") << "what comes is kept";
}

TEST(ClientCookies, WhoCausedARequestMatters) {
  Loop loop;
  Names names("127.0.0.1");
  Jar j;
  EXPECT_EQ(j.set("http://a.example.com/", "lax=1; SameSite=Lax"), GHCLI_OK);
  EXPECT_EQ(j.set("http://a.example.com/", "strict=1; SameSite=Strict"), GHCLI_OK);
  Site s(loop, [](const Asked &) { return answer(200, "Set-Cookie: new=1\r\n"); });
  Client c(loop, with(j, names));
  const std::string url = s.server.url("/", "a.example.com");
  const Url same("http://b.example.com/"), other("http://other.test/");
  const auto from = [](const Url & u, int navigation, const char * method) {
    return [&u, navigation, method](GHCLI_RequestOptions & o) {
      o.site = u.u;
      o.navigation = navigation;
      o.method = method;
    };
  };
  Ran a(c, url, from(other, 0, nullptr));
  EXPECT_EQ(sent(s.asked.at(0)), "") << "[check: request-cookie-site]";
  Ran b(c, url, from(other, 1, "POST"));
  EXPECT_EQ(sent(s.asked.at(1)), "") << "[check: request-cookie-method]";
  Ran d(c, url, from(other, 1, "GET"));
  EXPECT_EQ(sent(s.asked.at(2)), "[lax=1; new=1]") << "[check: request-cookie-navigation]";
  Ran e(c, url, from(same, 0, nullptr));
  EXPECT_EQ(sent(s.asked.at(3)), "[lax=1; strict=1; new=1]");
}

TEST(ClientCookies, AnInterimAnswerSetsNone) {
  Loop loop;
  Names names("127.0.0.1");
  Jar j;
  Site s(loop, [](const Asked &) {
    return "HTTP/1.1 103 Early\r\nSet-Cookie: early=1\r\n\r\n" + answer(200, "");
  });
  Client c(loop, with(j, names));
  Ran t(c, s.server.url("/", "a.example.com"));
  EXPECT_EQ(t.interim.size(), 1u);
  EXPECT_EQ(j.count(), 0u);
}

TEST(ClientCookies, WithoutMemoryForOneTheRequestFails) {
  Loop loop;
  Names names("127.0.0.1");
  counting_allocator::Counting counting;
  Jar j([&](GHCLI_CookieConfig & c) { c.allocator = &counting.allocator; });
  Site s(loop, [&](const Asked &) {
    counting.fail_at = static_cast<long>(counting.allocations.load());
    return answer(200, "Set-Cookie: a=1\r\n");
  });
  Client c(loop, with(j, names));
  Ran t(c, s.server.url("/", "a.example.com"));
  EXPECT_EQ(t.end.cause, GHCLI_CAUSE_MEMORY) << "[check: request-cookie-memory]";
  EXPECT_EQ(t.status, 0);
}

// ---- Hosts that want TLS ----------------------------------------------------------------------------

TEST(ClientHsts, AHostThatWantsTlsGetsItFromThenOn) {
  Loop loop;
  Names names("127.0.0.1");
  TlsSide side("server");
  Site s(loop,
      [](const Asked &) {
        return answer(200, "Strict-Transport-Security: max-age=60\r\n"
                           "Strict-Transport-Security: max-age=0\r\n");
      },
      &side);
  const std::string port = std::to_string(s.server.port);
  GHCLI_ClientConfig cfg = trusting(names);
  std::vector<int> seen;
  cfg.allow = [](void * to, const GHCLI_Url * u) {
    static_cast<std::vector<int> *>(to)->push_back(u->scheme);
    return 1;
  };
  cfg.allow_user = &seen;
  Client c(loop, cfg);
  Ran first(c, "https://server.test:" + port + "/");
  EXPECT_EQ(first.status, 200);
  Ran second(c, "http://server.test:" + port + "/x");
  EXPECT_EQ(second.status, 200) << second.why() << " [check: request-hsts]";
  EXPECT_EQ(ghcli_request_url(second.r)->scheme, GHCLI_SCHEME_HTTPS);
  EXPECT_EQ(second.end.attempts, 1u);
  EXPECT_EQ(s.lines(), "GET /, GET /x");
  EXPECT_EQ(seen, (std::vector<int>{GHCLI_SCHEME_HTTPS, GHCLI_SCHEME_HTTPS}))
      << "judged as it goes [check: hsts-before-allow]";
}

TEST(ClientHsts, ARedirectIsUpgradedBeforeItIsJudged) {
  Loop loop;
  Names names("127.0.0.1");
  TlsSide side("server");
  std::string port;
  Site s(loop,
      [&](const Asked & a) {
        return a.line.find("/go") == std::string::npos
            ? answer(200, "Strict-Transport-Security: max-age=60\r\n")
            : answer(302, "Strict-Transport-Security: max-age=60\r\n"
                          "Location: http://server.test:" + port + "/there\r\n");
      },
      &side);
  port = std::to_string(s.server.port);
  Client c(loop, trusting(names));
  Ran t(c, "https://server.test:" + port + "/go");
  EXPECT_EQ(t.status, 200) << "[check: redirect-hsts]";
  EXPECT_EQ(t.end.redirect_stop, GHCLI_REDIRECT_NONE);
  EXPECT_EQ(s.lines(), "GET /go, GET /there");

  GHCLI_ClientConfig cfg = trusting(names);
  cfg.without_hsts = 1;
  Client without(loop, cfg);
  Ran u(without, "https://server.test:" + port + "/go");
  EXPECT_EQ(u.status, 302);
  EXPECT_EQ(u.end.redirect_stop, GHCLI_REDIRECT_DOWNGRADE);
}

TEST(ClientHsts, WithoutTlsSuchARequestFailsBeforeAnythingIsSent) {
  Loop loop;
  Names names("127.0.0.1");
  GHCLI_Hsts * store = nullptr;
  ASSERT_EQ(ghcli_hsts_create(nullptr, 0, &store), GHCLI_OK);
  ASSERT_EQ(ghcli_hsts_add(store, "a.example.com", 60, 0), GHCLI_OK);
  Site s(loop, [&](const Asked & a) {
    return a.line.find("/go") == std::string::npos
        ? answer(200, "Strict-Transport-Security: max-age=60\r\n")
        : answer(302, "Location: http://a.example.com/\r\n");
  });
  GHCLI_ClientConfig cfg = config();
  cfg.resolver = &names.r;
  cfg.hsts = store;
  {
    Client c(loop, cfg);
    ghcli_hsts_release(store); // The client has its own hold.
    Ran t(c, s.server.url("/", "a.example.com"));
    EXPECT_EQ(t.end.result, GHCLI_ERR_UNSUPPORTED) << "[check: hsts-no-tls]";
    EXPECT_EQ(t.end.cause, GHCLI_CAUSE_INSECURE);
    EXPECT_TRUE(names.asked.empty());
    Ran plain(c, s.server.url("/", "b.example.com"));
    EXPECT_EQ(plain.status, 200);
    Ran again(c, s.server.url("/", "b.example.com"));
    EXPECT_EQ(again.status, 200) << "the field says nothing over `http:`";
    Ran led(c, s.server.url("/go", "b.example.com"));
    EXPECT_EQ(led.status, 302);
    EXPECT_EQ(led.end.redirect_stop, GHCLI_REDIRECT_LOCATION);
  }
}

TEST(ClientHsts, AStoreAndNoneAreNotBoth) {
  GHCLI_Hsts * store = nullptr;
  ASSERT_EQ(ghcli_hsts_create(nullptr, 0, &store), GHCLI_OK);
  GHCLI_ClientConfig cfg = config();
  cfg.hsts = store;
  cfg.without_hsts = 1;
  GHCLI_Client * c = nullptr;
  const char * why = nullptr;
  EXPECT_EQ(ghcli_client_create(&cfg, &c, &why), GHCLI_ERR_INVALID);
  EXPECT_STREQ(why, "hsts and without_hsts are both there");
  ghcli_hsts_release(store);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

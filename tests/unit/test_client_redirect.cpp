/**
 * @file
 *
 * Requests that a server sends to another place, over sockets.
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
#include "site.h"
#include "tls_side.h"

using namespace page;

namespace {

std::string to(int status, const std::string & place) {
  return "HTTP/1.1 " + std::to_string(status) + " Elsewhere\r\nLocation: " + place +
      "\r\nContent-Length: 4\r\n\r\ngone";
}

// `/` leads to `place`, and all else says hello.
std::function<std::string(const Asked &)> first_to(int status, const std::string & place) {
  return [=](const Asked & a) {
    return a.line.find(" / ") != std::string::npos ? to(status, place) : HELLO;
  };
}

using Change = std::function<void(GHCLI_RequestOptions &)>;

struct Ran : Told {
  Ran(Client & c, const std::string & url, const Change & more = {}) {
    Url u(url);
    GHCLI_RequestOptions o = options(u);
    if (more) {
      more(o);
    }
    start(c, o);
    EXPECT_TRUE(finish(c.loop));
  }
  std::string sum() const {
    return std::to_string(status) + " " + body + " after " +
        std::to_string(end.redirects) + ", " +
        ghcli_redirect_stop_string(end.redirect_stop);
  }
  std::string place() const {
    char text[512];
    size_t len = 0;
    EXPECT_EQ(ghcli_url_write(ghcli_request_url(r), GHCLI_URL_WHOLE, text, sizeof text, &len),
        GHCLI_OK);
    return std::string(text, len);
  }
};

GHCLI_Field field(const char * name, const char * value, int sensitive = 0) {
  GHCLI_Field f{};
  f.name = name;
  f.name_len = std::strlen(name);
  f.value = value;
  f.value_len = std::strlen(value);
  f.sensitive = sensitive;
  return f;
}

void post(GHCLI_RequestOptions & o) {
  o.method = "POST";
  o.content_kind = GHCLI_CONTENT_BYTES;
  o.content = "order";
  o.content_length = 5;
}

GHCLI_ClientConfig trusting() {
  GHCLI_ClientConfig c;
  ghcli_client_config_default(&c);
  c.tls.trust = GHCLI_TLS_TRUST_GIVEN;
  c.tls.trust_store = root();
  return c;
}

} // namespace

TEST(ClientRedirect, OnlyTheLastResponseIsTold) {
  Loop loop;
  Site s(loop, first_to(302, "/next?a=1"));
  Client c(loop);
  Ran t(c, s.server.url("/#part"));
  EXPECT_EQ(t.sum(), "200 hello after 1, none") << "[check: redirect-followed]";
  EXPECT_EQ(s.lines(), "GET /, GET /next?a=1");
  EXPECT_EQ(t.place(), s.server.url("/next?a=1#part"));
  EXPECT_EQ(t.end.attempts, 2u);
  EXPECT_EQ(t.end.reused, 1);
  EXPECT_EQ(s.server.peers.size(), 1u) << "its content was read";
}

TEST(ClientRedirect, ContentGoesAlongOrDoesNot) {
  Loop loop;
  for (const int status : {302, 303, 307, 308}) {
    SCOPED_TRACE(status);
    Site s(loop, first_to(status, "/next"));
    Client c(loop);
    Ran t(c, s.server.url("/"), [](GHCLI_RequestOptions & o) {
      static const GHCLI_Field fields[] = {field("Content-Type", "text/plain"),
          field("X-Mine", "yes")};
      post(o);
      o.fields = fields;
      o.field_count = 2;
    });
    ASSERT_EQ(s.asked.size(), 2u);
    const Asked & a = s.asked[1];
    if (status < 307) {
      EXPECT_EQ(a.line, "GET /next HTTP/1.1");
      EXPECT_EQ(a.body, "");
      EXPECT_FALSE(a.has("Content-")) << a.head << "[check: redirect-get-content]";
    } else {
      EXPECT_EQ(a.line, "POST /next HTTP/1.1");
      EXPECT_EQ(a.body, "order");
      EXPECT_TRUE(a.has("Content-Type: text/plain\r\n"));
    }
    EXPECT_TRUE(a.has("X-Mine: yes\r\n"));
    EXPECT_EQ(t.sum(), "200 hello after 1, none");
    EXPECT_EQ(t.end.processed, GHCLI_PROCESSED_YES);
  }
}

TEST(ClientRedirect, CredentialsStayWhereTheyWereGivenAndDoNotComeBack) {
  Loop loop;
  std::string there, back;
  Site two(loop, [&](const Asked &) { return to(302, back); });
  Site one(loop, [&](const Asked & a) {
    return a.line.find(" / ") != std::string::npos ? to(302, "/same")
        : a.line.find("/same") != std::string::npos ? to(302, there)
                                                    : HELLO;
  });
  there = two.server.url("/there");
  back = one.server.url("/back");
  Client c(loop);
  Ran t(c, one.server.url("/"), [](GHCLI_RequestOptions & o) {
    static const GHCLI_Field fields[] = {field("Authorization", "Basic eDp5"),
        field("Cookie", "a=b"), field("X-Key", "k", 1), field("Accept", "a/b")};
    o.fields = fields;
    o.field_count = 4;
  });
  EXPECT_EQ(t.sum(), "200 hello after 3, none");
  ASSERT_EQ(one.asked.size(), 3u);
  ASSERT_EQ(two.asked.size(), 1u);
  auto secrets = [](const Asked & a) {
    return a.has("Authorization: ") + a.has("Cookie: ") + a.has("X-Key: ");
  };
  EXPECT_EQ(secrets(one.asked[1]), 3) << "the same origin";
  EXPECT_EQ(secrets(two.asked[0]), 0) << "[check: redirect-secrets-sent]";
  EXPECT_EQ(secrets(one.asked[2]), 0) << "[check: redirect-secrets-back]";
  EXPECT_TRUE(two.asked[0].has("Accept: a/b\r\n"));
  EXPECT_TRUE(two.asked[0].has("Host: 127.0.0.1:" + std::to_string(two.server.port)))
      << two.asked[0].head;
}

TEST(ClientRedirect, ACertificateStaysToo) {
  Loop loop;
  auto asks = [](GTLS_ContextConfig & c) { c.client_auth = GTLS_CLIENT_AUTH_REQUEST; };
  TlsSide side("server", asks), other("server", asks);
  std::string there, back;
  Site two(loop, [&](const Asked &) { return to(302, back); }, &other);
  Site one(loop, first_to(302, "/same"), &side);
  there = two.server.url("/there");
  back = one.server.url("/back");
  Pair mine("client");
  GHCLI_TlsIdentity id;
  std::memset(&id, 0, sizeof id);
  id.host = "127.0.0.1";
  id.chain = mine.chain;
  id.chain_lens = mine.lens;
  id.chain_count = 1;
  id.key = mine.key;
  GHCLI_ClientConfig cfg = trusting();
  cfg.tls.identities = &id;
  cfg.tls.identity_count = 1;
  cfg.tls.choose_identity = [](void *, const GHCLI_Url *) -> size_t {
    return 0; // for every port
  };
  Client c(loop, cfg);
  Ran same(c, one.server.url("/"));
  EXPECT_EQ(same.sum(), "200 hello after 1, none");
  EXPECT_EQ(same.end.tls.client_auth, GTLS_CLIENT_AUTH_AUTHENTICATED);
  one.answer = first_to(302, there);
  Ran away(c, one.server.url("/"));
  EXPECT_EQ(away.sum(), "200 hello after 2, none");
  EXPECT_NE(away.end.tls.client_auth, GTLS_CLIENT_AUTH_AUTHENTICATED)
      << "[check: redirect-identity]";
  Ran asked(c, one.server.url("/back"));
  EXPECT_EQ(asked.end.tls.client_auth, GTLS_CLIENT_AUTH_AUTHENTICATED)
      << "another request is not held to it";
}

TEST(ClientRedirect, ALoopEnds) {
  Loop loop;
  Site s(loop, [](const Asked &) { return to(302, "/"); });
  Client c(loop);
  Ran t(c, s.server.url("/"));
  EXPECT_EQ(t.sum(), "302 gone after 10, count");
  EXPECT_EQ(t.end.result, GHCLI_OK);
  EXPECT_EQ(s.asked.size(), 11u);

  GHCLI_RedirectPolicy none;
  ghcli_redirect_policy_default(&none);
  none.count = 0;
  const Change with = [&](GHCLI_RequestOptions & o) { o.redirect = &none; };
  EXPECT_EQ(Ran(c, s.server.url("/"), with).sum(), "302 gone after 0, count")
      << "[check: redirect-own-policy]";
  GHCLI_ClientConfig cfg = config();
  cfg.redirect.count = 2;
  Client two(loop, cfg);
  EXPECT_EQ(Ran(two, s.server.url("/")).sum(), "302 gone after 2, count");
}

TEST(ClientRedirect, ToCleartextOnlyIfAllowed) {
  Loop loop;
  Site clear(loop, [](const Asked &) { return HELLO; });
  TlsSide side("server");
  Site s(loop, first_to(302, clear.server.url("/")), &side);
  GHCLI_ClientConfig cfg = trusting();
  Client c(loop, cfg);
  EXPECT_EQ(Ran(c, s.server.url("/")).sum(), "302 gone after 0, downgrade");
  EXPECT_EQ(clear.asked.size(), 0u);
  cfg.redirect.allow_downgrade = 1;
  Client lax(loop, cfg);
  EXPECT_EQ(Ran(lax, s.server.url("/")).sum(), "200 hello after 1, none");
}

TEST(ClientRedirect, EachPlaceIsJudged) {
  Loop loop;
  Site s(loop, first_to(302, "/no"));
  GHCLI_ClientConfig cfg = config();
  cfg.allow = [](void *, const GHCLI_Url * u) {
    return static_cast<int>(std::strcmp(u->path, "/no") != 0);
  };
  Client c(loop, cfg);
  Ran t(c, s.server.url("/"));
  EXPECT_EQ(t.why(), "policy receiving 2 -") << "[check: redirect-allow]";
  EXPECT_EQ(t.status, 0);
  EXPECT_EQ(s.asked.size(), 1u);

  // An address that is outside of the rule is not dialed, wherever it came from.
  Site inward(loop, first_to(302, "http://10.0.0.1/"));
  Client open(loop);
  const GNIO_AddressRule local = {GNIO_ADDRESS_LOOPBACK};
  Ran in(open, inward.server.url("/"),
      [&](GHCLI_RequestOptions & o) { o.address_rule = &local; });
  EXPECT_EQ(in.end.cause, GHCLI_CAUSE_POLICY);
  EXPECT_EQ(in.end.processed, GHCLI_PROCESSED_YES) << "the first place answered";
}

TEST(ClientRedirect, TheApplicationMaySayNo) {
  Loop loop;
  Site s(loop, [](const Asked & a) {
    return a.line.find("/second") != std::string::npos ? to(307, "/third")
                                                       : to(303, "/second");
  });
  Client c(loop);
  static std::string steps;
  steps.clear();
  Ran t(c, s.server.url("/"), [](GHCLI_RequestOptions & o) {
    post(o);
    o.handler.on_redirect = [](void *, GHCLI_Request * r, const GHCLI_Redirect * w) {
      GHTTP_Field f;
      EXPECT_EQ(ghttp_headers_at(w->fields, 0, &f), GHTTP_OK);
      EXPECT_EQ(w->from, ghcli_request_url(r));
      steps += std::to_string(w->number) + " " + std::to_string(w->status) + " " +
          w->from->path + " " + w->method + " " + w->to->path + " " + f.value +
          (w->other_origin ? " other; " : "; ");
      return static_cast<int>(w->number < 2);
    };
  });
  EXPECT_EQ(steps, "1 303 / GET /second /second; 2 307 /second GET /third /third; ");
  EXPECT_EQ(t.sum(), "307 gone after 1, declined") << "[check: redirect-declined]";
  EXPECT_EQ(s.asked.size(), 2u);
}

TEST(ClientRedirect, AnEndFromInsideTheQuestion) {
  for (const bool release : {false, true}) {
    SCOPED_TRACE(release);
    Loop loop;
    Site s(loop, first_to(302, "/next"));
    Client c(loop);
    Url u(s.server.url("/"));
    Told t;
    static Told * told;
    static bool gone;
    told = &t;
    gone = release;
    GHCLI_RequestOptions o = t.options(u);
    o.handler.on_redirect = [](void *, GHCLI_Request * r, const GHCLI_Redirect *) {
      if (gone) {
        told->release();
      } else {
        EXPECT_EQ(ghcli_request_cancel(r), GHCLI_OK);
      }
      return 1;
    };
    t.start(c, o);
    if (release) {
      loop.run_for(100);
      EXPECT_EQ(t.ends, 0);
    } else {
      ASSERT_TRUE(t.finish(loop));
      EXPECT_EQ(t.end.cause, GHCLI_CAUSE_CANCELED);
      t.release();
    }
    EXPECT_EQ(t.status, 0);
    c.destroy();
  }
}

TEST(ClientRedirect, StreamedContentStartsOverOrIsNotSent) {
  Loop loop;
  Site s(loop, first_to(307, "/next"));
  for (const int can : {0, 1, 2}) { // no on_rewind, one that says no, one that says yes
    SCOPED_TRACE(can);
    s.asked.clear();
    Client c(loop);
    Url u(s.server.url("/"));
    Told t;
    if (can > 0) {
      t.on_rewind = [can] { return can - 1; };
    }
    t.on_room = [&] {
      size_t taken = 0;
      EXPECT_EQ(ghcli_request_send(t.r, "order", 5, 1, &taken), GHCLI_OK);
      EXPECT_EQ(taken, 5u);
    };
    GHCLI_RequestOptions o = t.options(u);
    o.method = "PUT";
    o.content_kind = GHCLI_CONTENT_STREAMED;
    t.start(c, o);
    ASSERT_TRUE(t.finish(loop));
    if (can == 2) {
      EXPECT_EQ(t.status, 200);
      ASSERT_EQ(s.asked.size(), 2u);
      EXPECT_EQ(s.asked[1].body, "5\r\norder\r\n");
    } else {
      EXPECT_EQ(t.status, 307);
      EXPECT_EQ(t.end.redirect_stop, GHCLI_REDIRECT_CONTENT)
          << "[check: redirect-rewind-asked]";
      EXPECT_EQ(s.asked.size(), 1u);
    }
    t.release();
  }
}

TEST(ClientRedirect, OneThatCameBeforeTheContentWasSent) {
  Loop loop;
  Server s(loop, [](Peer & p) {
    if (p.asked() && p.stage == 0) {
      p.stage = 1;
      p.write(p.seen.find("/next") != std::string::npos ? std::string(HELLO)
                                                        : to(303, "/next"));
    }
  });
  Client c(loop);
  Url u(s.url("/"));
  Told t;
  t.on_room = [&] {
    if (t.rooms == 1) {
      size_t taken = 0;
      EXPECT_EQ(ghcli_request_send(t.r, "ord", 3, 0, &taken), GHCLI_OK);
    }
  };
  GHCLI_RequestOptions o = t.options(u);
  o.method = "POST";
  o.content_kind = GHCLI_CONTENT_STREAMED;
  t.start(c, o);
  ASSERT_TRUE(t.finish(loop));
  EXPECT_EQ(t.status, 200);
  EXPECT_EQ(s.peers.size(), 2u) << "half a request is on the first";
  EXPECT_EQ(s.peers.at(1).seen.find("GET /next "), 0u);
  size_t taken = 9;
  EXPECT_EQ(ghcli_request_send(t.r, "er", 2, 1, &taken), GHCLI_ERR_INVALID);
}

TEST(ClientRedirect, LongContentOfOneIsNotWaitedFor) {
  Loop loop;
  Site s(loop, [](const Asked & a) {
    return a.line.find(" / ") != std::string::npos
        ? "HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 100000000\r\n\r\ngo"
        : std::string(HELLO);
  });
  Client c(loop);
  EXPECT_EQ(Ran(c, s.server.url("/")).sum(), "200 hello after 1, none");
  EXPECT_EQ(s.server.peers.size(), 2u);
}

TEST(ClientRedirect, RetriesAreCountedAnewAtEachPlace) {
  Loop loop;
  std::vector<std::string> said;
  Site s(loop, [&](const Asked & a) {
    said.push_back(a.line);
    const bool again = said.size() > 1 && said[said.size() - 2] == a.line;
    return !again ? "HTTP/1.1 421 Misdirected Request\r\nContent-Length: 0\r\n\r\n"
        : a.line.find(" / ") != std::string::npos ? to(302, "/next")
                                                  : HELLO;
  });
  Client c(loop);
  Ran t(c, s.server.url("/"));
  EXPECT_EQ(t.sum(), "200 hello after 1, none") << "[check: redirect-retries-anew]";
  EXPECT_EQ(t.end.attempts, 4u);
}

TEST(ClientRedirect, FetchSaysWhereItCameFrom) {
  Loop loop;
  Site s(loop, first_to(301, "/next"));
  Client c(loop);
  Url u(s.server.url("/"));
  GHCLI_RequestOptions o;
  std::memset(&o, 0, sizeof o);
  o.url = u.u;
  std::string got;
  ASSERT_EQ(ghcli_fetch(
                c.c, loop.gcu, &o, 100,
                [](void * user, const GHCLI_Fetched * f) {
                  *static_cast<std::string *>(user) = std::to_string(f->status) + " " +
                      f->url->path + " " +
                      std::string(reinterpret_cast<const char *>(f->content), f->content_len);
                },
                &got, nullptr),
      GHCLI_OK);
  ASSERT_TRUE(loop.until([&] { return !got.empty(); }));
  EXPECT_EQ(got, "200 /next hello");
}

TEST(ClientRedirect, PoliciesThatCannotBeUsedAreRefused) {
  Loop loop;
  GHCLI_ClientConfig cfg = config();
  cfg.redirect.count = GHCLI_REDIRECT_COUNT_MAX + 1;
  GHCLI_Client * none = nullptr;
  const char * why = nullptr;
  EXPECT_EQ(ghcli_client_create(&cfg, &none, &why), GHCLI_ERR_INVALID);
  EXPECT_STREQ(why, "redirect.count");
  Client c(loop);
  Url u("http://127.0.0.1/");
  Told t;
  GHCLI_RequestOptions o = t.options(u);
  o.redirect = &cfg.redirect;
  EXPECT_EQ(ghcli_request_create(c.c, &o, &t.r), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_request_url(nullptr), nullptr);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

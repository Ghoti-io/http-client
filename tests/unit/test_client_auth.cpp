/**
 * @file
 *
 * Requests to servers that ask who it is, over sockets.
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

using namespace page;

namespace {

const char DIGEST[] = "Digest realm=\"r\", qop=\"auth\", algorithm=SHA-256, nonce=\"n1\"";

std::string no(const std::string & challenge) {
  return "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: " + challenge +
      "\r\nContent-Length: 4\r\n\r\nwho?";
}

std::string to(const std::string & place) {
  return "HTTP/1.1 307 Elsewhere\r\nLocation: " + place + "\r\nContent-Length: 0\r\n\r\n";
}

// The value of `Authorization`, or nothing.
std::string who(const Asked & a) {
  const std::string name = "\r\nAuthorization: ";
  const size_t at = a.head.find(name);
  if (at == std::string::npos) {
    return "";
  }
  const size_t from = at + name.size();
  EXPECT_EQ(a.head.find(name, from), std::string::npos) << "two of them";
  return a.head.substr(from, a.head.find("\r\n", from) - from);
}

// Says hello to whoever has the one answer.
std::function<std::string(const Asked &)> wants(
    const std::string & challenge, const std::string & answer) {
  return [=](const Asked & a) { return who(a) == answer ? HELLO : no(challenge); };
}

struct Store {
  GHCLI_Credentials * s = nullptr;
  Store() {
    EXPECT_EQ(ghcli_credentials_create(nullptr, &s), GHCLI_OK);
  }
  Store(const std::string & origin, const char * name, const char * password, int ahead = 0) :
      Store() {
    add(origin, name, password, ahead);
  }
  ~Store() {
    ghcli_credentials_release(s);
  }
  void add(const std::string & origin, const char * name, const char * password, int ahead = 0) {
    Url u(origin);
    GHCLI_Credential c{};
    c.origin = u.u;
    c.username = name;
    c.password = password;
    c.ahead = ahead;
    EXPECT_EQ(ghcli_credentials_add(s, &c), GHCLI_OK);
  }
};

GHCLI_ClientConfig with(const Store & s) {
  GHCLI_ClientConfig c = config();
  c.credentials = s.s;
  return c;
}

using Change = std::function<void(GHCLI_RequestOptions &)>;

struct Ran : Told {
  std::string offered;
  int asked = 0;
  bool answers = true;
  std::string name = "a", password = "b";
  Ran() = default;
  Ran(Client & c, const std::string & url, const Change & more = {}) {
    go(c, url, more);
  }
  void go(Client & c, const std::string & url, const Change & more = {}) {
    Url u(url);
    GHCLI_RequestOptions o = options(u);
    if (more) {
      more(o);
    }
    start(c, o);
    EXPECT_TRUE(finish(c.loop));
  }
  static int on_challenge(void * user, GHCLI_Request * r, const GHCLI_Challenged * c,
      GHCLI_Credential * out) {
    Ran * me = static_cast<Ran *>(static_cast<Told *>(user));
    me->asked++;
    EXPECT_TRUE(ghcli_url_origin_equal(c->url, ghcli_request_url(r)));
    for (size_t i = 0; i < c->challenge_count; i++) {
      me->offered += std::string(ghcli_auth_scheme_string(c->challenges[i].scheme)) + ":" +
          c->challenges[i].realm + " ";
    }
    me->offered += ghcli_auth_scheme_string(c->refused);
    out->username = me->name.c_str();
    out->password = me->password.c_str();
    return me->answers;
  }
  std::string sum() const {
    return std::to_string(status) + " " + body + " in " + std::to_string(end.attempts) + ", " +
        ghcli_auth_scheme_string(end.auth);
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

} // namespace

TEST(ClientAuth, AChallengeIsAnsweredOnTheSameConnection) {
  Loop loop;
  Site site(loop, wants("Basic realm=\"r\"", "Basic YTpi"));
  Store store(site.server.url("/"), "a", "b");
  Client c(loop, with(store));
  Ran t(c, site.server.url("/x/1"));
  EXPECT_EQ(t.sum(), "200 hello in 2, basic") << "[check: challenge-answered]";
  EXPECT_EQ(site.server.peers.size(), 1u);
  EXPECT_EQ(t.end.processed, GHCLI_PROCESSED_YES);
  Ran below(c, site.server.url("/x/2"));
  EXPECT_EQ(below.sum(), "200 hello in 1, basic");
  Ran above(c, site.server.url("/"));
  EXPECT_EQ(above.sum(), "200 hello in 2, basic");
}

TEST(ClientAuth, AWrongAnswerIsNotRepeated) {
  Loop loop;
  Site site(loop, [](const Asked &) { return no("Basic realm=\"r\""); });
  Store store(site.server.url("/"), "a", "wrong");
  Client c(loop, with(store));
  Ran t(c, site.server.url("/"));
  EXPECT_EQ(t.sum(), "401 who? in 2, basic") << "[check: refused-told]";
  EXPECT_EQ(t.end.cause, GHCLI_CAUSE_NONE);
  // The next request does not send it unasked.
  Ran next(c, site.server.url("/"));
  EXPECT_EQ(who(site.asked.at(2)), "") << "[check: refused-forgotten]";
  EXPECT_EQ(next.sum(), "401 who? in 2, basic");
}

TEST(ClientAuth, SentAheadAndRefusedItIsSentOnce) {
  Loop loop;
  Site site(loop, [](const Asked &) { return no("Basic realm=\"r\""); });
  Store store(site.server.url("/"), "a", "wrong", 1);
  Client c(loop, with(store));
  Ran t(c, site.server.url("/"));
  EXPECT_EQ(t.sum(), "401 who? in 1, basic");
}

TEST(ClientAuth, DigestIsRenewedOnceWhenItsNonceHasAged) {
  Loop loop;
  int n = 1;
  bool always_aged = false;
  Site site(loop, [&](const Asked & a) -> std::string {
    if (!always_aged && who(a).find("nonce=\"n" + std::to_string(n) + "\"") != std::string::npos) {
      return HELLO;
    }
    n += always_aged;
    return no("Digest realm=\"r\", qop=\"auth\", algorithm=SHA-256, nonce=\"n" +
        std::to_string(n) + "\"" + (who(a).empty() ? "" : ", stale=true"));
  });
  Store store(site.server.url("/"), "a", "b");
  Client c(loop, with(store));
  EXPECT_EQ(Ran(c, site.server.url("/")).sum(), "200 hello in 2, digest");
  EXPECT_EQ(Ran(c, site.server.url("/")).sum(), "200 hello in 1, digest");
  EXPECT_NE(who(site.asked.back()).find("nc=00000002"), std::string::npos);
  n = 2;
  EXPECT_EQ(Ran(c, site.server.url("/")).sum(), "200 hello in 2, digest");
  always_aged = true;
  EXPECT_EQ(Ran(c, site.server.url("/")).sum(), "401 who? in 3, digest")
      << "[check: aged-once]";
}

TEST(ClientAuth, AServerThatCannotProveItselfFailsIt) {
  Loop loop;
  Site site(loop, [&](const Asked & a) -> std::string {
    return who(a).empty() ? no(DIGEST)
                          : "HTTP/1.1 200 OK\r\nAuthentication-Info: rspauth=\"0\"\r\n"
                            "Content-Length: 5\r\n\r\nhello";
  });
  Store store(site.server.url("/"), "a", "b");
  Client c(loop, with(store));
  Ran t(c, site.server.url("/"));
  EXPECT_EQ(t.why(), "protocol receiving 2 -") << "[check: proof-looked-at]";
  EXPECT_EQ(t.status, 0);
}

TEST(ClientAuth, ContentGoesAgain) {
  Loop loop;
  Site site(loop, wants("Basic realm=\"r\"", "Basic YTpi"));
  Store store(site.server.url("/"), "a", "b");
  Client c(loop, with(store));
  Ran t(c, site.server.url("/"), [](GHCLI_RequestOptions & o) {
    o.method = "POST";
    o.content_kind = GHCLI_CONTENT_BYTES;
    o.content = "order";
    o.content_length = 5;
    o.once = 1;
  });
  EXPECT_EQ(t.sum(), "200 hello in 2, basic");
  EXPECT_EQ(site.asked.at(1).body, "order");
  // What the application sends cannot, without `on_rewind`.
  store.add(site.server.url("/"), "a", "b");
  Told s;
  Url u(site.server.url("/"));
  GHCLI_RequestOptions o = s.options(u);
  o.method = "POST";
  o.content_kind = GHCLI_CONTENT_LENGTH;
  o.content_length = 5;
  s.on_room = [&] {
    size_t n = 0;
    EXPECT_EQ(ghcli_request_send(s.r, "order", 5, 1, &n), GHCLI_OK);
  };
  s.start(c, o);
  ASSERT_TRUE(s.finish(loop));
  EXPECT_EQ(s.status, 401) << "[check: challenge-content]";
}

TEST(ClientAuth, AFieldOfTheApplicationsOwnIsLeftAlone) {
  Loop loop;
  Site site(loop, [](const Asked &) { return no("Basic realm=\"r\""); });
  Store store(site.server.url("/"), "a", "b", 1);
  Client c(loop, with(store));
  static const GHCLI_Field own[] = {field("authorization", "Mine x")};
  Ran t(c, site.server.url("/"), [](GHCLI_RequestOptions & o) {
    o.fields = own;
    o.field_count = 1;
    o.handler.on_challenge = Ran::on_challenge;
  });
  EXPECT_EQ(t.sum(), "401 who? in 1, none") << "[check: own-answer]";
  EXPECT_EQ(site.asked.size(), 1u);
}

TEST(ClientAuth, TheApplicationIsAskedOnce) {
  Loop loop;
  Site site(loop, wants("Basic realm=\"r\", Bearer", "Basic YTpi"));
  Client c(loop);
  const Change ask = [](GHCLI_RequestOptions & o) {
    o.handler.on_challenge = Ran::on_challenge;
  };
  Ran t(c, site.server.url("/"), ask);
  EXPECT_EQ(t.sum(), "200 hello in 2, basic") << "[check: application-asked]";
  EXPECT_EQ(t.offered, "basic:r bearer: none");
  Ran next(c, site.server.url("/"));
  EXPECT_EQ(next.sum(), "401 who? in 1, none") << "it was for the first only";
  Ran wrong;
  wrong.password = "wrong";
  wrong.go(c, site.server.url("/"), ask);
  EXPECT_EQ(wrong.sum() + " " + std::to_string(wrong.asked), "401 who? in 2, basic 1")
      << "[check: application-asked-once]";
  Ran unwilling;
  unwilling.answers = false;
  unwilling.go(c, site.server.url("/"), ask);
  EXPECT_EQ(unwilling.sum(), "401 who? in 1, none");
  Ran bad;
  bad.name = "a\n";
  bad.go(c, site.server.url("/"), ask);
  EXPECT_EQ(bad.why(), "policy receiving 2 -");
}

TEST(ClientAuth, TheApplicationIsToldWhatWasRefused) {
  Loop loop;
  Site site(loop, wants("Basic realm=\"r\"", "Basic YTpi"));
  Store store(site.server.url("/"), "a", "wrong");
  Client c(loop, with(store));
  Ran t(c, site.server.url("/"),
      [](GHCLI_RequestOptions & o) { o.handler.on_challenge = Ran::on_challenge; });
  EXPECT_EQ(t.sum(), "200 hello in 3, basic");
  EXPECT_EQ(t.offered, "basic:r basic");
}

TEST(ClientAuth, ARequestsStoreIsInPlaceOfTheClients) {
  Loop loop;
  Site site(loop, wants("Basic realm=\"r\"", "Basic YTpi"));
  Store theirs(site.server.url("/"), "someone", "else", 1), own(site.server.url("/"), "a", "b", 1);
  Client c(loop, with(theirs));
  Ran t(c, site.server.url("/"), [&](GHCLI_RequestOptions & o) { o.credentials = own.s; });
  EXPECT_EQ(t.sum(), "200 hello in 1, basic") << "[check: own-store]";
  EXPECT_EQ(Ran(c, site.server.url("/")).status, 401);
}

TEST(ClientAuth, NothingGoesToAnotherOriginNorBackFromIt) {
  Loop loop;
  std::string first, second;
  Site b(loop, [&](const Asked &) { return to(first + "back"); });
  Site a(loop, [&](const Asked & q) {
    return q.line.find("/back") != std::string::npos ? no("Basic realm=\"r\"") : to(second);
  });
  first = a.server.url("/");
  second = b.server.url("/");
  Store store(first, "a", "b", 1);
  store.add(second, "c", "d", 1);
  Client c(loop, with(store));
  Ran t(c, first);
  EXPECT_EQ(who(a.asked.at(0)), "Basic YTpi");
  EXPECT_EQ(who(b.asked.at(0)), "") << "[check: store-stays]";
  EXPECT_EQ(who(a.asked.at(1)), "");
  EXPECT_EQ(t.sum(), "401 who? in 3, none");
}

TEST(ClientAuth, ARedirectAtTheOriginKeepsIt) {
  Loop loop;
  Site site(loop, [](const Asked & a) {
    return who(a).empty() ? no("Basic realm=\"r\"")
        : a.line.find("/next") == std::string::npos ? to("/next")
                                                    : std::string(HELLO);
  });
  Client c(loop);
  Ran t(c, site.server.url("/x/"),
      [](GHCLI_RequestOptions & o) { o.handler.on_challenge = Ran::on_challenge; });
  EXPECT_EQ(t.sum(), "200 hello in 4, basic");
  EXPECT_EQ(t.asked, 1) << "it is known already";
}

TEST(ClientAuth, NoSecretGoesOutInTheOpen) {
  Loop loop;
  Site site(loop, wants("Basic realm=\"r\"", "Basic YTpi"));
  Names names("127.0.0.1");
  const std::string place = "http://a.example:" + std::to_string(site.server.port) + "/";
  Store ahead(place, "a", "b", 1), waits(place, "a", "b"), none;
  static const GHCLI_Field secret[] = {field("X-Key", "k", 1)}, open[] = {field("X-Key", "k")},
                           own[] = {field("Authorization", "Mine x")};
  struct Case {
    const char * name;
    const Store * store;
    const GHCLI_Field * fields;
    const char * why;
    size_t asked;
  };
  const Case cases[] = {{"nothing", &none, nullptr, "none receiving 2 -", 1},
      {"a field", &none, open, "none receiving 2 -", 1},
      {"a secret field", &none, secret, "insecure queued 0 -", 0},
      {"authorization", &none, own, "insecure queued 0 -", 0},
      {"sent ahead", &ahead, nullptr, "insecure queued 0 -", 0},
      {"asked for", &waits, nullptr, "insecure receiving 2 -", 1}};
  for (const bool allowed : {false, true}) {
    for (const Case & one : cases) {
      SCOPED_TRACE(std::string(one.name) + (allowed ? ", allowed" : ""));
      site.asked.clear();
      GHCLI_ClientConfig cfg = with(*one.store);
      cfg.resolver = &names.r;
      const char * const origins[] = {"http://other.example/", place.c_str()};
      cfg.cleartext_origins = origins;
      cfg.cleartext_origin_count = allowed ? 2 : 1;
      Client c(loop, cfg);
      Ran t(c, place, [&](GHCLI_RequestOptions & o) {
        o.fields = one.fields;
        o.field_count = one.fields ? 1 : 0;
      });
      EXPECT_EQ(t.why(), allowed ? "none receiving 2 -" : one.why) << "[check: in-the-open]";
      if (!allowed) {
        EXPECT_EQ(site.asked.size(), one.asked);
        EXPECT_EQ(t.end.result, t.end.cause ? GHCLI_ERR_REFUSED : GHCLI_OK);
      }
    }
  }
}

TEST(ClientAuth, ThisMachineIsNotInTheOpen) {
  Loop loop;
  Site site(loop, wants("Basic realm=\"r\"", "Basic YTpi"));
  for (const char * host : {"localhost", "a.localhost", "127.0.0.1"}) {
    const std::string place =
        std::string("http://") + host + ":" + std::to_string(site.server.port) + "/";
    Store store(place, "a", "b", 1);
    Client c(loop, with(store));
    EXPECT_EQ(Ran(c, place).sum(), "200 hello in 1, basic") << host << " [check: this-machine]";
  }
}

TEST(ClientAuth, WhatIsNoOriginIsRefused) {
  const char * const bad[] = {"https://a.example/"};
  const char * const worse[] = {"a.example"};
  for (const char * const * origins : {bad, worse}) {
    GHCLI_ClientConfig cfg = config();
    cfg.cleartext_origins = origins;
    cfg.cleartext_origin_count = 1;
    GHCLI_Client * c = nullptr;
    const char * why = nullptr;
    EXPECT_EQ(ghcli_client_create(&cfg, &c, &why), GHCLI_ERR_INVALID);
    EXPECT_STREQ(why, "cleartext_origins has something that is no http: URL");
  }
}

TEST(ClientAuth, EveryAllocationMayFail) {
  Loop loop;
  Site site(loop, [](const Asked & a) {
    return who(a).empty() ? no(DIGEST)
                          : "HTTP/1.1 200 OK\r\nAuthentication-Info: nextnonce=\"n2\"\r\n"
                            "Content-Length: 5\r\n\r\nhello";
  });
  bool whole = false;
  int told = 0;
  for (long at = 0; !whole; at++) {
    ASSERT_LT(at, 1000);
    counting_allocator::Counting memory;
    memory.fail_at = at;
    GHCLI_ClientConfig cfg = config();
    cfg.allocator = &memory.allocator;
    const char * const origins[] = {"http://other.example/"};
    cfg.cleartext_origins = origins;
    cfg.cleartext_origin_count = 1;
    GHCLI_Client * c = nullptr;
    const GHCLI_Result made = ghcli_client_create(&cfg, &c, nullptr);
    if (made != GHCLI_OK) {
      EXPECT_EQ(made, GHCLI_ERR_OOM) << at;
    } else {
      Ran t;
      Url u(site.server.url("/"));
      GHCLI_RequestOptions o = t.options(u);
      o.handler.on_challenge = Ran::on_challenge;
      const GHCLI_Result r = ghcli_request_create(c, &o, &t.r);
      if (r == GHCLI_OK && ghcli_request_start(t.r, loop.gcu) == GHCLI_OK) {
        ASSERT_TRUE(t.finish(loop)) << at;
        if (t.end.result == GHCLI_OK) {
          EXPECT_EQ(t.sum(), "200 hello in 2, digest") << at;
          whole = memory.fail_at.load() >= 0; // Nothing was refused.
        } else {
          EXPECT_EQ(t.end.cause, GHCLI_CAUSE_MEMORY) << at << " [check: auth-memory-told]";
          told++;
        }
      } else {
        EXPECT_EQ(r, GHCLI_ERR_OOM) << at;
      }
      t.release();
      ASSERT_TRUE(loop.until([&] { return ghcli_client_destroy(c) == GHCLI_OK; }))
          << at << " [check: auth-memory-leak] its budget is not empty";
    }
    EXPECT_EQ(memory.allocations.load(), memory.frees.load()) << at;
    EXPECT_EQ(memory.Damaged(), 0u) << at;
  }
  EXPECT_GT(told, 5);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

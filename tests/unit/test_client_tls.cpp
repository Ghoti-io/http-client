/**
 * @file
 *
 * Requests over TLS: which servers are trusted, what they are shown, what is resumed,
 * and how each failure is told.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-client/http-client.h>

#include <cstdlib>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "client_world.h"
#include "counting_allocator.h"
#include "environment.h"
#include "tls_side.h"

#include "../../src/client/internal.h"

using namespace page;

namespace {

/** The settings of a client that trusts the tests' authority. */
GHCLI_ClientConfig trusting() {
  GHCLI_ClientConfig c;
  ghcli_client_config_default(&c);
  c.tls.trust = GHCLI_TLS_TRUST_GIVEN;
  c.tls.trust_store = root();
  return c;
}

/** A server that says hello once for each connection, and the loop it is on. */
struct Site {
  Loop loop;
  TlsSide side;
  Server server;
  explicit Site(const std::string & name,
      const std::function<void(GTLS_ContextConfig &)> & change = nullptr,
      const std::function<void(Peer &)> & answer = always(HELLO_ONCE),
      const char * ip = "127.0.0.1") :
      side(name, change), server(loop, answer, ip, side.endpoint) {}

  /** One request, to its end. */
  void visit(Client & c, Told & t, const std::string & host = "127.0.0.1") {
    Url u(server.url("/", host));
    t.start(c, t.options(u));
    ASSERT_TRUE(t.finish(loop));
    t.release();
  }
};

/** The number of the identity it chooses, from 1; 0 for none. */
size_t chosen(const Client & c, const Url & u) {
  const size_t any = ghcli_tls_choose(c.c->now->tls, u.u, GHCLI_PROTOCOL_ANY);
  EXPECT_EQ(ghcli_tls_choose(c.c->now->tls, u.u, GHCLI_PROTOCOL_HTTP1), any + 1);
  EXPECT_EQ(ghcli_tls_choose(c.c->now->tls, u.u, GHCLI_PROTOCOL_HTTP2), any + 2);
  return any / 3;
}

const GTLS_Suite kChaCha[] = {GTLS_SUITE_CHACHA20_POLY1305_SHA256};

void only12(GTLS_ContextConfig & c) {
  c.versions = GTLS_VERSION_TLS12;
}

} // namespace

// ---- Trust -----------------------------------------------------------------------------

TEST(ClientTls, ARequestAndItsResponseGoOverIt) {
  for (const unsigned version : {0x0304u, 0x0303u}) {
    SCOPED_TRACE(version);
    Site site("server", version == 0x0303 ? only12
                                          : std::function<void(GTLS_ContextConfig &)>());
    Client c(site.loop, trusting());
    Told t;
    site.visit(c, t);
    EXPECT_EQ(t.why(), "none receiving 2 -") << t.end.tls.failure;
    EXPECT_EQ(t.body, "hello");
    EXPECT_EQ(t.end.tls.version, version);
    EXPECT_NE(t.end.tls.suite, 0);
    EXPECT_EQ(t.end.tls.resumed, 0);
    EXPECT_EQ(t.end.tls.failure, GTLS_OK);
    EXPECT_EQ(t.end.tls.client_auth, GTLS_CLIENT_AUTH_NOT_REQUESTED);
    EXPECT_EQ(site.server.peers.at(0).seen.find("GET / HTTP/1.1\r\n"), 0u);
  }
}

TEST(ClientTls, AConnectionIsKeptOverItAndClosedInOrder) {
  Site site("server", nullptr, always(HELLO));
  Client c(site.loop, trusting());
  for (int i = 0; i < 3; i++) {
    Told t;
    site.visit(c, t);
    EXPECT_EQ(t.why(), "none receiving 2 -");
    EXPECT_EQ(t.end.reused, i > 0);
    EXPECT_EQ(t.end.tls.version, 0x0304u) << "told of a kept one too";
  }
  EXPECT_EQ(site.server.peers.size(), 1u);
  c.destroy();
  EXPECT_TRUE(site.server.peers.at(0).eof) << "with its close_notify";
}

TEST(ClientTls, TheHostInTheUrlIsTheOneChecked) {
  struct Case {
    const char * host;
    const char * why;
    const char * sent; // as server_name
  };
  const Case cases[] = {{"server.test", "none receiving 2 -", "server.test"},
      {"server.test.", "none receiving 2 -", "server.test"},
      {"a.server.test", "none receiving 2 -", "a.server.test"},
      {"localhost", "none receiving 2 -", "localhost"},
      {"LOCALHOST.", "none receiving 2 -", "localhost"},
      {"127.0.0.1", "none receiving 2 -", ""},
      {"a.b.server.test", "cert-name securing 0 -", nullptr},
      {"app.localhost", "cert-name securing 0 -", nullptr},
      {"other.test", "cert-name securing 0 -", nullptr}};
  for (const Case & one : cases) {
    SCOPED_TRACE(one.host);
    Site site("server");
    Names names("127.0.0.1");
    GHCLI_ClientConfig cfg = trusting();
    cfg.resolver = &names.r;
    Client c(site.loop, cfg);
    Told t;
    site.visit(c, t, one.host);
    EXPECT_EQ(t.why(), one.why) << "[check: tls-host-checked]";
    if (one.sent != nullptr) {
      ASSERT_EQ(site.server.peers.size(), 1u);
      EXPECT_EQ(site.server.peers[0].name, one.sent);
    }
  }
}

TEST(ClientTls, AnIPv6AddressIsCheckedToo) {
  Site site("server", nullptr, always(HELLO), "::1");
  Client c(site.loop, trusting());
  Told t;
  site.visit(c, t, "[::1]");
  EXPECT_EQ(t.why(), "none receiving 2 -");
}

TEST(ClientTls, EachBadCertificateHasItsCauseAndNothingIsSent) {
  struct Case {
    const char * name;
    GHCLI_Cause cause;
  };
  const Case cases[] = {{"other", GHCLI_CAUSE_CERT_NAME},
      {"expired", GHCLI_CAUSE_CERT_EXPIRED}, {"future", GHCLI_CAUSE_CERT_NOT_YET_VALID},
      {"stranger", GHCLI_CAUSE_CERT_ISSUER}, {"misused", GHCLI_CAUSE_CERT_INVALID}};
  for (const Case & one : cases) {
    SCOPED_TRACE(one.name);
    Site site(one.name);
    Client c(site.loop, trusting());
    Told t;
    site.visit(c, t);
    EXPECT_STREQ(ghcli_cause_string(t.end.cause), ghcli_cause_string(one.cause))
        << "[check: tls-cause]";
    EXPECT_EQ(t.end.result, GHCLI_ERR_REFUSED);
    EXPECT_EQ(t.end.phase, GHCLI_PHASE_SECURING);
    EXPECT_EQ(t.end.processed, GHCLI_PROCESSED_NO);
    EXPECT_NE(t.end.tls.failure, GTLS_OK);
    EXPECT_NE(t.end.tls.alert_sent, 0u);
    EXPECT_EQ(t.status, 0);
    c.destroy();
    for (const Peer & p : site.server.peers) {
      EXPECT_EQ(p.seen, "");
    }
  }
}

TEST(ClientTls, TheSystemsRootsAreTheDefault) {
#ifdef _WIN32
  GTEST_SKIP() << "the system's roots are Windows's own store, which no variable names";
#endif
  ASSERT_EQ(set_environment("SSL_CERT_FILE", "tests/data/tls/root.der"), 0);
  {
    Site site("server");
    GHCLI_ClientConfig cfg;
    ghcli_client_config_default(&cfg);
    Client c(site.loop, cfg);
    Told t;
    site.visit(c, t);
    EXPECT_EQ(t.why(), "none receiving 2 -");
  }
  // A file without one certificate is a system without roots.
  ASSERT_EQ(set_environment("SSL_CERT_FILE", "/dev/null"), 0);
  GHCLI_Client * c = nullptr;
  const char * problem = nullptr;
  const GHCLI_Result r = ghcli_client_create(nullptr, &c, &problem);
  EXPECT_EQ(r, GHCLI_ERR_IO) << "[check: tls-no-roots]";
  EXPECT_NE(problem, nullptr);
  EXPECT_EQ(ghcli_client_destroy(c), GHCLI_OK);
  ASSERT_EQ(set_environment("SSL_CERT_FILE", nullptr), 0);
}

TEST(ClientTls, TheApplicationMayRefuseAServer) {
  Site site("server");
  GHCLI_ClientConfig cfg = trusting();
  int answer = 1;
  cfg.tls.max_sessions = 0;
  cfg.tls.peer_policy_user = &answer;
  cfg.tls.peer_policy = [](void * user, const GTLS_Conn *, const GTLS_PeerChain *) {
    return *static_cast<int *>(user);
  };
  Client c(site.loop, cfg);
  Told yes, no;
  site.visit(c, yes);
  EXPECT_EQ(yes.why(), "none receiving 2 -");
  answer = 0;
  site.visit(c, no);
  EXPECT_EQ(no.why(), "cert-policy securing 0 -") << "[check: tls-policy]";
}

// ---- The handshake -----------------------------------------------------------------------

TEST(ClientTls, AServerThatDoesNotSpeakItIsToldApart) {
  Loop loop;
  Server plain(loop, [](Peer & p) {
    p.write("HTTP/1.1 400 Bad Request\r\n\r\n");
    p.close();
  });
  Server closes(loop, [](Peer & p) { p.close(); });
  Client c(loop, trusting());
  for (Server * s : {&plain, &closes}) {
    Told t;
    Url u("https://127.0.0.1:" + std::to_string(s->port) + "/");
    t.start(c, t.options(u));
    ASSERT_TRUE(t.finish(loop));
    EXPECT_EQ(t.why(), "tls securing 0 -") << "[check: tls-closed-in-handshake]";
    EXPECT_EQ(t.end.result, GHCLI_ERR_IO);
  }
}

TEST(ClientTls, TheHandshakeIsTimedAndCanBeCanceled) {
  Loop loop;
  Server silent(loop, [](Peer &) {});
  Url u("https://127.0.0.1:" + std::to_string(silent.port) + "/");
  {
    GHCLI_ClientConfig cfg = trusting();
    cfg.timeouts.handshake_ms = 60;
    Client c(loop, cfg);
    Told t;
    t.start(c, t.options(u));
    ASSERT_TRUE(t.finish(loop));
    EXPECT_EQ(t.why(), "timeout securing 0 handshake_ms")
        << "[check: tls-handshake-timed]";
  }
  {
    Client c(loop, trusting());
    Told t;
    GHCLI_RequestOptions o = t.options(u);
    o.request_ms = 60;
    t.start(c, o);
    ASSERT_TRUE(t.finish(loop)) << "[check: tls-request-timed]";
    EXPECT_EQ(t.why(), "timeout securing 0 request_ms");
  }
  Client c(loop, trusting());
  Told t;
  silent.on_data = [&t](Peer &) { (void)ghcli_request_cancel(t.r); };
  t.start(c, t.options(u));
  ASSERT_TRUE(t.finish(loop));
  EXPECT_EQ(t.why(), "canceled securing 0 -");
}

TEST(ClientTls, TheVersionsAndSuitesAreTheApplicationsToSet) {
  Site site("server", only12);
  GHCLI_ClientConfig cfg = trusting();
  cfg.tls.versions = GTLS_VERSION_TLS13;
  {
    Client c(site.loop, cfg);
    Told t;
    site.visit(c, t);
    EXPECT_EQ(t.why(), "tls securing 0 -") << "[check: tls-versions]";
    EXPECT_NE(t.end.tls.alert_received + t.end.tls.alert_sent, 0u);
  }
  Site any("server");
  cfg = trusting();
  cfg.tls.suites = kChaCha;
  cfg.tls.suite_count = 1;
  {
    Client c(any.loop, cfg);
    Told t;
    any.visit(c, t);
    EXPECT_EQ(t.end.tls.suite, 0x1303) << "[check: tls-suites]";
  }
  // The preset has no ChaCha20-Poly1305, which NIST does not approve.
  ghcli_tls_nist_preset(&cfg.tls);
  EXPECT_EQ(cfg.tls.max_sessions, GHCLI_DEFAULT_MAX_SESSIONS);
  {
    Client c(any.loop, cfg);
    Told t;
    any.visit(c, t);
    EXPECT_EQ(t.why(), "none receiving 2 -");
    EXPECT_TRUE(t.end.tls.suite == 0x1301 || t.end.tls.suite == 0x1302)
        << t.end.tls.suite;
  }
  ghcli_tls_nist_preset(nullptr);
  ghcli_tls_settings_default(nullptr);
}

// Content that ends with the connection is whole only if TLS says so (RFC 9112 section
// 9.8).
TEST(ClientTls, AConnectionCutShortIsNotTheEndOfTheContent) {
  for (const bool cut : {false, true}) {
    SCOPED_TRACE(cut);
    Site site("server", nullptr, [cut](Peer & p) {
      if (p.stage == 0 && p.asked()) {
        p.stage = 1;
        p.write("HTTP/1.1 200 OK\r\n\r\npart");
        if (cut) {
          p.cut();
        } else {
          p.close();
        }
      }
    });
    Client c(site.loop, trusting());
    Told t;
    site.visit(c, t);
    EXPECT_EQ(t.body, "part");
    EXPECT_EQ(t.why(), cut ? "cut receiving 2 -" : "none receiving 2 -")
        << "[check: tls-cut-short]";
  }
}

// ---- Certificates of the client's -----------------------------------------------------------

namespace {

void required(GTLS_ContextConfig & c) {
  c.client_auth = GTLS_CLIENT_AUTH_REQUIRE;
}

GHCLI_TlsIdentity identity(const Pair & p, const char * host, uint16_t port) {
  GHCLI_TlsIdentity i;
  std::memset(&i, 0, sizeof i);
  i.host = host;
  i.port = port;
  i.chain = p.chain;
  i.chain_lens = p.lens;
  i.chain_count = 1;
  i.key = p.key;
  return i;
}

} // namespace

TEST(ClientIdentity, IsShownToItsOriginAndToNoOther) {
  for (const bool old : {false, true}) {
    SCOPED_TRACE(old);
    auto change = [old](GTLS_ContextConfig & c) {
      required(c);
      if (old) {
        only12(c);
      }
    };
    Site site("server", change);
    Pair mine("client");
    Names names("127.0.0.1");
    const GHCLI_TlsIdentity ids[] = {
        identity(mine, "Members.Server.Test", site.server.port)};
    GHCLI_ClientConfig cfg = trusting();
    cfg.resolver = &names.r;
    cfg.tls.identities = ids;
    cfg.tls.identity_count = 1;
    Client c(site.loop, cfg);
    Told in, out;
    site.visit(c, in, "members.server.test");
    EXPECT_EQ(in.why(), "none receiving 2 -");
    EXPECT_EQ(in.end.tls.client_auth, GTLS_CLIENT_AUTH_AUTHENTICATED);
    site.visit(c, out, "other.server.test");
    EXPECT_EQ(out.end.cause, GHCLI_CAUSE_TLS) << "[check: identity-elsewhere]";
    EXPECT_EQ(out.end.tls.client_auth, GTLS_CLIENT_AUTH_DECLINED_NONE_CONFIGURED);
    EXPECT_EQ(out.end.tls.failure, GTLS_ERR_ALERT);
    // certificate_required, or handshake_failure in TLS 1.2.
    EXPECT_EQ(out.end.tls.alert_received, old ? 40u : 116u);
    EXPECT_EQ(out.status, 0);
  }
}

TEST(ClientIdentity, OneTheServerRefusesIsToldAsSuch) {
  Site site("server", required);
  Pair stranger("stranger");
  const GHCLI_TlsIdentity ids[] = {identity(stranger, "127.0.0.1", site.server.port)};
  GHCLI_ClientConfig cfg = trusting();
  cfg.tls.identities = ids;
  cfg.tls.identity_count = 1;
  Client c(site.loop, cfg);
  Told t;
  site.visit(c, t);
  // In TLS 1.3 it hears of it only once it thinks the handshake is over.
  EXPECT_EQ(t.end.cause, GHCLI_CAUSE_TLS) << "[check: tls-fails-late]";
  EXPECT_NE(t.end.tls.alert_received, 0u);
}

TEST(ClientIdentity, MayBeAskedForAfterTheHandshake) {
  Site site("server",
      [](GTLS_ContextConfig & c) {
        c.versions = GTLS_VERSION_TLS13;
        c.post_handshake_auth = 1;
      },
      [](Peer & p) {
        if (p.stage == 0 && p.asked()) {
          p.stage = 1;
          GTLS_Result asked = GTLS_ERR_INTERNAL;
          EXPECT_EQ(gnio_conn_tls_request_client_auth(
                        p.conn, GTLS_CLIENT_AUTH_REQUIRE, &asked),
              GNIO_OK);
          EXPECT_EQ(asked, GTLS_OK) << "[check: identity-later]";
          if (asked != GTLS_OK) {
            p.abort();
          }
        } else if (p.stage == 1 && p.certified) {
          p.stage = 2;
          p.write(HELLO);
        }
      });
  Pair mine("client");
  const GHCLI_TlsIdentity ids[] = {identity(mine, "127.0.0.1", site.server.port)};
  GHCLI_ClientConfig cfg = trusting();
  cfg.tls.identities = ids;
  cfg.tls.identity_count = 1;
  Client c(site.loop, cfg);
  Told t;
  site.visit(c, t);
  EXPECT_EQ(t.why(), "none receiving 2 -");
  EXPECT_EQ(t.end.tls.client_auth, GTLS_CLIENT_AUTH_AUTHENTICATED);
}

TEST(ClientIdentity, IsMatchedByHostAndPort) {
  Loop loop;
  Pair mine("client");
  const GHCLI_TlsIdentity ids[] = {identity(mine, "one.test", 0),
      identity(mine, "*.wide.test", 0), identity(mine, "one.test", 8443),
      identity(mine, "192.0.2.1", 0), identity(mine, "2001:db8::1", 0),
      identity(mine, "deep.wide.test", 0)};
  GHCLI_ClientConfig cfg = trusting();
  cfg.tls.identities = ids;
  cfg.tls.identity_count = 6;
  Client c(loop, cfg);
  auto chosen = [&](const char * url) {
    Url u(url);
    return ::chosen(c, u);
  };
  EXPECT_EQ(chosen("https://one.test/a?b"), 1u);
  EXPECT_EQ(chosen("https://ONE.test."), 1u);
  EXPECT_EQ(chosen("https://one.test:8443"), 3u) << "[check: identity-port]";
  EXPECT_EQ(chosen("https://one.test:444"), 0u);
  EXPECT_EQ(chosen("https://x.one.test"), 0u);
  EXPECT_EQ(chosen("https://a.wide.test"), 2u);
  EXPECT_EQ(chosen("https://deep.wide.test"), 2u); // the first that fits
  EXPECT_EQ(chosen("https://a.b.wide.test"), 0u) << "[check: identity-one-label]";
  EXPECT_EQ(chosen("https://wide.test"), 0u);
  EXPECT_EQ(chosen("https://awide.test"), 0u);
  EXPECT_EQ(chosen("https://192.0.2.1"), 4u);
  EXPECT_EQ(chosen("https://192.0.2.2"), 0u);
  EXPECT_EQ(chosen("https://[2001:DB8:0::1]"), 5u);
}

TEST(ClientIdentity, MayBeChosenByTheApplication) {
  Loop loop;
  Pair mine("client");
  const GHCLI_TlsIdentity ids[] = {
      identity(mine, "one.test", 0), identity(mine, "two.test", 0)};
  GHCLI_ClientConfig cfg = trusting();
  cfg.tls.identities = ids;
  cfg.tls.identity_count = 2;
  size_t answer = 1;
  cfg.tls.choose_identity_user = &answer;
  cfg.tls.choose_identity = [](void * user, const GHCLI_Url * url) {
    EXPECT_STREQ(url->host, "one.test");
    return *static_cast<size_t *>(user);
  };
  Client c(loop, cfg);
  Url u("https://one.test/");
  EXPECT_EQ(chosen(c, u), 2u);
  answer = GHCLI_NO_IDENTITY;
  EXPECT_EQ(chosen(c, u), 0u);
  answer = 2; // there is no such one
  EXPECT_EQ(chosen(c, u), 0u) << "[check: identity-out-of-range]";
}

TEST(ClientTls, SettingsItCannotUseAreExplained) {
  Pair mine("client"), other("other");
  GHCLI_TlsIdentity id = identity(mine, "one.test", 0);
  auto refused = [&](const std::function<void(GHCLI_ClientConfig &)> & change) {
    GHCLI_ClientConfig cfg = trusting();
    cfg.tls.identities = &id;
    cfg.tls.identity_count = 1;
    change(cfg);
    GHCLI_Client * c = nullptr;
    const char * problem = nullptr;
    const GHCLI_Result r = ghcli_client_create(&cfg, &c, &problem);
    EXPECT_EQ(ghcli_client_destroy(c), GHCLI_OK);
    return r == GHCLI_ERR_INVALID && problem != nullptr;
  };
  EXPECT_FALSE(refused([](GHCLI_ClientConfig &) {}));
  EXPECT_TRUE(refused([](GHCLI_ClientConfig & c) { c.tls.trust_store = nullptr; }));
  EXPECT_TRUE(refused(
      [](GHCLI_ClientConfig & c) { c.tls.trust = static_cast<GHCLI_TlsTrust>(9); }));
  EXPECT_TRUE(refused([](GHCLI_ClientConfig & c) { c.tls.versions = 0; }));
  EXPECT_TRUE(refused([](GHCLI_ClientConfig & c) { c.tls.identities = nullptr; }));
  GCERT_TrustStore * empty = nullptr;
  ASSERT_EQ(gcert_trust_new(nullptr, nullptr, &empty), GCERT_OK);
  EXPECT_TRUE(refused([&](GHCLI_ClientConfig & c) { c.tls.trust_store = empty; }));
  gcert_trust_free(empty);
  // A fetch has to fit into the handshake that waits for it.
  auto fetching = [](uint32_t fetch_ms) {
    return [fetch_ms](GHCLI_ClientConfig & c) {
      c.tls.fetch_revocation = 1;
      c.tls.revocation_fetch.fetch_ms = fetch_ms;
      c.tls.revocation_fetch.url_ms = 100;
      c.timeouts.handshake_ms = 1000;
    };
  };
  EXPECT_FALSE(refused(fetching(999)));
  EXPECT_TRUE(refused(fetching(1000))) << "[check: fetch-within-handshake]";
  EXPECT_TRUE(refused(fetching(0)));
  for (const char * host : {"", "*", "*.", "a b", "one.test/", "one.test:80", "[::1]",
           "*.192.0.2.1", "u@one.test", "a.*.test", "01.2.3.4"}) {
    id.host = host;
    EXPECT_TRUE(refused([](GHCLI_ClientConfig &) {})) << host;
  }
  id = identity(mine, nullptr, 0);
  EXPECT_TRUE(refused([](GHCLI_ClientConfig &) {}));
  id = identity(mine, "one.test", 0);
  id.key = nullptr;
  EXPECT_TRUE(refused([](GHCLI_ClientConfig &) {}));
  id.key = other.key; // of another certificate
  EXPECT_TRUE(refused([](GHCLI_ClientConfig &) {}));
}

// ---- Sessions ---------------------------------------------------------------------------------

TEST(ClientSessions, TheNextConnectionResumes) {
  for (const bool old : {false, true}) {
    SCOPED_TRACE(old);
    Site site("server", old ? only12 : std::function<void(GTLS_ContextConfig &)>());
    Client c(site.loop, trusting());
    for (int i = 0; i < 4; i++) {
      Told t;
      site.visit(c, t);
      EXPECT_EQ(t.why(), "none receiving 2 -");
      EXPECT_EQ(t.end.tls.resumed, i > 0) << i << " [check: session-resumed]";
    }
  }
}

TEST(ClientSessions, AreNotKeptWhenNoneAreWanted) {
  Site site("server");
  GHCLI_ClientConfig cfg = trusting();
  cfg.tls.max_sessions = 0;
  Client c(site.loop, cfg);
  for (int i = 0; i < 2; i++) {
    Told t;
    site.visit(c, t);
    EXPECT_EQ(t.why(), "none receiving 2 -");
    EXPECT_EQ(t.end.tls.resumed, 0);
  }
}

TEST(ClientSessions, AreKeptByOriginAndIdentity) {
  Site site("server");
  Names names("127.0.0.1");
  GHCLI_ClientConfig cfg = trusting();
  cfg.resolver = &names.r;
  Client c(site.loop, cfg);
  GHCLI_Sessions * all = ghcli_tls_sessions(c.c->now->tls);
  ASSERT_NE(all, nullptr);
  Told t;
  site.visit(c, t, "a.server.test");
  ASSERT_GE(ghcli_sessions_count(all), 1u);
  const int64_t now = gnio_clock_unix_s(gnio_clock_system());
  const std::string port = std::to_string(site.server.port);
  Url same("https://a.server.test:" + port + "/x");
  Url host("https://b.server.test:" + port);
  Url other_port("https://a.server.test");
  EXPECT_EQ(ghcli_sessions_take(all, 0, host.u, now), nullptr)
      << "[check: session-host]";
  EXPECT_EQ(ghcli_sessions_take(all, 0, other_port.u, now), nullptr)
      << "[check: session-port]";
  EXPECT_EQ(ghcli_sessions_take(all, 1, same.u, now), nullptr)
      << "[check: session-identity]";
  GNIO_TlsSession * s = ghcli_sessions_take(all, 0, same.u, now);
  EXPECT_NE(s, nullptr);
  gnio_tls_session_release(s);
  // One past its time is dropped, not offered.
  Told again;
  site.visit(c, again, "a.server.test");
  ASSERT_GE(ghcli_sessions_count(all), 1u);
  EXPECT_EQ(ghcli_sessions_take(all, 0, same.u, now + 8 * 86400), nullptr)
      << "[check: session-expired]";
  EXPECT_EQ(ghcli_sessions_count(all), 0u);
}

TEST(ClientSessions, AreBoundedTheOldestGoingFirst) {
  Site site("server", only12); // one session a handshake
  Names names("127.0.0.1");
  GHCLI_ClientConfig cfg = trusting();
  cfg.resolver = &names.r;
  cfg.tls.max_sessions = 3;
  Client c(site.loop, cfg);
  GHCLI_Sessions * all = ghcli_tls_sessions(c.c->now->tls);
  const std::string port = std::to_string(site.server.port);
  // Three handshakes at once, so that none resumes another: two are kept. Only HTTP/1.1
  // is offered, as the later ones would otherwise wait to share the first's connection.
  {
    Told t[3];
    Url u("https://a.server.test:" + port);
    for (Told & one : t) {
      GHCLI_RequestOptions o = one.options(u);
      o.protocol = GHCLI_PROTOCOL_HTTP1;
      one.start(c, o);
    }
    for (Told & one : t) {
      ASSERT_TRUE(one.finish(site.loop));
      EXPECT_EQ(one.end.tls.resumed, 0);
    }
  }
  EXPECT_EQ(ghcli_sessions_count(all), 2u) << "[check: session-two-an-origin]";
  auto has = [&](const char * host, GHCLI_Protocol offered = GHCLI_PROTOCOL_ANY) {
    Url u(std::string("https://") + host + ":" + port);
    GNIO_TlsSession * s = ghcli_sessions_take(all, offered, u.u, gnio_clock_unix_s(gnio_clock_system()));
    gnio_tls_session_release(s);
    return s != nullptr;
  };
  for (const char * host : {"b.server.test", "c.server.test", "d.server.test"}) {
    Told t;
    site.visit(c, t, host);
    ASSERT_EQ(t.why(), "none receiving 2 -");
  }
  EXPECT_EQ(ghcli_sessions_count(all), 3u) << "[check: session-bounded]";
  EXPECT_FALSE(has("a.server.test", GHCLI_PROTOCOL_HTTP1));
  EXPECT_TRUE(has("b.server.test"));
  EXPECT_TRUE(has("c.server.test"));
  EXPECT_TRUE(has("d.server.test"));
}

TEST(ClientSessions, OfAnOriginWhoseTlsFailsAreForgotten) {
  Site site("server");
  Client c(site.loop, trusting());
  {
    Told t[2];
    Url u(site.server.url("/"));
    for (Told & one : t) {
      one.start(c, one.options(u));
    }
    for (Told & one : t) {
      ASSERT_TRUE(one.finish(site.loop));
    }
  }
  GHCLI_Sessions * all = ghcli_tls_sessions(c.c->now->tls);
  ASSERT_EQ(ghcli_sessions_count(all), 2u);
  // The server now is another, which knows nothing of them.
  Pair other("other");
  site.side.config.chain = other.chain;
  site.side.config.chain_lens = other.lens;
  site.side.config.key = other.key;
  GTLS_TicketKey key;
  std::memset(&key, 0x33, sizeof key);
  key.not_after = INT64_MAX;
  site.side.config.ticket_keys = &key;
  site.side.config.ticket_key_count = 1;
  ASSERT_EQ(gnio_tls_endpoint_swap(site.side.endpoint, &site.side.settings), GNIO_OK);
  Told t;
  site.visit(c, t);
  EXPECT_EQ(t.why(), "cert-name securing 0 -");
  EXPECT_EQ(ghcli_sessions_count(all), 0u) << "[check: session-forgotten]";
}

// ---- Revocation ----------------------------------------------------------------------------------

namespace {

/** A site whose certificate says where the list is, and the server of the list. */
struct Listed {
  Site site;
  Server lists;
  Names names{"127.0.0.1"};
  GHCLI_ClientConfig config = trusting();
  explicit Listed(const std::string & name) :
      site(name), lists(site.loop, always([] {
        const std::string crl = file("root.crl");
        return "HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\n"
               "Content-Length: " +
            std::to_string(crl.size()) + "\r\n\r\n" + crl;
      }())) {
    names.crl_port = lists.port;
    config.resolver = &names.r;
    config.tls.max_sessions = 0;
    config.tls.fetch_revocation = 1;
    config.tls.revocation_address_rule.allow = GNIO_ADDRESS_ALL;
  }
};

} // namespace

TEST(ClientRevocation, ARevokedCertificateIsRefused) {
  Listed w("revoked");
  Client c(w.site.loop, w.config);
  Told t;
  w.site.visit(c, t);
  EXPECT_EQ(t.why(), "cert-revoked securing 0 -") << "[check: revocation-fetched]";
  EXPECT_EQ(w.lists.peers.size(), 1u);
}

// The signers of revocation lists that the application knows of go to `tls`, which reads
// them when the client is made.
TEST(ClientRevocation, CrlIssuersAreHandedOn) {
  Loop loop;
  const std::string good = file("root.der");
  const std::string bad = "not a certificate";
  for (const std::string * der : {&good, &bad}) {
    const void * list[] = {der->data()};
    const size_t lens[] = {der->size()};
    GHCLI_ClientConfig config = trusting();
    config.tls.revocation_crl_issuers = list;
    config.tls.revocation_crl_issuer_lens = lens;
    config.tls.revocation_crl_issuer_count = 1;
    GHCLI_Client * c = nullptr;
    const GHCLI_Result made = ghcli_client_create(&config, &c, nullptr);
    if (der == &good) {
      EXPECT_EQ(made, GHCLI_OK);
    } else {
      EXPECT_NE(made, GHCLI_OK) << "[check: crl-issuers]";
    }
    if (c != nullptr) {
      EXPECT_EQ(ghcli_client_destroy(c), GHCLI_OK);
    }
  }
}

TEST(ClientRevocation, NothingIsFetchedUnlessAsked) {
  Listed w("revoked");
  w.config.tls.fetch_revocation = 0;
  Client c(w.site.loop, w.config);
  Told t;
  w.site.visit(c, t);
  EXPECT_EQ(t.why(), "none receiving 2 -");
  EXPECT_NE(t.end.tls.revocation, GTLS_REVOCATION_CHECKED);
  EXPECT_TRUE(w.names.asked.empty());
}

TEST(ClientRevocation, TheHardModeRefusesWhatNothingSays) {
  Listed w("listed");
  w.config.tls.fetch_revocation = 0;
  w.config.tls.revocation = GTLS_REVOCATION_HARD;
  Client c(w.site.loop, w.config);
  Told t;
  w.site.visit(c, t);
  EXPECT_EQ(t.why(), "cert-unchecked securing 0 -") << "[check: revocation-hard]";
}

TEST(ClientRevocation, WhatWasFetchedIsKept) {
  Listed w("listed");
  w.config.tls.revocation = GTLS_REVOCATION_HARD;
  Client c(w.site.loop, w.config);
  for (int i = 0; i < 2; i++) {
    Told t;
    w.site.visit(c, t);
    EXPECT_EQ(t.why(), "none receiving 2 -");
    EXPECT_EQ(t.end.tls.resumed, 0);
    EXPECT_EQ(t.end.tls.revocation, GTLS_REVOCATION_CHECKED);
  }
  EXPECT_EQ(w.lists.peers.size(), 1u) << "[check: revocation-kept]";
}

// The server chose the address, and could name one inside this network.
TEST(ClientRevocation, IsFetchedFromPublicAddressesOnly) {
  Listed w("revoked");
  w.config.tls.revocation_address_rule.allow = 0;
  Client c(w.site.loop, w.config);
  Told t;
  w.site.visit(c, t);
  EXPECT_EQ(t.why(), "none receiving 2 -");
  EXPECT_TRUE(w.lists.peers.empty()) << "[check: revocation-address-rule]";
}

// ---- Memory ---------------------------------------------------------------------------------------

TEST(ClientTls, EveryAllocationMayFail) {
  Site site("server");
  Pair mine("client");
  const GHCLI_TlsIdentity ids[] = {identity(mine, "one.test", 0)};
  Url u(site.server.url("/"));
  int whole = 0, told = 0;
  for (long at = 0; whole == 0; at++) {
    ASSERT_LT(at, 5000);
    counting_allocator::Counting memory;
    memory.fail_at = at;
    GHCLI_ClientConfig cfg = trusting();
    cfg.allocator = &memory.allocator;
    cfg.tls.identities = ids;
    cfg.tls.identity_count = 1;
    cfg.tls.fetch_revocation = 1;
    GHCLI_Client * c = nullptr;
    const GHCLI_Result made = ghcli_client_create(&cfg, &c, nullptr);
    if (made == GHCLI_OK) {
      Told t;
      const GHCLI_RequestOptions o = t.options(u);
      const GHCLI_Result r = ghcli_request_create(c, &o, &t.r);
      if (r == GHCLI_OK) {
        ASSERT_EQ(ghcli_request_start(t.r, site.loop.gcu), GHCLI_OK) << at;
        ASSERT_TRUE(t.finish(site.loop)) << at;
        EXPECT_EQ(t.ends, 1);
        if (t.end.result == GHCLI_OK) {
          EXPECT_EQ(t.body, "hello") << at;
          whole = memory.fail_at.load() >= 0; // nothing was refused
        } else {
          EXPECT_EQ(t.end.result, GHCLI_ERR_OOM) << at << " " << t.why();
          EXPECT_EQ(t.end.cause, GHCLI_CAUSE_MEMORY) << at;
          told++;
        }
      } else {
        EXPECT_EQ(r, GHCLI_ERR_OOM) << at;
      }
      t.release();
      ASSERT_TRUE(
          site.loop.until([&] { return ghcli_client_destroy(c) == GHCLI_OK; }))
          << at;
    } else {
      EXPECT_EQ(made, GHCLI_ERR_OOM) << at << " [check: tls-memory]";
      EXPECT_EQ(c, nullptr) << at;
    }
    EXPECT_EQ(memory.allocations.load(), memory.frees.load()) << at;
    EXPECT_EQ(memory.Damaged(), 0u) << at;
  }
  EXPECT_GT(told, 10);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

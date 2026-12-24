/**
 * @file
 *
 * Which version of HTTP a request goes in, and requests in HTTP/2 over sockets.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-client/http-client.h>

#include <ghoti.io/http/h2conn.h>
#include <ghoti.io/http/request.h>
#include <ghoti.io/http/response.h>

#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "client_world.h"
#include "tls_side.h"

#include "../../src/client/internal.h"
#include "../../src/client/link.h"

using namespace page;

namespace {

const char PREFACE[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/** The settings of a client that trusts the tests' authority. */
GHCLI_ClientConfig trusting() {
  GHCLI_ClientConfig c;
  ghcli_client_config_default(&c);
  c.tls.trust = GHCLI_TLS_TRUST_GIVEN;
  c.tls.trust_store = root();
  return c;
}

/** The server's end of one connection in HTTP/2. */
struct Side {
  GHTTP_H2Conn * c = nullptr;
  Peer * peer = nullptr;
  size_t at = 0; ///< How much of what the peer has seen it was given.
  int asked = 0; ///< How many requests came.
  int number = 0; ///< Which connection this is, from 1.
  int goaways = 0;

  explicit Side(const GHTTP_H2Limits & l) {
    EXPECT_EQ(ghttp_h2_conn_create(nullptr, GHTTP_H2_SERVER, &l, &c), GHTTP_OK);
  }
  ~Side() {
    ghttp_h2_conn_destroy(c);
  }
  void say(uint32_t id, const std::string & body, int status = 200) {
    GHTTP_Response * r = nullptr;
    ASSERT_EQ(ghttp_response_create(nullptr, &r), GHTTP_OK);
    ASSERT_EQ(ghttp_response_set_status(r, status, nullptr), GHTTP_OK);
    EXPECT_EQ(ghttp_h2_conn_send_response(c, id, r, 0), GHTTP_OK);
    ghttp_response_destroy(r);
    size_t taken = 0;
    EXPECT_EQ(ghttp_h2_conn_send_data(c, id, body.data(), body.size(), 1, &taken),
        GHTTP_OK);
    EXPECT_EQ(taken, body.size());
  }
  void flush() {
    size_t n = 0;
    const uint8_t * p = ghttp_h2_conn_output(c, &n);
    const std::string all(reinterpret_cast<const char *>(p), n);
    ghttp_h2_conn_output_consume(c, n);
    if (n > 0) {
      peer->write(all);
    }
  }
};

/** Answers in HTTP/2 where a client speaks it, else HELLO. */
struct Two {
  /** A request, whole. */
  std::function<void(Side &, uint32_t id, const std::string & path)> answer =
      [](Side & s, uint32_t id, const std::string & path) { s.say(id, path); };
  GHTTP_H2Limits limits;
  std::map<Peer *, std::unique_ptr<Side>> sides;
  std::map<std::pair<Peer *, uint32_t>, std::string> paths;
  int old = 0; ///< Requests in HTTP/1.1.

  Two() {
    ghttp_h2_limits_default(&limits);
  }
  Side & side(int number) {
    for (auto & s : sides) {
      if (s.second->number == number) {
        return *s.second;
      }
    }
    ADD_FAILURE() << "no connection " << number;
    abort();
  }
  void read(Peer & p) {
    if (p.seen.compare(0, 3, "PRI") != 0) {
      while (p.stage < p.requests()) {
        p.stage++;
        old++;
        p.write(HELLO);
      }
      return;
    }
    std::unique_ptr<Side> & s = sides[&p];
    if (!s) {
      s = std::make_unique<Side>(limits);
      s->peer = &p;
      s->number = static_cast<int>(sides.size());
    }
    for (;;) {
      size_t used = 0;
      GHTTP_H2Event ev;
      ASSERT_EQ(ghttp_h2_conn_feed(
                    s->c, p.seen.data() + s->at, p.seen.size() - s->at, &used, &ev),
          GHTTP_OK);
      s->at += used;
      if (ev.type == GHTTP_H2_EVENT_NEED_MORE) {
        break;
      }
      s->goaways += ev.type == GHTTP_H2_EVENT_GOAWAY;
      if (ev.type == GHTTP_H2_EVENT_HEADERS) {
        s->asked++;
        paths[{&p, ev.stream_id}] = ghttp_request_target(ghttp_h2_conn_request(s->c));
      }
      if ((ev.type == GHTTP_H2_EVENT_HEADERS || ev.type == GHTTP_H2_EVENT_DATA) &&
          ev.end_stream) {
        answer(*s, ev.stream_id, paths[{&p, ev.stream_id}]);
      }
    }
    s->flush();
  }
  std::function<void(Peer &)> reader() {
    return [this](Peer & p) { read(p); };
  }
};

using Names2 = std::vector<const char *>;
const Names2 BOTH = {"h2", "http/1.1"};

/** A server over TLS that takes @p alpn. */
struct Site : Two {
  Loop loop;
  TlsSide tls;
  Server server;
  explicit Site(const Names2 & alpn = BOTH,
      const std::function<void(GTLS_ContextConfig &)> & change = nullptr) :
      tls("server", change, alpn), server(loop, reader(), "127.0.0.1", tls.endpoint) {}
};

/** One without. */
struct Plain : Two {
  Loop loop;
  Server server;
  Plain() : server(loop, reader()) {}
};

/** One request from its start to its end. */
struct Ran : Told {
  Ran(Client & c, const Url & u, GHCLI_Protocol protocol = GHCLI_PROTOCOL_ANY,
      const char * method = nullptr) {
    GHCLI_RequestOptions o = options(u);
    o.protocol = protocol;
    o.method = method;
    start(c, o);
    EXPECT_TRUE(finish(c.loop));
  }
  std::string sum() const {
    return std::to_string(status) + " " + body + " attempts " +
        std::to_string(end.attempts) + (end.reused ? " reused" : "");
  }
};

} // namespace

// ---- Early data ------------------------------------------------------------------------

namespace {

int take_early(void *, const GTLS_EarlyOffer *) {
  return 1;
}
int leave_early(void *, const GTLS_EarlyOffer *) {
  return 0;
}

// A server that takes early data or does not, answers, and closes, so that the next request
// makes a connection that resumes.
struct EarlySite : Site {
  std::vector<GTLS_EarlyStatus> early;
  explicit EarlySite(bool refuse) :
      Site(BOTH, [refuse](GTLS_ContextConfig & c) {
        c.max_early_data = 4096;
        c.anti_replay = refuse ? leave_early : take_early;
      }) {
    answer = [this](Side & s, uint32_t id, const std::string & path) {
      GTLS_EarlyStatus status = GTLS_EARLY_NONE;
      (void)gnio_conn_tls_early_status(s.peer->conn, &status);
      early.push_back(status);
      s.say(id, path);
      s.flush();
      s.peer->close();
    };
  }
  // One request that may go early, and the connection gone after it.
  std::string visit(Client & c, bool closes = true) {
    Url u(server.url("/a"));
    Told t;
    GHCLI_RequestOptions o = t.options(u);
    o.early_data = GHCLI_EARLY_ANONYMOUS;
    t.start(c, o);
    EXPECT_TRUE(t.finish(loop));
    EXPECT_TRUE(loop.until([&c, closes] {
      GHCLI_ClientStats s;
      ghcli_client_stats(c.c, &s);
      return !closes || s.connections_open == 0;
    }));
    return std::to_string(t.status) + " " + t.body + " attempts " +
        std::to_string(t.end.attempts);
  }
};

} // namespace

TEST(ClientEarlyH2, ItGoesBeforeTheHandshakeAndAgainWhenRefused) {
  for (const bool refuse : {false, true}) {
    SCOPED_TRACE(refuse);
    EarlySite site(refuse);
    Client c(site.loop, trusting());
    EXPECT_EQ(site.visit(c), "200 /a attempts 1");
    EXPECT_EQ(site.visit(c), "200 /a attempts 1") << "[check: early-h2]";
    ASSERT_EQ(site.early.size(), 2u) << "asked once each time";
    EXPECT_EQ(site.early[1], refuse ? GTLS_EARLY_REJECTED : GTLS_EARLY_ACCEPTED);
    EXPECT_EQ(site.old, 0);
  }
}

// What went early was written in HTTP/2, and the server no longer speaks it.
TEST(ClientEarlyH2, AServerThatSpeaksSomethingElseNowIsAskedAgain) {
  EarlySite site(false);
  Client c(site.loop, trusting());
  EXPECT_EQ(site.visit(c), "200 /a attempts 1");
  static const char * const one[] = {"http/1.1"};
  site.tls.settings.alpn = one;
  site.tls.settings.alpn_count = 1;
  ASSERT_EQ(gnio_tls_endpoint_swap(site.tls.endpoint, &site.tls.settings), GNIO_OK);
  EXPECT_EQ(site.visit(c, false), "200 hello attempts 2") << "[check: early-other-protocol]";
}

// ---- Which version ----------------------------------------------------------------------

TEST(ClientVersion, IsTheBestThatAServerTakes) {
  struct Case {
    Names2 alpn;
    int old;
  };
  for (const Case & one : {Case{BOTH, 0}, Case{{"h2"}, 0}, Case{{"http/1.1"}, 1},
           Case{{}, 1}, Case{{"http/1.1", "h2"}, 1}}) {
    SCOPED_TRACE(one.alpn.size() + (one.old ? 10 : 0));
    Site site(one.alpn);
    Client c(site.loop, trusting());
    Url u(site.server.url("/a"));
    Ran t(c, u);
    EXPECT_EQ(t.why(), "none receiving 2 -");
    EXPECT_EQ(t.body, one.old ? "hello" : "/a");
    EXPECT_EQ(site.old, one.old) << "[check: version-chosen]";
  }
}

TEST(ClientVersion, IsNoOtherThanARequestAsksFor) {
  {
    Site site;
    Client c(site.loop, trusting());
    Url u(site.server.url("/a"));
    EXPECT_EQ(Ran(c, u, GHCLI_PROTOCOL_HTTP1).body, "hello");
    EXPECT_EQ(Ran(c, u, GHCLI_PROTOCOL_HTTP2).body, "/a");
    EXPECT_EQ(site.server.peers.size(), 2u);
  }
  {
    // It says nothing of protocols, which means HTTP/1.1, so it is asked for nothing.
    Site site(Names2{});
    Client c(site.loop, trusting());
    Url u(site.server.url("/a"));
    Ran t(c, u, GHCLI_PROTOCOL_HTTP2);
    EXPECT_EQ(t.why(), "protocol securing 0 -") << "[check: h2-or-nothing]";
    EXPECT_EQ(t.end.result, GHCLI_ERR_UNSUPPORTED);
    EXPECT_EQ(site.server.peers.at(0).seen, "");
  }
  {
    // It has none in common, and says so: no_application_protocol.
    Site site(Names2{"http/1.1"});
    Client c(site.loop, trusting());
    Url u(site.server.url("/a"));
    Ran t(c, u, GHCLI_PROTOCOL_HTTP2);
    EXPECT_EQ(t.why(), "tls securing 0 -");
    EXPECT_EQ(t.end.tls.alert_received, 120u);
  }
}

TEST(ClientVersion, IsTheClientsWhereARequestDoesNotSay) {
  Site site;
  GHCLI_ClientConfig cfg = trusting();
  cfg.protocol = GHCLI_PROTOCOL_HTTP1;
  Client c(site.loop, cfg);
  Url u(site.server.url("/a"));
  EXPECT_EQ(Ran(c, u).body, "hello") << "[check: client-protocol]";
  EXPECT_EQ(Ran(c, u, GHCLI_PROTOCOL_HTTP2).body, "/a");
  cfg.protocol = static_cast<GHCLI_Protocol>(3);
  GHCLI_Client * none = nullptr;
  const char * why = nullptr;
  EXPECT_EQ(ghcli_client_create(&cfg, &none, &why), GHCLI_ERR_INVALID);
  EXPECT_STREQ(why, "protocol is none of its values");
  Told t;
  GHCLI_RequestOptions o = t.options(u);
  o.protocol = static_cast<GHCLI_Protocol>(3);
  EXPECT_EQ(ghcli_request_create(c.c, &o, &t.r), GHCLI_ERR_INVALID);
}

// RFC 9113 section 3.3: without TLS nothing says which version a server takes.
TEST(ClientVersion, WithoutTlsIsHttp2OnlyWhenToldSo) {
  Plain site;
  Client c(site.loop);
  Url u(site.server.url("/a"));
  EXPECT_EQ(Ran(c, u).body, "hello");
  EXPECT_EQ(Ran(c, u, GHCLI_PROTOCOL_HTTP2).sum(), "200 /a attempts 1")
      << "[check: key-protocol]";
  EXPECT_EQ(site.server.peers.at(1).seen.find(PREFACE), 0u);
  EXPECT_EQ(Ran(c, u, GHCLI_PROTOCOL_HTTP2).sum(), "200 /a attempts 1 reused");
  EXPECT_EQ(Ran(c, u).sum(), "200 hello attempts 1 reused");
  EXPECT_EQ(site.server.peers.size(), 2u);
}

TEST(ClientVersion, AServerThatWantsTheOldOneIsRemembered) {
  Site site;
  site.answer = [](Side & s, uint32_t id, const std::string &) {
    EXPECT_EQ(ghttp_h2_conn_reset_stream(s.c, id, GHTTP_H2_HTTP_1_1_REQUIRED), GHTTP_OK);
  };
  Client c(site.loop, trusting());
  Url u(site.server.url("/a"));
  EXPECT_EQ(Ran(c, u, GHCLI_PROTOCOL_ANY, "POST").sum(), "200 hello attempts 2")
      << "[check: old-version-asked-for]";
  EXPECT_EQ(Ran(c, u).sum(), "200 hello attempts 1 reused") << "[check: old-remembered]";
  EXPECT_EQ(site.side(1).asked, 1);
  // Who asks for HTTP/2 only is told, and it is not tried again.
  Ran t(c, u, GHCLI_PROTOCOL_HTTP2);
  EXPECT_EQ(t.end.cause, GHCLI_CAUSE_REFUSED);
  EXPECT_EQ(t.end.code, static_cast<uint32_t>(GHTTP_H2_HTTP_1_1_REQUIRED));
  EXPECT_EQ(t.end.processed, GHCLI_PROCESSED_NO);
  EXPECT_EQ(t.end.attempts, 1u) << "[check: h2-required-not-again]";
}

TEST(ClientVersion, RemembersSoManyServersAndForgetsTheOldest) {
  Loop loop;
  Client c(loop);
  auto url = [](unsigned i) { return "https://h" + std::to_string(i) + ".test/"; };
  for (unsigned i = 0; i < GHCLI_OLD_ORIGINS_MAX; i++) {
    ghcli_origins_note_old(c.c, Url(url(i)).u);
  }
  Url first(url(0)), second(url(1)), more(url(5000));
  ghcli_origins_note_old(c.c, second.u);
  EXPECT_TRUE(ghcli_origins_is_old(c.c, first.u)) << "the same one again takes no place";
  EXPECT_FALSE(ghcli_origins_is_old(c.c, more.u));
  EXPECT_FALSE(ghcli_origins_is_old(c.c, Url("https://h0.test:8443/").u))
      << "[check: old-origin-port]";
  ghcli_origins_note_old(c.c, more.u);
  EXPECT_TRUE(ghcli_origins_is_old(c.c, more.u));
  EXPECT_FALSE(ghcli_origins_is_old(c.c, first.u)) << "[check: old-origins-capped]";
  EXPECT_TRUE(ghcli_origins_is_old(c.c, second.u));
}

// ---- One connection -------------------------------------------------------------------------

TEST(ClientH2, OneConnectionCarriesAllThatAreAskedAtOnce) {
  Site site;
  std::vector<uint32_t> ids;
  site.answer = [&](Side & s, uint32_t id, const std::string &) {
    // All are there before one is answered, and the last is answered first.
    ids.push_back(id);
    if (ids.size() == 20) {
      for (size_t i = ids.size(); i-- > 0;) {
        s.say(ids[i], "/" + std::to_string(i));
      }
    }
  };
  Client c(site.loop, trusting());
  std::vector<std::unique_ptr<Url>> urls;
  std::vector<std::unique_ptr<Told>> all;
  for (int i = 0; i < 20; i++) {
    urls.push_back(std::make_unique<Url>(site.server.url("/" + std::to_string(i))));
    all.push_back(std::make_unique<Told>());
    all.back()->start(c, all.back()->options(*urls.back()));
  }
  for (int i = 0; i < 20; i++) {
    ASSERT_TRUE(all[i]->finish(site.loop));
    EXPECT_EQ(all[i]->body, "/" + std::to_string(i));
    EXPECT_EQ(all[i]->end.attempts, 1u);
  }
  EXPECT_EQ(site.server.peers.size(), 1u)
      << "[check: h2-shared] the others hold back for the first";
  all.clear();
  c.destroy();
  EXPECT_EQ(site.side(1).goaways, 1) << "[check: h2-closed-in-order]";
  EXPECT_TRUE(site.server.peers.at(0).eof);
}

TEST(ClientH2, MoreThanAServerTakesAtOnceGoElsewhereOrWait) {
  Site site;
  site.limits.max_concurrent_streams = 2;
  std::vector<std::pair<Side *, uint32_t>> held;
  site.answer = [&](Side & s, uint32_t id, const std::string &) {
    held.emplace_back(&s, id);
  };
  GHCLI_ClientConfig cfg = trusting();
  cfg.limits.max_connections_per_key = 2;
  Client c(site.loop, cfg);
  Url u(site.server.url("/"));
  Told first;
  first.start(c, first.options(u));
  ASSERT_TRUE(site.loop.until([&] { return held.size() == 1; }));
  Told t[4];
  for (Told & one : t) {
    one.start(c, one.options(u));
  }
  ASSERT_TRUE(site.loop.until([&] { return held.size() == 4; }));
  site.loop.run_for(20);
  EXPECT_EQ(held.size(), 4u);
  EXPECT_EQ(site.server.peers.size(), 2u);
  held[0].first->say(held[0].second, "a");
  held[0].first->flush();
  ASSERT_TRUE(site.loop.until([&] { return held.size() == 5; }));
  EXPECT_EQ(held[4].first, held[0].first);
  for (size_t i = 1; i < 5; i++) {
    held[i].first->say(held[i].second, "b");
    held[i].first->flush();
  }
  for (Told & one : t) {
    ASSERT_TRUE(one.finish(site.loop));
    EXPECT_EQ(one.why(), "none receiving 2 -");
  }
}

TEST(ClientH2, WhatAServerDidNotTakeIsSentAgain) {
  Site site;
  int refused = 0;
  site.answer = [&](Side & s, uint32_t id, const std::string & path) {
    if (refused++ == 0) {
      EXPECT_EQ(ghttp_h2_conn_reset_stream(s.c, id, GHTTP_H2_REFUSED_STREAM), GHTTP_OK);
    } else {
      s.say(id, path);
    }
  };
  Client c(site.loop, trusting());
  Url u(site.server.url("/a"));
  // Any method: RFC 9113 section 8.7.
  EXPECT_EQ(Ran(c, u, GHCLI_PROTOCOL_ANY, "POST").sum(), "200 /a attempts 2 reused")
      << "[check: h2-refused-again]";
  EXPECT_EQ(site.server.peers.size(), 1u);
}

TEST(ClientH2, AServerThatGoesAwayFinishesWhatItTook) {
  Site site;
  site.answer = [&](Side & s, uint32_t id, const std::string & path) {
    if (s.number == 1) {
      EXPECT_EQ(id, 1u) << "it takes no more";
      EXPECT_EQ(ghttp_h2_conn_shutdown(s.c, GHTTP_H2_NO_ERROR, nullptr, 0), GHTTP_OK);
    }
    s.say(id, s.number == 1 ? "/late" : path);
  };
  Client c(site.loop, trusting());
  Url one(site.server.url("/1")), two(site.server.url("/2"));
  Told a, b;
  a.start(c, a.options(one));
  b.start(c, b.options(two));
  ASSERT_TRUE(a.finish(site.loop));
  ASSERT_TRUE(b.finish(site.loop));
  EXPECT_EQ(a.body, "/late");
  EXPECT_EQ(b.body, "/2");
  EXPECT_EQ(b.end.attempts, 2u);
  EXPECT_EQ(site.server.peers.size(), 2u);
}

TEST(ClientH2, AHeadTooLargeForTheServerSaysSo) {
  Site site;
  site.limits.max_header_list_bytes = 400;
  Client c(site.loop, trusting());
  Url u(site.server.url("/a"));
  EXPECT_EQ(Ran(c, u).body, "/a"); // Its settings are known after this.
  const std::string big(500, 'x');
  const GHCLI_Field f = {"X-Big", 5, big.data(), big.size(), 0};
  Told t;
  GHCLI_RequestOptions o = t.options(u);
  o.fields = &f;
  o.field_count = 1;
  t.start(c, o);
  ASSERT_TRUE(t.finish(site.loop));
  EXPECT_EQ(t.why(), "limit sending 0 SETTINGS_MAX_HEADER_LIST_SIZE")
      << "[check: h2-head-limit-told]";
  EXPECT_EQ(Ran(c, u).body, "/a") << "the connection goes on";
  EXPECT_EQ(site.server.peers.size(), 1u);
}

// ---- What TLS may not do under it ---------------------------------------------------------------

// RFC 9113 section 9.2.1. `tls` as a server never asks for it, so the link is told.
TEST(ClientH2, ARenegotiationEndsTheConnection) {
  for (const GHCLI_Protocol p : {GHCLI_PROTOCOL_HTTP2, GHCLI_PROTOCOL_HTTP1}) {
    SCOPED_TRACE(p);
    Site site(BOTH, [](GTLS_ContextConfig & c) { c.versions = GTLS_VERSION_TLS12; });
    Client c(site.loop, trusting());
    Url u(site.server.url("/a"));
    struct Asker {
      GHCLI_Route route;
      GNIO_PoolPlace * place;
    } asker = {{u.u, nullptr, p, 0, nullptr, 0, 0, 0}, nullptr};
    GNIO_PoolWait * wait = nullptr;
    ASSERT_EQ(ghcli_lane_acquire(c.c->now, site.loop.gcu, &asker.route, GNIO_POOL_ANY,
                  [](void * user, GNIO_PoolWait *, GNIO_PoolOutcome, GNIO_PoolPlace * place,
                      GNIO_Result) { static_cast<Asker *>(user)->place = place; },
                  &asker, &wait),
        GNIO_OK);
    ASSERT_TRUE(site.loop.until([&] { return asker.place != nullptr; }));
    auto * l = static_cast<GHCLI_Link *>(gnio_pool_place_data(asker.place));
    ghcli_link_renegotiated(l);
    EXPECT_EQ(l->closing, p == GHCLI_PROTOCOL_HTTP2) << "[check: h2-renegotiation]";
    (void)gnio_pool_release(asker.place);
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

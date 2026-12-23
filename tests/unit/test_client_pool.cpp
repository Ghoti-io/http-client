/**
 * @file
 *
 * Connections that are kept, waited for and used again, and requests that are sent more
 * than once.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-client/http-client.h>

#include <chrono>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

#include "client_world.h"

using namespace page;

namespace {

const char NOT_NOW[] =
    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\nbusy";

// Request `n` of a connection, both from 1, gets answer(connection, n); an empty one
// closes the connection without a word.
using Answers = std::function<std::string(int, int)>;

std::function<void(Peer &)> by(Answers answer) {
  return [answer](Peer & p) {
    while (p.stage < p.requests()) {
      p.stage++;
      const std::string said =
          answer(static_cast<int>(p.server->peers.size()), p.stage);
      if (said.empty()) {
        p.close();
      } else {
        p.write(said);
      }
    }
  };
}

// One request from its start to its end.
struct Ran : Told {
  Ran(Client & c, const Url & u,
      const std::function<void(GHCLI_RequestOptions &)> & more = {}) {
    GHCLI_RequestOptions o = options(u);
    if (more) {
      more(o);
    }
    start(c, o);
    EXPECT_TRUE(finish(c.loop));
  }
  std::string sum() const {
    return std::to_string(status) + " " + body + " attempts " +
        std::to_string(end.attempts) + (end.reused ? " reused" : "");
  }
};

void post(GHCLI_RequestOptions & o) {
  o.method = "POST";
  o.content_kind = GHCLI_CONTENT_BYTES;
  o.content = "order";
  o.content_length = 5;
}

bool ends_with(const std::string & s, const std::string & with) {
  return s.size() >= with.size() &&
      s.compare(s.size() - with.size(), with.size(), with) == 0;
}

} // namespace

// ---- Kept and used again ------------------------------------------------------------

TEST(ClientPool, OneConnectionServesRequestAfterRequest) {
  Loop loop;
  Server s(loop, always(HELLO));
  Client c(loop);
  Url u(s.url("/a")), v(s.url("/b"));
  EXPECT_EQ(Ran(c, u).sum(), "200 hello attempts 1");
  EXPECT_EQ(Ran(c, v).sum(), "200 hello attempts 1 reused");
  EXPECT_EQ(Ran(c, u, post).sum(), "200 hello attempts 1 reused");
  EXPECT_EQ(s.peers.size(), 1u) << "[check: connection-reused]";
}

TEST(ClientPool, OnlyWhatGoesToTheSamePlaceByTheSameRuleSharesOne) {
  Loop loop;
  Server s(loop, always(HELLO)), other(loop, always(HELLO));
  Names names("127.0.0.1");
  GHCLI_ClientConfig cfg = config();
  cfg.resolver = &names.r;
  Client c(loop, cfg);
  Url one(s.url("/", "one.test")), upper(s.url("/", "ONE.test")),
      two(s.url("/", "two.test")), port(other.url("/", "one.test"));
  Ran(c, one);
  Ran(c, upper);
  EXPECT_EQ(s.peers.size(), 1u);
  Ran(c, two);
  EXPECT_EQ(s.peers.size(), 2u) << "[check: key-host]";
  Ran(c, port);
  EXPECT_EQ(other.peers.size(), 1u);
  // A request under a rule does not ride on what another made without one, though this
  // rule would allow the address.
  const GNIO_AddressRule all = {GNIO_ADDRESS_ALL};
  Ran(c, one, [&](GHCLI_RequestOptions & o) { o.address_rule = &all; });
  EXPECT_EQ(s.peers.size(), 3u) << "[check: key-rule]";
  const GNIO_AddressRule none = {0};
  Ran refused(c, one, [&](GHCLI_RequestOptions & o) { o.address_rule = &none; });
  EXPECT_EQ(refused.why(), "policy connecting 0 -");
}

TEST(ClientPool, RequestsWaitInTurnForTheOneConnection) {
  Loop loop;
  Server s(loop, [](Peer &) {});
  GHCLI_ClientConfig cfg = config();
  cfg.limits.max_connections_per_key = 1;
  Client c(loop, cfg);
  std::string order;
  Url urls[] = {Url(s.url("/1")), Url(s.url("/2")), Url(s.url("/3"))};
  Told t[3];
  for (int i = 0; i < 3; i++) {
    t[i].on_end = [&order, i] { order += static_cast<char>('1' + i); };
    t[i].start(c, t[i].options(urls[i]));
  }
  for (int i = 0; i < 3; i++) {
    ASSERT_TRUE(loop.until([&] {
      return !s.peers.empty() && s.peers.at(0).requests() == i + 1;
    }));
    loop.run_for(10);
    EXPECT_EQ(s.peers.size(), 1u) << "[check: key-capped]";
    EXPECT_EQ(s.peers.at(0).requests(), i + 1) << "sent before the last was answered";
    s.peers.at(0).write(HELLO);
    ASSERT_TRUE(t[i].finish(loop));
  }
  EXPECT_EQ(order, "123");
  EXPECT_EQ(s.peers.size(), 1u);
}

TEST(ClientPool, MoreThanMayWaitAreRefusedAtOnce) {
  Loop loop;
  Server s(loop, [](Peer &) {});
  GHCLI_ClientConfig cfg = config();
  cfg.limits.max_connections_per_key = 1;
  cfg.limits.max_waiting = 1;
  Client c(loop, cfg);
  Url u(s.url("/"));
  Told using_it, waiting, more;
  using_it.start(c, using_it.options(u));
  ASSERT_TRUE(loop.until([&] { return !s.peers.empty() && s.peers.at(0).asked(); }));
  waiting.start(c, waiting.options(u));
  more.start(c, more.options(u));
  ASSERT_TRUE(more.finish(loop));
  EXPECT_EQ(more.end.result, GHCLI_ERR_LIMIT);
  EXPECT_EQ(more.why(), "limit queued 0 max_waiting");
  EXPECT_EQ(waiting.ends, 0);
}

TEST(ClientPool, AConnectionWithMoreOnItThanItsResponseIsNotUsedAgain) {
  Loop loop;
  Server s(loop, by([](int peer, int) {
    return peer == 1 ? std::string(HELLO) + HELLO : HELLO;
  }));
  Client c(loop);
  Url u(s.url("/"));
  EXPECT_EQ(Ran(c, u).sum(), "200 hello attempts 1");
  // Octets that belong to no request would be read as the next one's response.
  EXPECT_EQ(Ran(c, u, post).sum(), "200 hello attempts 1");
  EXPECT_EQ(s.peers.size(), 2u);
}

TEST(ClientPool, OneWhoseResponseWasGivenUpIsNotUsedAgain) {
  Loop loop;
  Server s(loop, by([](int peer, int) {
    return peer == 1 ? "HTTP/1.1 200 OK\r\nContent-Length: 100000000\r\n\r\nstart"
                     : std::string(HELLO);
  }));
  Client c(loop);
  Url u(s.url("/"));
  Told t;
  t.on_content = [&] { (void)ghcli_request_cancel(t.r); };
  t.start(c, t.options(u));
  ASSERT_TRUE(t.finish(loop));
  EXPECT_EQ(Ran(c, u).sum(), "200 hello attempts 1");
  EXPECT_EQ(s.peers.size(), 2u);
}

TEST(ClientPool, OneTheServerClosedIsNotUsedAgain) {
  Loop loop;
  Server s(loop, always(HELLO));
  Client c(loop);
  Url u(s.url("/"));
  Ran first(c, u);
  s.peers.at(0).close();
  ASSERT_TRUE(loop.until([&] { return s.peers.at(0).ended; }));
  EXPECT_EQ(Ran(c, u, post).sum(), "200 hello attempts 1");
}

TEST(ClientPool, AnIdleOneIsClosedInItsTimeOrTheServers) {
  for (bool servers : {false, true}) {
    Loop loop;
    Server s(loop, always(servers
            ? "HTTP/1.1 200 OK\r\nKeep-Alive: timeout=1\r\nContent-Length: 0\r\n\r\n"
            : "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
    GHCLI_ClientConfig cfg = config();
    if (!servers) {
      cfg.timeouts.pool_idle_ms = 300;
    }
    Client c(loop, cfg);
    Url u(s.url("/"));
    Ran first(c, u);
    loop.run_for(100);
    EXPECT_FALSE(s.peers.at(0).eof || s.peers.at(0).ended);
    EXPECT_TRUE(loop.until([&] { return s.peers.at(0).eof; }))
        << (servers ? "[check: keep-alive-heard]" : "the client's own");
  }
}

TEST(ClientPool, ALoopMayGoBeforeItsConnections) {
  Loop loop;
  Server s(loop, always(HELLO));
  GHCLI_ClientConfig cfg = config();
  GHCLI_Client * c = nullptr;
  ASSERT_EQ(ghcli_client_create(&cfg, &c, nullptr), GHCLI_OK);
  Url u(s.url("/"));
  {
    Loop mine;
    Told t;
    const GHCLI_RequestOptions o = t.options(u);
    ASSERT_EQ(ghcli_request_create(c, &o, &t.r), GHCLI_OK);
    ASSERT_EQ(ghcli_request_start(t.r, mine.gcu), GHCLI_OK);
    ASSERT_TRUE(loop.until([&] {
      (void)gcu_loop_run_once(mine.gcu, 1);
      return t.ends > 0;
    }));
    t.release();
    mine.run_for(10);
    EXPECT_FALSE(s.peers.at(0).ended);
  }
  // Nothing has to run for it any more.
  EXPECT_EQ(ghcli_client_destroy(c), GHCLI_OK) << "[check: loop-first]";
}

// ---- Sent again ------------------------------------------------------------------------

TEST(ClientRetry, AGetWhoseKeptConnectionWasClosedIsSentOnANewOne) {
  Loop loop;
  Server s(loop, by([](int, int n) { return n == 1 ? HELLO : ""; }));
  Client c(loop);
  Url u(s.url("/"));
  Ran first(c, u);
  Ran second(c, u);
  EXPECT_EQ(second.sum(), "200 hello attempts 2") << "[check: stale-get]";
  EXPECT_EQ(second.ends, 1);
}

TEST(ClientRetry, APostMayHaveBeenActedOnAndIsNot) {
  Loop loop;
  Server s(loop, by([](int, int n) { return n == 1 ? HELLO : ""; }));
  Client c(loop);
  Url u(s.url("/"));
  Ran first(c, u);
  Ran second(c, u, post);
  EXPECT_EQ(second.why(), "cut waiting 1 -") << "[check: stale-post]";
  EXPECT_EQ(second.sum(), "0  attempts 1 reused");
  // Unless the application says that twice is as good as once.
  Ran third(c, u);
  Ran fourth(c, u, [](GHCLI_RequestOptions & o) {
    post(o);
    o.idempotent = 1;
  });
  EXPECT_EQ(fourth.sum(), "200 hello attempts 2");
  EXPECT_TRUE(ends_with(s.peers.back().seen, "order"));
}

TEST(ClientRetry, OnceIsOnce) {
  Loop loop;
  Server s(loop, by([](int, int n) { return n == 1 ? HELLO : ""; }));
  Client c(loop);
  Url u(s.url("/"));
  Ran first(c, u);
  Ran second(c, u, [](GHCLI_RequestOptions & o) { o.once = 1; });
  EXPECT_EQ(second.why(), "cut waiting 1 -") << "[check: once]";
}

TEST(ClientRetry, ItsRetryIsNotRepeated) {
  Loop loop;
  Server s(loop, by([](int peer, int n) { return peer == 1 && n == 1 ? HELLO : ""; }));
  Client c(loop);
  Url u(s.url("/"));
  Ran first(c, u);
  Ran second(c, u);
  EXPECT_EQ(second.why(), "cut waiting 1 -");
  EXPECT_EQ(second.sum(), "0  attempts 2");
  EXPECT_EQ(s.peers.size(), 2u);
}

TEST(ClientRetry, TheOtherConnectionIsANewOne) {
  // Two are idle, and both are dead without the client knowing: the second would fail
  // as the first did.
  Loop loop;
  bool dead = false;
  Server s(loop, [&](Peer & p) {
    while (p.stage < p.requests()) {
      p.stage++;
      if (dead && p.stage > 1) {
        p.close();
      } else if (dead) {
        p.write(HELLO);
      }
    }
  });
  Client c(loop);
  Url u(s.url("/"));
  Told a, b;
  a.start(c, a.options(u));
  b.start(c, b.options(u));
  ASSERT_TRUE(loop.until([&] {
    return s.peers.size() == 2 && s.peers.at(0).asked() && s.peers.at(1).asked();
  }));
  dead = true;
  s.peers.at(0).write(HELLO);
  s.peers.at(1).write(HELLO);
  ASSERT_TRUE(a.finish(loop) && b.finish(loop));
  EXPECT_EQ(Ran(c, u).sum(), "200 hello attempts 2") << "[check: retry-on-new]";
}

TEST(ClientRetry, ContentIsSentAgainOnlyFromItsStart) {
  for (bool can : {false, true}) {
    Loop loop;
    Server s(loop, [](Peer & p) {
      // The first answers one request, and leaves at the second's content.
      const bool first = p.server->peers.size() == 1;
      if (p.stage == 0 && p.asked()) {
        p.stage = 1;
        if (first) {
          p.write(HELLO);
        }
      }
      if (first && p.stage == 1 && p.seen.find("one") != std::string::npos) {
        p.stage = 2;
        p.close();
      } else if (!first && ends_with(p.seen, "one two")) {
        p.write(HELLO);
      }
    });
    Client c(loop);
    Url u(s.url("/"));
    Ran warm(c, u);
    Told t;
    int at = 0, rewinds = 0;
    const char * const parts[] = {"one", " two"};
    t.on_room = [&] {
      while (at < 2) {
        size_t taken = 0;
        ASSERT_EQ(ghcli_request_send(t.r, parts[at], strlen(parts[at]), at == 1, &taken),
            GHCLI_OK);
        ASSERT_EQ(taken, strlen(parts[at]));
        at++;
        if (rewinds == 0) {
          return; // the rest is not at hand yet
        }
      }
    };
    if (can) {
      t.on_rewind = [&] {
        rewinds++;
        at = 0;
        return 1;
      };
    }
    GHCLI_RequestOptions o = t.options(u);
    o.method = "PUT";
    o.content_kind = GHCLI_CONTENT_LENGTH;
    o.content_length = 7;
    t.start(c, o);
    ASSERT_TRUE(t.finish(loop)) << "[check: content-from-start]";
    EXPECT_EQ(rewinds, can ? 1 : 0);
    EXPECT_EQ(t.end.attempts, can ? 2u : 1u);
    EXPECT_EQ(t.why(), can ? "none receiving 2 -" : "cut sending 1 -");
  }
}

TEST(ClientRetry, AMisdirectedRequestIsAskedOnceMoreElsewhere) {
  static const char ELSEWHERE[] =
      "HTTP/1.1 421 Misdirected Request\r\nContent-Length: 2\r\n\r\nno";
  for (bool always_so : {false, true}) {
    Loop loop;
    Server s(loop, by([&](int peer, int) {
      return peer == 1 || always_so ? ELSEWHERE : HELLO;
    }));
    Client c(loop);
    Url u(s.url("/"));
    Ran t(c, u, post);
    EXPECT_EQ(t.sum(), always_so ? "421 no attempts 2" : "200 hello attempts 2")
        << "[check: misdirected]";
    EXPECT_EQ(s.peers.size(), 2u);
  }
}

TEST(ClientRetry, AServerThatRefusesExpectIsAskedWithoutIt) {
  Loop loop;
  Server s(loop, [](Peer & p) {
    if (p.stage == 0 && p.asked()) {
      p.stage = 1;
      if (p.seen.find("Expect: 100-continue") != std::string::npos) {
        p.write("HTTP/1.1 417 Expectation Failed\r\nContent-Length: 0\r\n\r\n");
        p.seen.clear();
        p.stage = 0;
        return;
      }
    }
    if (p.stage == 1 && ends_with(p.seen, "order")) {
      p.stage = 2;
      p.write(HELLO);
    }
  });
  Client c(loop);
  Url u(s.url("/"));
  Ran t(c, u, [](GHCLI_RequestOptions & o) {
    post(o);
    o.expect_continue = 1;
  });
  EXPECT_EQ(t.status, 200) << "[check: expect-dropped]";
  EXPECT_EQ(t.end.attempts, 2u);
}

TEST(ClientRetry, AStatusIsRepeatedByPolicyOnly) {
  Loop loop;
  int asked = 0;
  Server s(loop, by([&](int, int) { return ++asked % 3 ? NOT_NOW : HELLO; }));
  Url u(s.url("/"));
  GHCLI_ClientConfig cfg = config();
  {
    Client plain(loop, cfg);
    EXPECT_EQ(Ran(plain, u).sum(), "503 busy attempts 1");
  }
  asked = 0;
  cfg.retry.count = 2;
  cfg.retry.first_delay_ms = 5;
  Client c(loop, cfg);
  EXPECT_EQ(Ran(c, u).sum(), "200 hello attempts 3 reused") << "[check: policy-retry]";
  asked = 0;
  EXPECT_EQ(Ran(c, u, post).sum(), "503 busy attempts 1 reused");
  cfg.retry.count = 1;
  asked = 0;
  Client less(loop, cfg);
  EXPECT_EQ(Ran(less, u).sum(), "503 busy attempts 2 reused");
}

TEST(ClientRetry, TheServerSaysHowLongToWait) {
  Loop loop;
  std::string after = "1";
  int asked = 0;
  Server s(loop, by([&](int, int) {
    return ++asked > 1 ? std::string(HELLO)
                       : "HTTP/1.1 503 Busy\r\nRetry-After: " + after +
            "\r\nContent-Length: 0\r\n\r\n";
  }));
  Url u(s.url("/"));
  GHCLI_ClientConfig cfg = config();
  cfg.retry.count = 1;
  cfg.retry.first_delay_ms = 1;
  Client c(loop, cfg);
  const auto from = std::chrono::steady_clock::now();
  EXPECT_EQ(Ran(c, u).status, 200);
  EXPECT_GE(std::chrono::steady_clock::now() - from, std::chrono::milliseconds(990))
      << "[check: retry-after]";
  // Longer than the policy waits, or than the request has.
  asked = 0;
  after = "31";
  EXPECT_EQ(Ran(c, u).status, 503);
  asked = 0;
  after = "20";
  EXPECT_EQ(Ran(c, u, [](GHCLI_RequestOptions & o) { o.request_ms = 5000; }).status, 503);
  // A request that waits for its time can be canceled.
  asked = 0;
  Told t;
  t.start(c, t.options(u));
  ASSERT_TRUE(loop.until([&] { return asked == 1; }));
  loop.run_for(30);
  EXPECT_EQ(t.ends, 0);
  (void)ghcli_request_cancel(t.r);
  ASSERT_TRUE(t.finish(loop));
  EXPECT_EQ(t.why(), "canceled queued 2 -");
}

TEST(ClientRetry, ChunksAreNotSentToAServerKnownNotToReadThem) {
  Loop loop;
  Server s(loop, always("HTTP/1.0 200 OK\r\nConnection: keep-alive\r\n"
                        "Content-Length: 0\r\n\r\n"));
  Client c(loop);
  Url u(s.url("/"));
  Ran first(c, u);
  Ran second(c, u, [](GHCLI_RequestOptions & o) {
    o.method = "PUT";
    o.content_kind = GHCLI_CONTENT_STREAMED;
  });
  EXPECT_EQ(second.end.result, GHCLI_ERR_UNSUPPORTED);
  EXPECT_EQ(second.why(), "protocol sending 0 -");
  EXPECT_EQ(s.peers.size(), 1u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

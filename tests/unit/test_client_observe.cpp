/**
 * @file
 *
 * What a client says about itself: each count, the reports of a request and of each time it
 * was sent, and the trace that goes with it.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "client_world.h"

#include <algorithm>

using namespace page;

namespace {

// The names are what tools/check-counters.py reads.
#define COUNTER_READS(stats, name, n) EXPECT_EQ((stats).name, (uint64_t)(n)) << #name
#define COUNTER_CONTROL(stats, name) EXPECT_EQ((stats).name, 0u) << #name

GHCLI_ClientStats stats_of(Client & c) {
  GHCLI_ClientStats s;
  EXPECT_EQ(ghcli_client_stats(c.c, &s), GHCLI_OK);
  return s;
}

std::string url_of(const Server & server, const std::string & path) {
  return "http://127.0.0.1:" + std::to_string(server.port) + path;
}

// A 503 is asked about once more, after what its `Retry-After` says.
GHCLI_ClientConfig retrying() {
  GHCLI_ClientConfig c = config();
  c.retry.count = 1;
  c.retry.first_delay_ms = 1;
  c.retry.longest_delay_ms = 60000;
  c.retry.statuses[0] = 503;
  c.retry.honor_retry_after = 1;
  return c;
}

struct Seen : Told {
  std::vector<GHCLI_Attempt> attempts;
  const char * parent = nullptr;
  const char * state = nullptr;
  std::vector<uint32_t> asked;
  GHCLI_RequestOptions watched(const Url & u) {
    GHCLI_RequestOptions o = options(u);
    o.handler.on_attempt = [](void * t, GHCLI_Request *, const GHCLI_Attempt * a) {
      static_cast<Seen *>(t)->attempts.push_back(*a);
    };
    o.handler.on_sending = [](void * t, GHCLI_Request *, uint32_t number,
                               GHCLI_Trace * trace) {
      Seen * me = static_cast<Seen *>(t);
      me->asked.push_back(number);
      trace->parent = me->parent;
      trace->state = me->state;
    };
    return o;
  }
};

TEST(Observe, ARequestIsCounted) {
  Loop loop;
  Server server(loop, [](Peer & p) {
    if (p.asked() && p.stage++ == 0) {
      p.write("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    }
  });
  Client client(loop);
  Url url(url_of(server, "/"));
  GHCLI_ClientStats s = stats_of(client);
  COUNTER_CONTROL(s, requests);
  COUNTER_CONTROL(s, ended);
  COUNTER_CONTROL(s, attempts);
  COUNTER_CONTROL(s, connections_opened);
  {
    Seen never; // made, and not started
    GHCLI_RequestOptions o = never.watched(url);
    ASSERT_EQ(ghcli_request_create(client.c, &o, &never.r), GHCLI_OK);
    s = stats_of(client);
    COUNTER_CONTROL(s, requests);
    EXPECT_EQ(ghcli_client_outstanding(client.c), 1u);
  }
  EXPECT_EQ(ghcli_client_outstanding(client.c), 0u);
  Seen told;
  told.start(client, told.watched(url));
  ASSERT_TRUE(told.finish(loop)) << told.why();
  s = stats_of(client);
  COUNTER_READS(s, requests, 1);
  COUNTER_READS(s, ended, 1);
  COUNTER_READS(s, attempts, 1);
  COUNTER_READS(s, causes[GHCLI_CAUSE_NONE], 1);
  COUNTER_CONTROL(s, causes[GHCLI_CAUSE_CONNECT]);
  COUNTER_READS(s, cache[GHCLI_CACHE_UNUSED], 1);
  COUNTER_CONTROL(s, cache[GHCLI_CACHE_MISS]);
  COUNTER_READS(s, content_told, 5);
  COUNTER_READS(s, content_received, 5);
  COUNTER_CONTROL(s, content_sent);
  COUNTER_CONTROL(s, retries);
  COUNTER_CONTROL(s, redirects);
  COUNTER_CONTROL(s, cache_checks);
  COUNTER_READS(s, connections_opened, 1);
  COUNTER_CONTROL(s, connections_failed);
  COUNTER_CONTROL(s, connections_reused);
  COUNTER_READS(s, connections_open, 1);
  COUNTER_READS(s, connections_idle, 1);
  COUNTER_CONTROL(s, connecting);
  COUNTER_CONTROL(s, waiting);
  EXPECT_EQ(told.end.content_told, 5u);
  EXPECT_EQ(told.end.content_received, 5u);
  EXPECT_EQ(told.end.content_sent, 0u);
  ASSERT_EQ(told.attempts.size(), 1u);
  EXPECT_EQ(told.attempts[0].number, 1u);
  EXPECT_EQ(told.attempts[0].status, 200);
  EXPECT_EQ(told.attempts[0].cause, GHCLI_CAUSE_NONE);
  EXPECT_EQ(told.attempts[0].reused, 0);
  EXPECT_EQ(told.asked, std::vector<uint32_t>{1});
}

TEST(Observe, ContentSentAndAConnectionUsedAgain) {
  Loop loop;
  Server server(loop, [](Peer & p) {
    while (p.requests() > p.stage) {
      p.stage++;
      p.write(HELLO);
    }
  });
  Client client(loop);
  Url url(url_of(server, "/"));
  Told first;
  GHCLI_RequestOptions o = first.options(url);
  o.method = "PUT";
  o.content_kind = GHCLI_CONTENT_BYTES;
  o.content = "abc";
  o.content_length = 3;
  first.start(client, o);
  ASSERT_TRUE(first.finish(loop)) << first.why();
  Told second;
  second.start(client, second.options(url));
  ASSERT_TRUE(second.finish(loop)) << second.why();
  GHCLI_ClientStats s = stats_of(client);
  COUNTER_READS(s, content_sent, 3);
  COUNTER_READS(s, connections_opened, 1);
  COUNTER_READS(s, connections_reused, 1);
  EXPECT_EQ(first.end.content_sent, 3u);
  EXPECT_EQ(second.end.timing.dial_ms, 0u);
}

TEST(Observe, ARetryAndARedirect) {
  Loop loop;
  Server server(loop, [](Peer & p) {
    while (p.requests() > p.stage) {
      p.stage++;
      if (p.seen.find("GET /there") == std::string::npos) {
        p.write(p.stage == 1
                ? "HTTP/1.1 503 No\r\nRetry-After: 0\r\nContent-Length: 0\r\n\r\n"
                : "HTTP/1.1 302 Go\r\nLocation: /there\r\nContent-Length: 2\r\n\r\ngo");
      } else {
        p.write(HELLO);
      }
    }
  });
  Client client(loop, retrying());
  Url url(url_of(server, "/again"));
  Seen told;
  told.start(client, told.watched(url));
  ASSERT_TRUE(told.finish(loop)) << told.why();
  GHCLI_ClientStats s = stats_of(client);
  COUNTER_READS(s, requests, 1);
  COUNTER_READS(s, attempts, 3);
  EXPECT_EQ(s.retries, 1u) << "[check: count-retries]";
  COUNTER_READS(s, retries, 1);
  COUNTER_READS(s, redirects, 1);
  COUNTER_READS(s, content_told, 5); // not the redirect's
  EXPECT_EQ(s.causes[GHCLI_CAUSE_NONE], 1u);
  ASSERT_EQ(told.attempts.size(), 3u);
  EXPECT_EQ(told.attempts[0].status, 503);
  EXPECT_EQ(told.attempts[1].status, 302);
  EXPECT_EQ(told.attempts[2].status, 200);
  for (const GHCLI_Attempt & a : told.attempts) {
    EXPECT_EQ(a.cause, GHCLI_CAUSE_NONE) << "[check: attempt-moved-on]";
  }
  EXPECT_EQ(told.asked, (std::vector<uint32_t>{1, 2, 3}));
}

TEST(Observe, AConnectionThatCannotBeMade) {
  Loop loop;
  uint16_t port;
  {
    Server gone(loop, [](Peer &) {});
    port = gone.port;
  }
  GHCLI_ClientConfig cfg = config();
  Client client(loop, cfg);
  Url url("http://127.0.0.1:" + std::to_string(port) + "/");
  Seen told;
  told.start(client, told.watched(url));
  ASSERT_TRUE(told.finish(loop));
  GHCLI_ClientStats s = stats_of(client);
  COUNTER_READS(s, connections_failed, 1);
  COUNTER_CONTROL(s, connections_opened);
  COUNTER_CONTROL(s, connections_open);
  COUNTER_CONTROL(s, attempts);
  COUNTER_CONTROL(s, content_told);
  COUNTER_CONTROL(s, content_received);
  COUNTER_READS(s, ended, 1);
  EXPECT_EQ(s.causes[GHCLI_CAUSE_CONNECT], 1u);
  EXPECT_EQ(s.causes[GHCLI_CAUSE_NONE], 0u);
  ASSERT_EQ(told.attempts.size(), 1u);
  EXPECT_EQ(told.attempts[0].number, 0u);
  EXPECT_EQ(told.attempts[0].cause, GHCLI_CAUSE_CONNECT);
  EXPECT_TRUE(told.asked.empty()); // nothing was about to be sent
}

TEST(Observe, WhatIsOpenAndWaiting) {
  Loop loop;
  Server server(loop, [](Peer &) {}); // never answers
  GHCLI_ClientConfig cfg = config();
  cfg.limits.max_connections_per_key = 1;
  cfg.protocol = GHCLI_PROTOCOL_HTTP1;
  Client client(loop, cfg);
  Url url(url_of(server, "/"));
  Told first, second;
  first.start(client, first.options(url));
  second.start(client, second.options(url));
  ASSERT_TRUE(loop.until([&] {
    const GHCLI_ClientStats s = stats_of(client);
    return s.connections_open == 1 && s.waiting == 1;
  }));
  GHCLI_ClientStats s = stats_of(client);
  COUNTER_CONTROL(s, connections_idle);
  COUNTER_CONTROL(s, ended);
  COUNTER_READS(s, waiting, 1);
  EXPECT_EQ(ghcli_request_cancel(first.r), GHCLI_OK);
  EXPECT_EQ(ghcli_request_cancel(second.r), GHCLI_OK);
  ASSERT_TRUE(first.finish(loop));
  ASSERT_TRUE(second.finish(loop));
}

TEST(Observe, AConnectionBeingMade) {
  Loop loop;
  Names names("127.0.0.1");
  GHCLI_ClientConfig cfg = config();
  cfg.resolver = &names.r;
  Client client(loop, cfg);
  Url url("http://silent.example/"); // whose lookup never answers
  Told told;
  told.start(client, told.options(url));
  ASSERT_TRUE(loop.until([&] { return stats_of(client).connecting == 1; }));
  GHCLI_ClientStats s = stats_of(client);
  COUNTER_READS(s, connecting, 1);
  COUNTER_CONTROL(s, connections_open);
  EXPECT_EQ(ghcli_request_cancel(told.r), GHCLI_OK);
  ASSERT_TRUE(told.finish(loop));
  EXPECT_EQ(stats_of(client).causes[GHCLI_CAUSE_CANCELED], 1u);
}

TEST(Observe, ACacheAskingBehindAResponse) {
  Loop loop;
  Server server(loop, [](Peer & p) {
    while (p.requests() > p.stage) {
      p.stage++;
      p.write("HTTP/1.1 200 OK\r\nCache-Control: max-age=0, "
              "stale-while-revalidate=60\r\nContent-Length: 5\r\n\r\nhello");
    }
  });
  GHCLI_Cache * cache = nullptr;
  ASSERT_EQ(ghcli_cache_create(nullptr, nullptr, &cache), GHCLI_OK);
  GHCLI_ClientConfig cfg = config();
  cfg.cache = cache;
  {
    Client client(loop, cfg);
    Url url(url_of(server, "/"));
    Told first;
    first.start(client, first.options(url));
    ASSERT_TRUE(first.finish(loop)) << first.why();
    Seen second;
    second.start(client, second.watched(url));
    ASSERT_TRUE(second.finish(loop)) << second.why();
    EXPECT_EQ(second.end.cache, GHCLI_CACHE_STALE);
    EXPECT_TRUE(second.attempts.empty()); // it was not sent
    ASSERT_TRUE(loop.until([&] { return stats_of(client).content_received == 10; }));
    GHCLI_ClientStats s = stats_of(client);
    COUNTER_READS(s, attempts, 2);
    COUNTER_READS(s, cache_checks, 1);
    COUNTER_READS(s, requests, 2); // not the question
    COUNTER_READS(s, ended, 2);
    EXPECT_EQ(s.content_told, 10u) << "[check: count-check-unheard]";
    COUNTER_READS(s, content_told, 10);
    COUNTER_READS(s, content_received, 10);
    EXPECT_EQ(s.cache[GHCLI_CACHE_STALE], 1u);
    COUNTER_READS(s, content_told, 10);
    COUNTER_READS(s, content_received, 5 + (s.content_received == 10 ? 5 : 0));
  }
  ghcli_cache_release(cache);
}

TEST(Observe, TheTraceGoesWithEachSending) {
  Loop loop;
  std::string got;
  Server server(loop, [&](Peer & p) {
    if (p.asked() && p.stage++ == 0) {
      got = p.seen;
      p.write(HELLO);
    }
  });
  Client client(loop);
  Url url(url_of(server, "/"));
  Seen told;
  told.parent = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
  told.state = "vendor=1";
  const GHCLI_Field own[] = {{"tracestate", 10, "mine=2", 6, 0}};
  GHCLI_RequestOptions o = told.watched(url);
  o.fields = own;
  o.field_count = 1;
  told.start(client, o);
  ASSERT_TRUE(told.finish(loop)) << told.why();
  EXPECT_NE(got.find("traceparent: 00-0af7651916cd43dd8448eb211c80319c-"
                     "b7ad6b7169203331-01\r\n"),
      std::string::npos)
      << got;
  EXPECT_NE(got.find("tracestate: mine=2\r\n"), std::string::npos) << got;
  EXPECT_EQ(got.find("vendor=1"), std::string::npos) << got << " [check: trace-own-field]";
}

TEST(Observe, ATraceThatIsNoFieldValueIsNotSent) {
  Loop loop;
  std::string got;
  Server server(loop, [&](Peer & p) { got = p.seen; });
  Client client(loop);
  Url url(url_of(server, "/"));
  Seen told;
  told.parent = "00\r\nHost: elsewhere";
  told.start(client, told.watched(url));
  ASSERT_TRUE(told.finish(loop));
  EXPECT_EQ(told.end.result, GHCLI_ERR_INVALID);
  EXPECT_STREQ(told.end.setting, "on_sending") << "[check: trace-unsendable]";
  EXPECT_EQ(got.find("elsewhere"), std::string::npos) << got;
}

// ---- Draining --------------------------------------------------------------------------------

TEST(Drain, WhatWaitsEndsAndWhatWasSentGoesOn) {
  Loop loop;
  Peer * first_peer = nullptr;
  Server server(loop, [&](Peer & p) {
    if (p.asked() && p.stage++ == 0) {
      first_peer = &p;
    }
  });
  GHCLI_ClientConfig cfg = config();
  cfg.limits.max_connections_per_key = 1;
  cfg.protocol = GHCLI_PROTOCOL_HTTP1;
  Client client(loop, cfg);
  Url url(url_of(server, "/"));
  Told sent, waiting, late;
  sent.start(client, sent.options(url));
  ASSERT_TRUE(loop.until([&] { return first_peer != nullptr; }));
  waiting.start(client, waiting.options(url));
  ASSERT_TRUE(loop.until([&] { return stats_of(client).waiting == 1; }));
  int done = 0;
  auto count = [](void * n) { ++*static_cast<int *>(n); };
  ASSERT_EQ(ghcli_client_drain(client.c, 60000, count, &done), GHCLI_OK);
  EXPECT_EQ(ghcli_client_drain(client.c, 0, count, &done), GHCLI_ERR_REFUSED);
  ASSERT_TRUE(waiting.finish(loop));
  EXPECT_EQ(waiting.end.result, GHCLI_ERR_REFUSED);
  EXPECT_EQ(waiting.end.cause, GHCLI_CAUSE_DRAINING) << "[check: drain-queued]";
  EXPECT_EQ(waiting.end.processed, GHCLI_PROCESSED_NO);
  late.start(client, late.options(url));
  ASSERT_TRUE(late.finish(loop));
  EXPECT_EQ(late.end.cause, GHCLI_CAUSE_DRAINING) << "[check: drain-takes-nothing]";
  EXPECT_EQ(sent.ends, 0);
  EXPECT_EQ(done, 0);
  EXPECT_EQ(ghcli_client_destroy(client.c), GHCLI_ERR_REFUSED);
  first_peer->write(HELLO);
  ASSERT_TRUE(sent.finish(loop)) << sent.why();
  EXPECT_EQ(sent.end.result, GHCLI_OK);
  EXPECT_EQ(sent.body, "hello");
  EXPECT_EQ(done, 1);
  // Its connection is closed, though it could have been used again.
  EXPECT_TRUE(loop.until([&] { return first_peer->eof || first_peer->ended; }));
}

TEST(Drain, WhatWasSentIsCanceledAtTheDeadline) {
  Loop loop;
  int asked = 0;
  Server server(loop, [&](Peer & p) { asked += p.asked() && p.stage++ == 0; });
  Client client(loop);
  Url url(url_of(server, "/"));
  Told told;
  told.start(client, told.options(url));
  ASSERT_TRUE(loop.until([&] { return asked == 1; }));
  int done = 0;
  const auto from = std::chrono::steady_clock::now();
  ASSERT_EQ(ghcli_client_drain(
                client.c, 150, [](void * n) { ++*static_cast<int *>(n); }, &done),
      GHCLI_OK);
  ASSERT_TRUE(told.finish(loop)) << "[check: drain-deadline]";
  // The deadline is counted in whole milliseconds, so it may come one early.
  EXPECT_GE(std::chrono::steady_clock::now() - from, std::chrono::milliseconds(149));
  EXPECT_EQ(told.end.cause, GHCLI_CAUSE_DRAINING) << told.why();
  EXPECT_EQ(told.end.processed, GHCLI_PROCESSED_MAYBE);
  EXPECT_EQ(done, 1);
}

TEST(Drain, ARetryThatWaitsIsNotMade) {
  Loop loop;
  Server server(loop, [](Peer & p) {
    if (p.asked() && p.stage++ == 0) {
      p.write("HTTP/1.1 503 No\r\nRetry-After: 30\r\nContent-Length: 0\r\n\r\n");
    }
  });
  Client client(loop, retrying());
  Url url(url_of(server, "/"));
  Seen told;
  told.start(client, told.watched(url));
  ASSERT_TRUE(loop.until([&] { return told.attempts.size() == 1; }));
  ASSERT_EQ(ghcli_client_drain(client.c, 60000, nullptr, nullptr), GHCLI_OK);
  ASSERT_TRUE(told.finish(loop));
  EXPECT_EQ(told.end.cause, GHCLI_CAUSE_DRAINING) << told.why();
}

TEST(Drain, AnIdleClientIsDoneAtOnce) {
  Loop loop;
  Client client(loop);
  int done = 0;
  ASSERT_EQ(ghcli_client_drain(
                client.c, 0, [](void * n) { ++*static_cast<int *>(n); }, &done),
      GHCLI_OK);
  EXPECT_EQ(done, 1);
  EXPECT_EQ(ghcli_client_drain(nullptr, 0, nullptr, nullptr), GHCLI_ERR_INVALID);
}

// ---- Settings given anew ---------------------------------------------------------------------

TEST(Configure, ARequestKeepsWhatItWasCreatedWith) {
  Loop loop;
  std::vector<std::string> heads;
  Peer * held = nullptr;
  Server server(loop, [&](Peer & p) {
    while (p.requests() > p.stage) {
      p.stage++;
      heads.push_back(p.seen.substr(p.seen.rfind("GET ")));
      if (held == nullptr) {
        held = &p; // the first is answered late
      } else {
        p.write(HELLO);
      }
    }
  });
  GHCLI_ClientConfig cfg = config();
  cfg.user_agent = "one";
  cfg.protocol = GHCLI_PROTOCOL_HTTP1;
  Client client(loop, cfg);
  Url url(url_of(server, "/"));
  Told first, before, after;
  first.start(client, first.options(url));
  ASSERT_TRUE(loop.until([&] { return held != nullptr; }));
  GHCLI_RequestOptions o = before.options(url);
  ASSERT_EQ(ghcli_request_create(client.c, &o, &before.r), GHCLI_OK);
  cfg.user_agent = "two";
  const char * problem = "?";
  ASSERT_EQ(ghcli_client_configure(client.c, &cfg, &problem), GHCLI_OK);
  EXPECT_EQ(problem, nullptr);
  ASSERT_EQ(ghcli_request_start(before.r, loop.gcu), GHCLI_OK);
  ASSERT_TRUE(before.finish(loop)) << before.why();
  ASSERT_EQ(before.end.result, GHCLI_OK) << before.why();
  after.start(client, after.options(url));
  ASSERT_TRUE(after.finish(loop)) << after.why();
  ASSERT_EQ(after.end.result, GHCLI_OK) << after.why();
  held->write(HELLO);
  ASSERT_TRUE(first.finish(loop)) << first.why();
  ASSERT_EQ(heads.size(), 3u);
  EXPECT_NE(heads[1].find("User-Agent: one\r\n"), std::string::npos) << heads[1];
  EXPECT_NE(heads[2].find("User-Agent: two\r\n"), std::string::npos) << heads[2];
  EXPECT_EQ(after.end.reused, 0); // though two connections of the old settings are idle
  EXPECT_EQ(stats_of(client).connections_opened, 3u);
  // What nothing uses is closed.
  EXPECT_TRUE(loop.until([&] { return stats_of(client).connections_open == 1; })) << "[check: reload-closes-old]";
}

// A connection goes by the settings of its request, so the next one goes by the new ones.
TEST(Configure, ConnectionsAreMadeAnew) {
  Loop loop;
  const std::string big = "HTTP/1.1 200 OK\r\nX-Big: " + std::string(2000, 'x') +
      "\r\nContent-Length: 5\r\n\r\nhello";
  Server server(loop, [&](Peer & p) {
    while (p.requests() > p.stage) {
      p.stage++;
      p.write(big);
    }
  });
  GHCLI_ClientConfig cfg = config();
  Client client(loop, cfg);
  Url url(url_of(server, "/"));
  Told before, after;
  before.start(client, before.options(url));
  ASSERT_TRUE(before.finish(loop)) << before.why();
  ASSERT_EQ(before.end.result, GHCLI_OK) << before.why();
  cfg.limits.max_response_head_bytes = 1024;
  ASSERT_EQ(ghcli_client_configure(client.c, &cfg, nullptr), GHCLI_OK);
  after.start(client, after.options(url));
  ASSERT_TRUE(after.finish(loop)) << after.why();
  EXPECT_EQ(after.end.cause, GHCLI_CAUSE_LIMIT) << after.why() << " [check: reload-lanes]";
}

TEST(Configure, AllOfItOrNone) {
  Loop loop;
  std::string got;
  Server server(loop, [&](Peer & p) {
    if (p.asked() && p.stage++ == 0) {
      got = p.seen;
      p.write(HELLO);
    }
  });
  GHCLI_ClientConfig cfg = config();
  cfg.user_agent = "one";
  Client client(loop, cfg);
  const char * problem = nullptr;
  GHCLI_ClientConfig other = cfg;
  other.user_agent = "two";
  other.limits.max_connections++;
  EXPECT_EQ(ghcli_client_configure(client.c, &other, &problem), GHCLI_ERR_INVALID);
  EXPECT_STREQ(problem, "limits.max_connections cannot be changed")
      << "[check: reload-fixed]";
  other = cfg;
  other.user_agent = "two";
  const char * const bad[] = {"https://not.cleartext/"};
  other.cleartext_origins = bad;
  other.cleartext_origin_count = 1;
  EXPECT_EQ(ghcli_client_configure(client.c, &other, &problem), GHCLI_ERR_INVALID);
  other = cfg;
  other.user_agent = "two";
  other.protocol = static_cast<GHCLI_Protocol>(99);
  EXPECT_EQ(ghcli_client_configure(client.c, &other, &problem), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_client_configure(client.c, nullptr, &problem), GHCLI_ERR_INVALID);
  Url url(url_of(server, "/"));
  Told told;
  told.start(client, told.options(url));
  ASSERT_TRUE(told.finish(loop)) << told.why();
  EXPECT_NE(got.find("User-Agent: one\r\n"), std::string::npos) << got;
  ASSERT_EQ(ghcli_client_drain(client.c, 0, nullptr, nullptr), GHCLI_OK);
  EXPECT_EQ(ghcli_client_configure(client.c, &cfg, &problem), GHCLI_ERR_REFUSED);
}

} // namespace

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

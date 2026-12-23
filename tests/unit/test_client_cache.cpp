/**
 * @file
 *
 * Responses used again, over sockets.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-client/http-client.h>

#include <cstring>
#include <functional>
#include <string>
#include <vector>

#include "../../src/cache/store.h"
#include "client_world.h"
#include "counting_allocator.h"
#include "site.h"

using namespace page;

namespace {

std::string reply(const std::string & body, const std::string & fields,
    const std::string & status = "200 OK") {
  return "HTTP/1.1 " + status + "\r\n" + fields + "Content-Length: " +
      std::to_string(body.size()) + "\r\n\r\n" + body;
}

struct Store {
  GHCLI_Cache * cache = nullptr;
  explicit Store(const GHCLI_CacheConfig * config = nullptr) {
    EXPECT_EQ(ghcli_cache_create(nullptr, config, &cache), GHCLI_OK);
  }
  ~Store() {
    ghcli_cache_release(cache);
  }
  GHCLI_ClientConfig with() const {
    GHCLI_ClientConfig c;
    ghcli_client_config_default(&c);
    c.cache = cache;
    return c;
  }
};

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
    static const char * const names[] = {
        "unused", "miss", "hit", "stale", "validated", "unavailable"};
    return std::to_string(status) + " " + body + " " + names[end.cache];
  }
};

GHCLI_Field field(const char * name, const char * value) {
  GHCLI_Field f{};
  f.name = name;
  f.name_len = std::strlen(name);
  f.value = value;
  f.value_len = std::strlen(value);
  return f;
}

Change with_field(const GHCLI_Field & f) {
  return [&f](GHCLI_RequestOptions & o) {
    o.fields = &f;
    o.field_count = 1;
  };
}

Change method(const char * m) {
  return [m](GHCLI_RequestOptions & o) { o.method = m; };
}

} // namespace

TEST(ClientCache, AFreshResponseIsNotAskedForAgain) {
  Loop loop;
  Site s(loop, [](const Asked &) {
    return reply("one", "Cache-Control: max-age=60\r\n");
  });
  Store store;
  Client c(loop, store.with());
  Ran first(c, s.server.url("/a"));
  EXPECT_EQ(first.sum(), "200 one miss");
  Ran second(c, s.server.url("/a#part"));
  EXPECT_EQ(second.sum(), "200 one hit") << "[check: cache-hit]";
  EXPECT_EQ(second.end.attempts, 0u);
  EXPECT_EQ(s.asked.size(), 1u);
  Ran head(c, s.server.url("/a"), method("HEAD"));
  EXPECT_EQ(head.sum(), "200  hit") << "[check: cache-head]";
  EXPECT_EQ(s.asked.size(), 1u);
  Ran other(c, s.server.url("/a?b=1"));
  EXPECT_EQ(other.sum(), "200 one miss") << "[check: cache-key]";
  EXPECT_EQ(s.asked.size(), 2u);
}

TEST(ClientCache, WhatIsStaleIsAskedAbout) {
  Loop loop;
  Site s(loop, [](const Asked & a) {
    return a.has("If-None-Match: \"v\"\r\n")
        ? std::string("HTTP/1.1 304 Not Modified\r\nETag: \"v\"\r\nX-New: 1\r\n\r\n")
        : reply("one", "Cache-Control: max-age=0\r\nETag: \"v\"\r\n");
  });
  Store store;
  Client c(loop, store.with());
  Ran first(c, s.server.url("/a"));
  Ran second(c, s.server.url("/a"));
  EXPECT_EQ(second.sum(), "200 one validated") << "[check: cache-validated]";
  EXPECT_EQ(s.asked.size(), 2u);
}

TEST(ClientCache, AnUnchangedTagWithoutAValueStoredIsAskedForWhole) {
  Loop loop;
  Site s(loop, [](const Asked & a) {
    return a.has("If-None-Match: ")
        ? std::string("HTTP/1.1 304 Not Modified\r\nETag: \"other\"\r\n\r\n")
        : reply("new", "Cache-Control: max-age=0\r\nETag: \"v\"\r\n");
  });
  Store store;
  Client c(loop, store.with());
  Ran first(c, s.server.url("/a"));
  Ran second(c, s.server.url("/a"));
  EXPECT_EQ(second.sum(), "200 new miss") << "[check: cache-other-304]";
  ASSERT_EQ(s.asked.size(), 3u);
  EXPECT_FALSE(s.asked[2].has("If-None-Match: ")) << s.asked[2].head;
}

TEST(ClientCache, VaryAndAuthorizationKeepThemApart) {
  Loop loop;
  Site s(loop, [](const Asked & a) {
    return reply(a.has("X-Who: b") || a.has("Authorization: B") ? "b" : "a",
        "Cache-Control: max-age=60\r\nVary: X-Who\r\n");
  });
  Store store;
  Client c(loop, store.with());
  const GHCLI_Field a = field("X-Who", "a"), b = field("X-Who", "b");
  EXPECT_EQ(Ran(c, s.server.url("/v"), with_field(a)).sum(), "200 a miss");
  EXPECT_EQ(Ran(c, s.server.url("/v"), with_field(b)).sum(), "200 b miss")
      << "[check: cache-vary]";
  EXPECT_EQ(Ran(c, s.server.url("/v"), with_field(a)).sum(), "200 a hit");
  EXPECT_EQ(Ran(c, s.server.url("/v"), with_field(b)).sum(), "200 b hit");
  const GHCLI_Field one = field("Authorization", "A"), two = field("Authorization", "B");
  EXPECT_EQ(Ran(c, s.server.url("/w"), with_field(one)).sum(), "200 a miss");
  EXPECT_EQ(Ran(c, s.server.url("/w"), with_field(two)).sum(), "200 b miss")
      << "[check: cache-authorization]";
  EXPECT_EQ(Ran(c, s.server.url("/w")).sum(), "200 a miss") << "[check: cache-nobody]";
  EXPECT_EQ(Ran(c, s.server.url("/w"), with_field(one)).sum(), "200 a hit");
}

TEST(ClientCache, AChangeForgetsWhatWasKept) {
  Loop loop;
  int made = 0;
  Site s(loop, [&](const Asked & a) {
    if (a.line.rfind("GET", 0) != 0) {
      return reply("", "", "204 No Content");
    }
    return reply(std::to_string(++made), "Cache-Control: max-age=60\r\n");
  });
  Store store;
  Client c(loop, store.with());
  Ran(c, s.server.url("/a"));
  Ran(c, s.server.url("/a"), method("DELETE"));
  EXPECT_EQ(Ran(c, s.server.url("/a")).sum(), "200 2 miss") << "[check: cache-invalidate]";
}

TEST(ClientCache, OnlyIfCachedDoesNotAsk) {
  Loop loop;
  Site s(loop, [](const Asked &) {
    return reply("one", "Cache-Control: max-age=60\r\n");
  });
  Store store;
  Client c(loop, store.with());
  const GHCLI_Field only = field("Cache-Control", "only-if-cached");
  Ran none(c, s.server.url("/a"), with_field(only));
  EXPECT_EQ(none.sum(), "504  unavailable") << "[check: cache-only-if-cached]";
  EXPECT_EQ(none.end.result, GHCLI_OK);
  EXPECT_EQ(s.asked.size(), 0u);
}

TEST(ClientCache, AStaleOneStandsInForAnError) {
  Loop loop;
  int n = 0;
  Site s(loop, [&](const Asked &) {
    return n++ == 0 ? reply("one", "Cache-Control: max-age=0, stale-if-error=60\r\n")
                    : reply("down", "", "503 Down");
  });
  Store store;
  Client c(loop, store.with());
  Ran(c, s.server.url("/a"));
  EXPECT_EQ(Ran(c, s.server.url("/a")).sum(), "200 one stale") << "[check: cache-if-error]";
}

TEST(ClientCache, AStaleOneIsUsedWhileTheServerIsAsked) {
  Loop loop;
  int n = 0;
  Site s(loop, [&](const Asked &) {
    return reply(std::to_string(++n),
        "Cache-Control: max-age=0, stale-while-revalidate=60\r\n");
  });
  Store store;
  Client c(loop, store.with());
  Ran(c, s.server.url("/a"));
  EXPECT_EQ(Ran(c, s.server.url("/a")).sum(), "200 1 stale");
  EXPECT_TRUE(loop.until([&] { return n == 2; })) << "[check: cache-behind]";
}

TEST(ClientCache, ARedirectThatIsKeptIsFollowedWithoutAsking) {
  Loop loop;
  Site s(loop, [](const Asked & a) {
    return a.line.find(" /old ") != std::string::npos
        ? reply("", "Location: /new\r\nCache-Control: max-age=60\r\n", "301 Moved")
        : reply("here", "Cache-Control: max-age=60\r\n");
  });
  Store store;
  Client c(loop, store.with());
  Ran(c, s.server.url("/old"));
  Ran again(c, s.server.url("/old"));
  EXPECT_EQ(again.sum(), "200 here hit");
  EXPECT_EQ(again.end.redirects, 1u);
  EXPECT_EQ(s.asked.size(), 2u) << "[check: cache-redirect]";
}

TEST(ClientCache, ALargeOneComesBackInPiecesAsItIsTaken) {
  Loop loop;
  const std::string large(300000, 'x');
  Site s(loop, [&](const Asked &) {
    return reply(large, "Cache-Control: max-age=60\r\n");
  });
  Store store;
  GHCLI_ClientConfig cfg = store.with();
  cfg.limits.max_stream_buffered_bytes = 65536;
  Client c(loop, cfg);
  Ran(c, s.server.url("/a"));
  Ran again(c, s.server.url("/a"));
  EXPECT_EQ(again.end.cache, GHCLI_CACHE_HIT);
  EXPECT_EQ(again.body.size(), large.size()) << "[check: cache-large]";
  EXPECT_TRUE(again.body == large);

  Url u(s.server.url("/a"));
  Told slow;
  slow.consume = false;
  GHCLI_RequestOptions o = slow.options(u);
  slow.start(c, o);
  EXPECT_TRUE(loop.until([&] { return slow.held >= 65536; }));
  loop.run_for(100);
  EXPECT_EQ(slow.ends, 0) << "[check: cache-window]";
  EXPECT_LE(slow.held, 65536u);
  slow.consume = true;
  EXPECT_EQ(ghcli_request_consume(slow.r, slow.held), GHCLI_OK);
  EXPECT_TRUE(slow.finish(loop)) << "[check: cache-resume]";
  EXPECT_TRUE(slow.body == large);
}

TEST(ClientCache, ADownloadThatIsNotFinishedIsNotKept) {
  Loop loop;
  const std::string large(300000, 'x');
  Site s(loop, [&](const Asked &) {
    return reply(large, "Cache-Control: max-age=60\r\n");
  });
  Store store;
  Client c(loop, store.with());
  Url u(s.server.url("/a"));
  Told cut;
  GHCLI_RequestOptions o = cut.options(u);
  cut.on_content = [&] { EXPECT_EQ(ghcli_request_cancel(cut.r), GHCLI_OK); };
  cut.start(c, o);
  EXPECT_TRUE(cut.finish(loop));
  Ran again(c, s.server.url("/a"));
  EXPECT_EQ(again.end.cache, GHCLI_CACHE_MISS) << "[check: cache-cut]";
  EXPECT_EQ(s.asked.size(), 2u);
}

TEST(ClientCache, AStoredResponseIsDecodedEachTime) {
  Loop loop;
  const uint8_t coded[] = {31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 203, 72, 205, 201, 201, 7,
      0, 134, 166, 16, 54, 5, 0, 0, 0};
  Site s(loop, [&](const Asked &) {
    return reply(std::string(reinterpret_cast<const char *>(coded), sizeof coded),
        "Cache-Control: max-age=60\r\nContent-Encoding: gzip\r\n");
  });
  Store store;
  Client c(loop, store.with());
  EXPECT_EQ(Ran(c, s.server.url("/a")).sum(), "200 hello miss");
  EXPECT_EQ(Ran(c, s.server.url("/a")).sum(), "200 hello hit") << "[check: cache-coded]";
}

TEST(ClientCache, AHeadFreshensOrRemovesWhatIsStored) {
  Loop loop;
  std::string length = "3";
  Site s(loop, [&](const Asked & a) {
    if (a.line.rfind("HEAD", 0) == 0) {
      return "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nETag: \"v\"\r\n"
             "Content-Length: " + length + "\r\n\r\n";
    }
    if (a.has("If-None-Match: ")) {
      return std::string("HTTP/1.1 304 Not Modified\r\nETag: \"v\"\r\n\r\n");
    }
    return reply("one", "Cache-Control: max-age=0\r\nETag: \"v\"\r\n");
  });
  Store store;
  Client c(loop, store.with());
  Ran(c, s.server.url("/a"));
  Ran(c, s.server.url("/a"), method("HEAD"));
  EXPECT_EQ(Ran(c, s.server.url("/a")).sum(), "200 one hit") << "[check: cache-head-freshens]";
  Ran(c, s.server.url("/b"));
  length = "4";
  Ran(c, s.server.url("/b"), method("HEAD"));
  Ran last(c, s.server.url("/b"));
  EXPECT_EQ(last.sum(), "200 one miss") << "[check: cache-head-removes]";
}

TEST(ClientCache, AClientIsDestroyedWhileTheServerIsAskedBehind) {
  Loop loop;
  int n = 0;
  Site s(loop, [&](const Asked &) {
    return n++ == 0
        ? reply("one", "Cache-Control: max-age=0, stale-while-revalidate=60\r\n")
        : std::string();
  });
  counting_allocator::Counting count;
  {
    GHCLI_Cache * cache = nullptr;
    ASSERT_EQ(ghcli_cache_create(&count.allocator, nullptr, &cache), GHCLI_OK);
    GHCLI_ClientConfig cfg;
    ghcli_client_config_default(&cfg);
    cfg.cache = cache;
    cfg.allocator = &count.allocator;
    Client c(loop, cfg);
    ghcli_cache_release(cache);
    Ran(c, s.server.url("/a"));
    EXPECT_EQ(Ran(c, s.server.url("/a")).sum(), "200 one stale");
    EXPECT_TRUE(loop.until([&] { return n == 2; }));
  }
  EXPECT_EQ(count.allocations.load(), count.frees.load()) << "[check: cache-behind-freed]";
  EXPECT_EQ(count.Damaged(), 0u);
}

// A store that answers when it is told to.
struct Slow {
  GHCLI_CacheStore inner{};
  std::vector<std::function<void()>> waiting;
  std::vector<GHCLI_CacheAsk *> asks;
  int taken_back = 0;
  Slow() {
    EXPECT_EQ(ghcli_cache_memory(ghcli_allocator_default(), 1 << 20, 1 << 19, &inner),
        GHCLI_OK);
  }
  ~Slow() {
    inner.destroy(inner.user);
  }
  void answer() {
    while (!waiting.empty()) {
      const std::function<void()> next = waiting.front();
      waiting.erase(waiting.begin());
      asks.erase(asks.begin());
      next();
    }
  }
  GHCLI_CacheStore table() {
    GHCLI_CacheStore t{};
    t.user = this;
    t.find = [](void * u, const uint8_t * key, size_t len, size_t most, GHCLI_CacheAsk * ask) {
      Slow * me = static_cast<Slow *>(u);
      const std::vector<uint8_t> k(key, key + len);
      me->asks.push_back(ask);
      me->waiting.push_back(
          [me, k, most, ask] { me->inner.find(me->inner.user, k.data(), k.size(), most, ask); });
    };
    t.read = [](void * u, uint64_t id, uint64_t at, size_t most, GHCLI_CacheAsk * ask) {
      Slow * me = static_cast<Slow *>(u);
      me->asks.push_back(ask);
      me->waiting.push_back(
          [me, id, at, most, ask] { me->inner.read(me->inner.user, id, at, most, ask); });
    };
    t.take_back = [](void * u, GHCLI_CacheAsk * ask) {
      Slow * me = static_cast<Slow *>(u);
      for (size_t i = 0; i < me->asks.size(); i++) {
        if (me->asks[i] == ask) {
          me->asks.erase(me->asks.begin() + static_cast<long>(i));
          me->waiting.erase(me->waiting.begin() + static_cast<long>(i));
          me->taken_back++;
          break;
        }
      }
    };
    t.begin = [](void * u, const uint8_t * key, size_t len) {
      Slow * me = static_cast<Slow *>(u);
      return me->inner.begin(me->inner.user, key, len);
    };
    t.append = [](void * u, GHCLI_CacheWrite * w, const uint8_t * data, size_t len) {
      Slow * me = static_cast<Slow *>(u);
      return me->inner.append(me->inner.user, w, data, len);
    };
    t.commit = [](void * u, GHCLI_CacheWrite * w, const uint8_t * about, size_t len,
                   uint64_t instead_of) {
      Slow * me = static_cast<Slow *>(u);
      me->inner.commit(me->inner.user, w, about, len, instead_of);
    };
    t.drop = [](void * u, GHCLI_CacheWrite * w) {
      Slow * me = static_cast<Slow *>(u);
      me->inner.drop(me->inner.user, w);
    };
    t.update = [](void * u, uint64_t id, const uint8_t * about, size_t len) {
      Slow * me = static_cast<Slow *>(u);
      me->inner.update(me->inner.user, id, about, len);
    };
    t.remove = [](void * u, const uint8_t * key, size_t len) {
      Slow * me = static_cast<Slow *>(u);
      me->inner.remove(me->inner.user, key, len);
    };
    t.clear = [](void * u) {
      Slow * me = static_cast<Slow *>(u);
      me->inner.clear(me->inner.user);
    };
    return t;
  }
};

TEST(ClientCache, AStoreMayAnswerLaterAndIsTakenBackFrom) {
  Loop loop;
  Site s(loop, [](const Asked &) {
    return reply("one", "Cache-Control: max-age=60\r\n");
  });
  Slow slow;
  const GHCLI_CacheStore table = slow.table();
  GHCLI_CacheConfig config{};
  config.store = &table;
  Store store(&config);
  Client c(loop, store.with());

  auto run = [&](const char * path) {
    Url u(s.server.url(path));
    Told t;
    GHCLI_RequestOptions o = t.options(u);
    t.start(c, o);
    EXPECT_TRUE(loop.until([&] {
      slow.answer();
      return t.ends > 0;
    }));
    return std::to_string(t.status) + " " + t.body + " " + std::to_string(t.end.cache);
  };
  EXPECT_EQ(run("/a"), "200 one " + std::to_string(GHCLI_CACHE_MISS));
  EXPECT_EQ(run("/a"), "200 one " + std::to_string(GHCLI_CACHE_HIT));

  Url u(s.server.url("/a"));
  Told gone;
  GHCLI_RequestOptions o = gone.options(u);
  gone.start(c, o);
  EXPECT_TRUE(loop.until([&] { return slow.waiting.size() == 1; }));
  EXPECT_EQ(ghcli_request_cancel(gone.r), GHCLI_OK);
  EXPECT_TRUE(gone.finish(loop));
  EXPECT_EQ(slow.taken_back, 1) << "[check: cache-take-back]";
  EXPECT_EQ(slow.waiting.size(), 0u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

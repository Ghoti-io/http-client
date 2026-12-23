/**
 * @file
 *
 * What a private cache may do with a response, clause by clause of RFC 9111.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-client/http-client.h>

#include "../../src/cache/cache.h"

#include <initializer_list>
#include <string>
#include <utility>

namespace {

constexpr int64_t NOW = 1000000000; // Sun, 09 Sep 2001 01:46:40 GMT
const char * const DATE = "Sun, 09 Sep 2001 01:46:40 GMT";
const char * const HOUR_LATER = "Sun, 09 Sep 2001 02:46:40 GMT";
const char * const DAY_BEFORE = "Sat, 08 Sep 2001 01:46:40 GMT";
const char * const YEARS_BEFORE = "Thu, 01 Dec 1994 16:00:00 GMT";

struct Fields {
  GHTTP_Headers * h = nullptr;
  Fields(std::initializer_list<std::pair<const char *, const char *>> all) {
    EXPECT_EQ(ghttp_headers_create(nullptr, &h), GHTTP_OK);
    for (const auto & f : all) {
      EXPECT_EQ(ghttp_headers_add(h, f.first, f.second), GHTTP_OK);
    }
  }
  explicit Fields(GHTTP_Headers * all) : h(all) {}
  Fields(const Fields &) = delete;
  Fields & operator=(const Fields &) = delete;
  ~Fields() { ghttp_headers_destroy(h); }
  std::string text() const {
    std::string s;
    GHTTP_Field f;
    for (size_t i = 0; ghttp_headers_at(h, i, &f) == GHTTP_OK; i++) {
      s += std::string(f.name, f.name_len) + "=" + std::string(f.value, f.value_len) + ";";
    }
    return s;
  }
};

GHCLI_CacheSays says(const Fields & f) {
  GHCLI_CacheSays s;
  ghcli_cache_says(f.h, &s);
  return s;
}

GHCLI_CacheSays asks(const char * control = nullptr) {
  Fields f{};
  if (control != nullptr) {
    EXPECT_EQ(ghttp_headers_add(f.h, "Cache-Control", control), GHTTP_OK);
  }
  GHCLI_CacheSays s;
  ghcli_cache_asks(f.h, &s);
  return s;
}

GHCLI_CacheSays control(const char * text) {
  return says(Fields{{"Cache-Control", text}});
}

GHCLI_CacheLife life(const Fields & f, int status = 200, int64_t asked = NOW) {
  const GHCLI_CacheSays s = says(f);
  GHCLI_CacheLife l;
  ghcli_cache_life(status, f.h, &s, asked, NOW, &l);
  return l;
}

bool stores(const Fields & f, int status = 200, const char * asked = nullptr) {
  const GHCLI_CacheSays s = says(f);
  const GHCLI_CacheSays a = asks(asked);
  const GHCLI_CacheLife l = life(f, status);
  return ghcli_cache_may_store(status, f.h, &a, &s, &l) != 0;
}

// What is done with a response of @p response, @p after seconds, for a request of @p asked.
GHCLI_CacheUse use(const char * response, int64_t after, const char * asked = nullptr) {
  const Fields f{{"Cache-Control", response}};
  const GHCLI_CacheSays s = says(f);
  const GHCLI_CacheSays a = asks(asked);
  const GHCLI_CacheLife l = life(f);
  return ghcli_cache_use(&a, &s, &l, NOW + after);
}

bool covers(const char * response, int64_t after, const char * asked = nullptr) {
  const Fields f{{"Cache-Control", response}};
  const GHCLI_CacheSays s = says(f);
  const GHCLI_CacheSays a = asks(asked);
  const GHCLI_CacheLife l = life(f);
  return ghcli_cache_covers_error(&a, &s, &l, NOW + after) != 0;
}

} // namespace

// ---- Cache-Control ---------------------------------------------------------------------

TEST(CacheRules, DirectivesAreReadInAnyCaseAndOverAllLines) {
  const GHCLI_CacheSays s =
      says(Fields{{"Cache-Control", "No-StOrE, , max-age=5"}, {"cache-control", "PUBLIC"}});
  EXPECT_EQ(s.has, GHCLI_CACHE_NO_STORE | GHCLI_CACHE_MAX_AGE | GHCLI_CACHE_PUBLIC)
      << "[check: cache-control-lines]";
  EXPECT_EQ(s.max_age, 5);
  EXPECT_EQ(control("unknown, no-stores, xno-store").has, 0u);
}

TEST(CacheRules, WhatIsInQuotesIsNoDirective) {
  const GHCLI_CacheSays s = control("extension=\"max-age=3600, no-store, x\", max-age=1");
  EXPECT_EQ(s.has, (unsigned)GHCLI_CACHE_MAX_AGE) << "[check: cache-control-quoted]";
  EXPECT_EQ(s.max_age, 1);
  EXPECT_EQ(control("a=\"\\\", max-age=9\"").has, 0u) << "[check: cache-control-escaped]";
  EXPECT_EQ(control("a=\"b, max-age=9").has, 0u);
  EXPECT_EQ(control("no-cache=\"set-cookie, a\"").has, (unsigned)GHCLI_CACHE_NO_CACHE);
}

TEST(CacheRules, AnAgeIsANumberOfSecondsOrNothing) {
  EXPECT_EQ(control("max-age=003600").max_age, 3600);
  EXPECT_EQ(control("max-age=\"3600\"").max_age, 3600);
  EXPECT_EQ(control("max-age=99999999999999999999999").max_age, GHCLI_CACHE_SECONDS_MAX)
      << "[check: cache-seconds-max]";
  for (const char * bad : {"max-age=3600.0", "max-age=a100", "max-age=100a", "max-age='9'",
           "max-age =9", "max-age= 9", "max-age", "max-age=", "max-age=-9"}) {
    const GHCLI_CacheSays s = control(bad);
    EXPECT_EQ(s.has, (unsigned)GHCLI_CACHE_MAX_AGE) << bad;
    EXPECT_EQ(s.max_age, 0) << bad << " [check: cache-age-bad]";
  }
  EXPECT_EQ(control("max-age=1, max-age=9").max_age, 1) << "[check: cache-control-first]";
}

TEST(CacheRules, MaxStaleWithoutANumberIsAnyAge) {
  EXPECT_EQ(asks("max-stale").max_stale, GHCLI_CACHE_SECONDS_MAX);
  EXPECT_EQ(asks("max-stale=7").max_stale, 7);
  EXPECT_EQ(asks("max-stale=x").max_stale, 0) << "[check: cache-max-stale-bad]";
}

TEST(CacheRules, PragmaCountsInARequestWithoutCacheControl) {
  GHCLI_CacheSays s;
  const Fields alone{{"Pragma", "x, No-Cache"}};
  ghcli_cache_asks(alone.h, &s);
  EXPECT_EQ(s.has, (unsigned)GHCLI_CACHE_NO_CACHE) << "[check: cache-pragma]";
  const Fields both{{"Pragma", "no-cache"}, {"Cache-Control", "max-stale=1"}};
  ghcli_cache_asks(both.h, &s);
  EXPECT_EQ(s.has, (unsigned)GHCLI_CACHE_MAX_STALE);
  EXPECT_EQ(says(alone).has, 0u);
}

// ---- Freshness --------------------------------------------------------------------------

TEST(CacheRules, MaxAgeComesBeforeExpires) {
  const GHCLI_CacheLife l = life(Fields{
      {"Date", DATE}, {"Expires", HOUR_LATER}, {"Cache-Control", "max-age=5, s-maxage=9"}});
  EXPECT_EQ(l.lifetime, 5) << "[check: cache-max-age-first]";
  EXPECT_EQ(l.heuristic, 0);
}

TEST(CacheRules, ExpiresCountsFromTheServersDate) {
  EXPECT_EQ(life(Fields{{"Expires", HOUR_LATER}}).lifetime, 3600);
  EXPECT_EQ(life(Fields{{"Date", DAY_BEFORE}, {"Expires", HOUR_LATER}}).lifetime, 90000)
      << "[check: cache-expires-date]";
  EXPECT_EQ(life(Fields{{"Expires", YEARS_BEFORE}}).lifetime, 0);
  EXPECT_EQ(life(Fields{{"Expires", "SUN, 09 sep 2001 02:46:40 gmt"}}).lifetime, 3600);
  for (const char * bad : {"0", "", "Sun, 09 Sep 2001 02:46:40 UTC",
           "Sun, 09 Sep 2001 02:46:40 AEST", "Sun 09 Sep 2001 02:46:40 GMT",
           "Sun, 09  Sep 2001 02:46:40 GMT", "Sun, 09-Sep-2001 02:46:40 GMT",
           "Sun, 09 Sep 2001 02.46.40 GMT", "Sun, 09 Sep 2001 2:46:40 GMT"}) {
    const GHCLI_CacheLife l = life(Fields{{"Expires", bad}, {"Last-Modified", YEARS_BEFORE}});
    EXPECT_EQ(l.lifetime, 0) << bad << " [check: cache-expires-bad]";
    EXPECT_EQ(l.heuristic, 0) << bad;
  }
}

TEST(CacheRules, AGuessIsATenthOfTheTimeSinceItChangedAndADayAtMost) {
  const GHCLI_CacheLife l = life(Fields{{"Date", DATE}, {"Last-Modified", DAY_BEFORE}});
  EXPECT_EQ(l.lifetime, 8640) << "[check: cache-guess]";
  EXPECT_EQ(l.heuristic, 1);
  EXPECT_EQ(life(Fields{{"Last-Modified", YEARS_BEFORE}}).lifetime, 86400)
      << "[check: cache-guess-max]";
  EXPECT_EQ(life(Fields{{"Last-Modified", HOUR_LATER}}).lifetime, 0);
  EXPECT_EQ(life(Fields{}).lifetime, 0);
  for (int status : {201, 202, 302, 307, 403, 500, 502, 503, 504, 599}) {
    EXPECT_EQ(life(Fields{{"Last-Modified", DAY_BEFORE}}, status).lifetime, 0)
        << status << " [check: cache-guess-status]";
    EXPECT_GT(life(Fields{{"Last-Modified", DAY_BEFORE}, {"Cache-Control", "public"}}, status)
                  .lifetime,
        0) << status;
  }
}

TEST(CacheRules, AnAgeCountsTheWayHereAndTheServersClock) {
  EXPECT_EQ(life(Fields{{"Age", "100"}}, 200, NOW - 7).age, 107) << "[check: cache-age-delay]";
  EXPECT_EQ(life(Fields{{"Date", DAY_BEFORE}, {"Age", "100"}}).age, 86400)
      << "[check: cache-age-apparent]";
  EXPECT_EQ(life(Fields{{"Date", HOUR_LATER}}).age, 0);
  EXPECT_EQ(life(Fields{{"Age", "7, 9"}}).age, 7);
  EXPECT_EQ(life(Fields{{"Age", "7"}, {"Age", "9"}}).age, 7);
  for (const char * bad : {"abc", "-7", "7.5", "x, 9"}) {
    EXPECT_EQ(life(Fields{{"Age", bad}}).age, 0) << bad << " [check: cache-age-ignored]";
  }
  EXPECT_EQ(life(Fields{{"Age", "18446744073709551616"}}).age, GHCLI_CACHE_SECONDS_MAX);
}

TEST(CacheRules, AClockThatWasSetBackMakesItOld) {
  const GHCLI_CacheLife l = life(Fields{{"Age", "10"}});
  EXPECT_EQ(ghcli_cache_age(&l, NOW + 5), 15);
  EXPECT_EQ(ghcli_cache_age(&l, NOW - 1), GHCLI_CACHE_SECONDS_MAX)
      << "[check: cache-clock-back]";
  EXPECT_EQ(ghcli_cache_age(&l, INT64_MAX), GHCLI_CACHE_SECONDS_MAX);
}

// ---- Storing -------------------------------------------------------------------------------

TEST(CacheRules, NoStoreOfEitherSideKeepsItOut) {
  EXPECT_TRUE(stores(Fields{{"Cache-Control", "max-age=9"}}));
  EXPECT_FALSE(stores(Fields{{"Cache-Control", "max-age=9, no-store"}}))
      << "[check: cache-no-store]";
  EXPECT_FALSE(stores(Fields{{"Cache-Control", "max-age=9"}}, 200, "no-store"))
      << "[check: cache-asked-no-store]";
}

TEST(CacheRules, MustUnderstandCountsBeforeNoStore) {
  const Fields f{{"Cache-Control", "max-age=9, no-store, must-understand"}};
  EXPECT_TRUE(stores(f, 200)) << "[check: cache-must-understand]";
  EXPECT_FALSE(stores(f, 599));
  EXPECT_FALSE(stores(Fields{{"Cache-Control", "max-age=9, must-understand"}}, 599))
      << "[check: cache-not-understood]";
}

TEST(CacheRules, WhatSaysNothingIsKeptOnlyWithACodeThatAllowsIt) {
  const Fields tagged{{"ETag", "\"a\""}};
  EXPECT_TRUE(stores(tagged, 200));
  EXPECT_TRUE(stores(tagged, 404));
  EXPECT_FALSE(stores(tagged, 201)) << "[check: cache-store-status]";
  EXPECT_FALSE(stores(tagged, 302));
  for (const char * text : {"public", "private", "max-age=9"}) {
    EXPECT_TRUE(stores(Fields{{"ETag", "\"a\""}, {"Cache-Control", text}}, 302)) << text;
  }
  EXPECT_TRUE(stores(Fields{{"ETag", "\"a\""}, {"Expires", "0"}}, 302));
}

TEST(CacheRules, PartsAndWhatIsOfNoUseAreNotKept) {
  EXPECT_FALSE(stores(Fields{{"Cache-Control", "max-age=9"}}, 206)) << "[check: cache-part]";
  EXPECT_FALSE(stores(Fields{{"Cache-Control", "max-age=9"}}, 304));
  EXPECT_FALSE(stores(Fields{{"Cache-Control", "max-age=9"}}, 103));
  EXPECT_FALSE(stores(Fields{{"Cache-Control", "max-age=0"}})) << "[check: cache-no-use]";
  EXPECT_FALSE(stores(Fields{{"Cache-Control", "max-age=9"}, {"Age", "9"}}));
  EXPECT_TRUE(stores(Fields{{"Cache-Control", "max-age=0"}, {"Last-Modified", DATE}}));
  EXPECT_TRUE(stores(Fields{{"Cache-Control", "max-age=0, stale-if-error=9"}}));
  EXPECT_FALSE(stores(Fields{{"Cache-Control", "max-age=9"}, {"Vary", "a, *"}}))
      << "[check: cache-vary-star]";
}

// ---- Using ------------------------------------------------------------------------------------

TEST(CacheRules, ItIsFreshUntilItsAgeIsItsLifetime) {
  EXPECT_EQ(use("max-age=10", 9), GHCLI_CACHE_USE_FRESH);
  EXPECT_EQ(use("max-age=10", 10), GHCLI_CACHE_USE_CHECK) << "[check: cache-fresh-end]";
}

TEST(CacheRules, NoCacheOfEitherSideAsksTheServer) {
  EXPECT_EQ(use("max-age=10, no-cache", 1), GHCLI_CACHE_USE_CHECK) << "[check: cache-no-cache]";
  EXPECT_EQ(use("max-age=10, no-cache=\"a\"", 1), GHCLI_CACHE_USE_CHECK);
  EXPECT_EQ(use("max-age=10", 1, "no-cache"), GHCLI_CACHE_USE_CHECK);
  EXPECT_EQ(use("max-age=10, no-cache", 11, "max-stale"), GHCLI_CACHE_USE_CHECK);
}

TEST(CacheRules, ARequestCanWantAYoungerOne) {
  EXPECT_EQ(use("max-age=10", 5, "max-age=5"), GHCLI_CACHE_USE_FRESH);
  EXPECT_EQ(use("max-age=10", 6, "max-age=5"), GHCLI_CACHE_USE_CHECK)
      << "[check: cache-asked-max-age]";
  EXPECT_EQ(use("max-age=10", 5, "min-fresh=5"), GHCLI_CACHE_USE_FRESH);
  EXPECT_EQ(use("max-age=10", 6, "min-fresh=5"), GHCLI_CACHE_USE_CHECK)
      << "[check: cache-min-fresh]";
  EXPECT_EQ(use("max-age=10", 6, "min-fresh=5, max-stale"), GHCLI_CACHE_USE_CHECK);
}

TEST(CacheRules, ARequestCanTakeAStaleOne) {
  EXPECT_EQ(use("max-age=10", 15, "max-stale=5"), GHCLI_CACHE_USE_STALE);
  EXPECT_EQ(use("max-age=10", 16, "max-stale=5"), GHCLI_CACHE_USE_CHECK)
      << "[check: cache-max-stale]";
  EXPECT_EQ(use("max-age=10", 9999, "max-stale"), GHCLI_CACHE_USE_STALE);
  EXPECT_EQ(use("max-age=10, must-revalidate", 11, "max-stale"), GHCLI_CACHE_USE_CHECK)
      << "[check: cache-must-revalidate]";
  EXPECT_EQ(use("max-age=10, proxy-revalidate, s-maxage=1", 11, "max-stale"),
      GHCLI_CACHE_USE_STALE);
}

TEST(CacheRules, AnImmutableOneIsNotAskedAboutWhileItIsFresh) {
  EXPECT_EQ(use("max-age=10, immutable", 5, "max-age=0"), GHCLI_CACHE_USE_FRESH)
      << "[check: cache-immutable]";
  EXPECT_EQ(use("max-age=10, immutable", 5, "no-cache"), GHCLI_CACHE_USE_CHECK);
  EXPECT_EQ(use("max-age=10, immutable", 10), GHCLI_CACHE_USE_CHECK);
}

TEST(CacheRules, OneCanBeUsedWhileTheServerIsAsked) {
  const char * const text = "max-age=10, stale-while-revalidate=5";
  EXPECT_EQ(use(text, 9), GHCLI_CACHE_USE_FRESH);
  EXPECT_EQ(use(text, 15), GHCLI_CACHE_USE_BEHIND);
  EXPECT_EQ(use(text, 16), GHCLI_CACHE_USE_CHECK) << "[check: cache-behind-end]";
  EXPECT_EQ(use(text, 11, "max-age=60"), GHCLI_CACHE_USE_CHECK) << "[check: cache-behind-asked]";
  EXPECT_EQ(use("max-age=10, stale-while-revalidate=5, must-revalidate", 11),
      GHCLI_CACHE_USE_CHECK);
}

TEST(CacheRules, AnErrorIsCoveredWhereEitherSideSaysSo) {
  EXPECT_FALSE(covers("max-age=10", 11)) << "[check: cache-error-unsaid]";
  EXPECT_TRUE(covers("max-age=10", 9));
  EXPECT_TRUE(covers("max-age=10, stale-if-error=5", 15));
  EXPECT_FALSE(covers("max-age=10, stale-if-error=5", 16)) << "[check: cache-error-end]";
  EXPECT_TRUE(covers("max-age=10", 15, "stale-if-error=5"));
  EXPECT_FALSE(covers("max-age=10, stale-if-error=5, must-revalidate", 11))
      << "[check: cache-error-must]";
  EXPECT_FALSE(covers("max-age=10, stale-if-error=5, no-cache", 1));
  EXPECT_FALSE(covers("max-age=10, stale-if-error=5", 1, "no-cache"))
      << "[check: cache-error-forced]";
  EXPECT_TRUE(covers("max-age=10", 1, "no-cache, stale-if-error=5"));
  for (int status : {500, 502, 503, 504}) {
    EXPECT_TRUE(ghcli_cache_is_error(status)) << status;
  }
  EXPECT_FALSE(ghcli_cache_is_error(501));
  EXPECT_FALSE(ghcli_cache_is_error(404));
}

// ---- Validators ------------------------------------------------------------------------------------

TEST(CacheRules, A304IsAboutTheOneWithItsTag) {
  const Fields stored{{"ETag", "\"a\""}, {"Last-Modified", DATE}};
  EXPECT_TRUE(ghcli_cache_confirms(stored.h, Fields{{"ETag", "\"a\""}}.h));
  EXPECT_TRUE(ghcli_cache_confirms(stored.h, Fields{{"ETag", "W/\"a\""}}.h));
  EXPECT_FALSE(ghcli_cache_confirms(stored.h, Fields{{"ETag", "\"b\""}}.h))
      << "[check: cache-304-tag]";
  EXPECT_TRUE(ghcli_cache_confirms(stored.h, Fields{}.h));
  EXPECT_TRUE(ghcli_cache_confirms(stored.h, Fields{{"Last-Modified", HOUR_LATER}}.h));
  const Fields dated{{"Last-Modified", DATE}};
  EXPECT_FALSE(ghcli_cache_confirms(dated.h, Fields{{"Last-Modified", HOUR_LATER}}.h))
      << "[check: cache-304-date]";
  EXPECT_FALSE(ghcli_cache_confirms(dated.h, Fields{{"ETag", "\"b\""}}.h));
}

TEST(CacheRules, AHeadIsAboutTheOneThatIsTheSame) {
  const Fields stored{{"ETag", "\"a\""}, {"Content-Length", "5"}};
  EXPECT_TRUE(ghcli_cache_agrees(stored.h, Fields{}.h));
  EXPECT_TRUE(
      ghcli_cache_agrees(stored.h, Fields{{"ETag", "\"a\""}, {"Content-Length", "5"}}.h));
  EXPECT_FALSE(ghcli_cache_agrees(stored.h, Fields{{"Content-Length", "6"}}.h))
      << "[check: cache-head-length]";
  EXPECT_FALSE(ghcli_cache_agrees(stored.h, Fields{{"Last-Modified", DATE}}.h));
}

// ---- Fields --------------------------------------------------------------------------------------------

TEST(CacheRules, TheConnectionsFieldsAreNotKept) {
  const Fields f{{"A", "1"}, {"Connection", "x-hop, close"}, {"X-Hop", "2"},
      {"Keep-Alive", "timeout=5"}, {"Proxy-Authenticate", "Basic"}, {"Content-Length", "5"},
      {"Set-Cookie", "a=b"}, {"a", "3"}};
  GHTTP_Headers * out = nullptr;
  ASSERT_EQ(ghcli_cache_keep(nullptr, f.h, &out), GHCLI_OK);
  EXPECT_EQ(Fields(out).text(), "A=1;Content-Length=5;Set-Cookie=a=b;a=3;")
      << "[check: cache-hop-fields]";
}

TEST(CacheRules, NewerFieldsTakeThePlaceOfAllOfTheirName) {
  const Fields stored{{"ETag", "\"a\""}, {"X", "1"}, {"x", "2"}, {"Content-Length", "5"},
      {"Content-Encoding", "gzip"}, {"Y", "3"}, {"Hop", "4"}};
  const Fields newer{{"X", "9"}, {"Content-Length", "0"}, {"Content-Encoding", "br"},
      {"Connection", "hop"}, {"Hop", "5"}, {"Z", "8"}};
  GHTTP_Headers * out = nullptr;
  ASSERT_EQ(ghcli_cache_freshen(nullptr, stored.h, newer.h, &out), GHCLI_OK);
  EXPECT_EQ(Fields(out).text(),
      "ETag=\"a\";Content-Length=5;Content-Encoding=gzip;Y=3;Hop=4;X=9;Z=8;")
      << "[check: cache-freshen]";
}

TEST(CacheRules, RequestsMatchInWhatVaryNames) {
  const Fields vary{{"Vary", "Accept, , X-A"}, {"Vary", "x-b"}};
  const Fields then{{"Accept", "a, b"}, {"X-A", "1"}, {"Other", "1"}};
  const Fields spread{{"accept", "a ,"}, {"Accept", "b"}, {"x-a", "1"}, {"Other", "2"}};
  EXPECT_TRUE(ghcli_cache_matches(vary.h, then.h, spread.h)) << "[check: cache-vary-spread]";
  EXPECT_FALSE(ghcli_cache_matches(
      vary.h, then.h, Fields{{"Accept", "b, a"}, {"X-A", "1"}}.h));
  EXPECT_FALSE(ghcli_cache_matches(vary.h, then.h, Fields{{"Accept", "a, b"}}.h));
  EXPECT_FALSE(ghcli_cache_matches(vary.h, then.h,
      Fields{{"Accept", "a, b"}, {"X-A", "1"}, {"X-B", ""}}.h))
      << "[check: cache-vary-empty]";
  EXPECT_FALSE(ghcli_cache_matches(Fields{{"Vary", "*"}}.h, then.h, then.h));
  EXPECT_TRUE(ghcli_cache_matches(Fields{}.h, then.h, spread.h));
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

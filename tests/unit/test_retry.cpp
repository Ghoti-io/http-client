/**
 * @file
 *
 * What decides that a request is sent again, one fact at a time.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-client/http-client.h>

#include "../../src/client/retry.h"

#include <cstring>
#include <string>

namespace {

struct Fields {
  GHTTP_Headers * h = nullptr;
  Fields(const char * name, const std::string & value) {
    EXPECT_EQ(ghttp_headers_create(nullptr, &h), GHTTP_OK);
    EXPECT_EQ(ghttp_headers_add(h, name, value.c_str()), GHTTP_OK);
  }
  ~Fields() {
    ghttp_headers_destroy(h);
  }
};

GHCLI_RetryPolicy policy(uint32_t count) {
  GHCLI_RetryPolicy p;
  ghcli_retry_policy_default(&p);
  p.count = count;
  return p;
}

// A GET that a kept connection cut before any response.
GHCLI_RetryFacts cut(GHCLI_Processed processed) {
  GHCLI_RetryFacts f{};
  f.cause = GHCLI_CAUSE_CUT;
  f.processed = processed;
  f.reused = 1;
  f.idempotent = 1;
  f.repeatable = 1;
  return f;
}

GHCLI_RetryHow once(GHCLI_RetryFacts f) {
  GHCLI_RetrySoFar none{};
  return ghcli_retry_decide(&f, &none);
}

GHCLI_RetryFacts answered(int status) {
  GHCLI_RetryFacts f{};
  f.status = status;
  f.reused = 1;
  f.expected = 1;
  f.idempotent = 1;
  f.repeatable = 1;
  return f;
}

} // namespace

TEST(Retry, WhatWasNotActedOnIsSentAgainWhateverItIs) {
  GHCLI_RetryFacts f = cut(GHCLI_PROCESSED_NO);
  f.idempotent = 0;
  EXPECT_EQ(once(f), GHCLI_RETRY_NEW);
  f.reused = 0;
  EXPECT_EQ(once(f), GHCLI_RETRY_NEW);
  f.cause = GHCLI_CAUSE_REFUSED;
  EXPECT_EQ(once(f), GHCLI_RETRY_AGAIN);
  // Octets for no request on a kept connection; a new one that begins so is no HTTP.
  f.cause = GHCLI_CAUSE_PROTOCOL;
  EXPECT_EQ(once(f), GHCLI_RETRY_STOP);
  f.reused = 1;
  EXPECT_EQ(once(f), GHCLI_RETRY_NEW);
  f.repeatable = 0;
  EXPECT_EQ(once(f), GHCLI_RETRY_STOP);
}

TEST(Retry, AnUnclearFailureOnlyOnAKeptConnectionAndOnlyAnIdempotentRequest) {
  GHCLI_RetryFacts f = cut(GHCLI_PROCESSED_MAYBE);
  EXPECT_EQ(once(f), GHCLI_RETRY_NEW);
  f.idempotent = 0;
  EXPECT_EQ(once(f), GHCLI_RETRY_STOP) << "[check: retry-idempotent]";
  f = cut(GHCLI_PROCESSED_MAYBE);
  f.reused = 0;
  EXPECT_EQ(once(f), GHCLI_RETRY_STOP) << "[check: retry-reused]";
  for (int cause = 1; cause < GHCLI_CAUSE_COUNT; cause++) {
    f = cut(GHCLI_PROCESSED_MAYBE);
    f.cause = static_cast<GHCLI_Cause>(cause);
    EXPECT_EQ(once(f), cause == GHCLI_CAUSE_CUT ? GHCLI_RETRY_NEW : GHCLI_RETRY_STOP)
        << ghcli_cause_string(f.cause);
  }
  EXPECT_EQ(once(cut(GHCLI_PROCESSED_YES)), GHCLI_RETRY_STOP);
}

TEST(Retry, ARetryAfterAnUnclearFailureIsNotRepeated) {
  GHCLI_RetrySoFar so_far{};
  const GHCLI_RetryFacts maybe = cut(GHCLI_PROCESSED_MAYBE);
  const GHCLI_RetryFacts late = answered(408);
  EXPECT_EQ(ghcli_retry_decide(&maybe, &so_far), GHCLI_RETRY_NEW);
  EXPECT_EQ(ghcli_retry_decide(&maybe, &so_far), GHCLI_RETRY_STOP)
      << "[check: retry-of-a-retry]";
  EXPECT_EQ(ghcli_retry_decide(&late, &so_far), GHCLI_RETRY_STOP);
}

TEST(Retry, ThreeTimesIsTheMost) {
  GHCLI_RetrySoFar so_far{};
  const GHCLI_RetryFacts f = cut(GHCLI_PROCESSED_NO);
  EXPECT_EQ(ghcli_retry_decide(&f, &so_far), GHCLI_RETRY_NEW);
  EXPECT_EQ(ghcli_retry_decide(&f, &so_far), GHCLI_RETRY_NEW);
  EXPECT_EQ(ghcli_retry_decide(&f, &so_far), GHCLI_RETRY_STOP)
      << "[check: retry-attempts]";
}

TEST(Retry, EachStatusOnceInItsOwnWay) {
  const struct {
    int status;
    GHCLI_RetryHow how;
  } rows[] = {{421, GHCLI_RETRY_NEW}, {417, GHCLI_RETRY_PLAIN}, {408, GHCLI_RETRY_NEW}};
  for (const auto & row : rows) {
    GHCLI_RetrySoFar so_far{};
    const GHCLI_RetryFacts f = answered(row.status);
    EXPECT_EQ(ghcli_retry_decide(&f, &so_far), row.how) << row.status;
    EXPECT_EQ(ghcli_retry_decide(&f, &so_far), GHCLI_RETRY_STOP) << row.status;
  }
  for (int status = 100; status < 600; status++) {
    if (status != 421 && status != 417 && status != 408) {
      EXPECT_EQ(once(answered(status)), GHCLI_RETRY_STOP) << status;
    }
  }
  // Of these only the 408 needs an idempotent request and a kept connection.
  for (int status : {421, 417, 408}) {
    GHCLI_RetryFacts f = answered(status);
    f.idempotent = 0;
    EXPECT_EQ(once(f) == GHCLI_RETRY_STOP, status == 408) << status;
    f = answered(status);
    f.reused = 0;
    EXPECT_EQ(once(f) == GHCLI_RETRY_STOP, status == 408) << status;
  }
  GHCLI_RetryFacts f = answered(417);
  f.expected = 0;
  EXPECT_EQ(once(f), GHCLI_RETRY_STOP);
}

TEST(Retry, APolicyRepeatsItsStatusesAsOftenAsItSays) {
  const GHCLI_RetryPolicy p = policy(2);
  GHCLI_RetrySoFar so_far{};
  GHCLI_RetryFacts f = answered(503);
  EXPECT_EQ(ghcli_retry_decide(&f, &so_far), GHCLI_RETRY_STOP) << "without one";
  f.policy = &p;
  EXPECT_EQ(ghcli_retry_decide(&f, &so_far), GHCLI_RETRY_LATER);
  EXPECT_EQ(ghcli_retry_decide(&f, &so_far), GHCLI_RETRY_LATER);
  EXPECT_EQ(ghcli_retry_decide(&f, &so_far), GHCLI_RETRY_STOP);
  so_far = {};
  f.idempotent = 0;
  EXPECT_EQ(ghcli_retry_decide(&f, &so_far), GHCLI_RETRY_STOP)
      << "[check: policy-idempotent]";
  f = answered(500);
  f.policy = &p;
  EXPECT_EQ(ghcli_retry_decide(&f, &so_far), GHCLI_RETRY_STOP);
}

TEST(Retry, TheDelayIsRandomBelowABoundThatDoubles) {
  GHCLI_RetryPolicy p = policy(5);
  p.first_delay_ms = 100;
  p.longest_delay_ms = 350;
  const uint64_t bounds[] = {100, 200, 350, 350};
  for (unsigned n = 1; n <= 4; n++) {
    const uint64_t bound = bounds[n - 1];
    EXPECT_EQ(ghcli_retry_delay(&p, n, 0), 0u);
    EXPECT_EQ(ghcli_retry_delay(&p, n, bound), bound) << n;
    EXPECT_EQ(ghcli_retry_delay(&p, n, bound + 1), 0u) << n;
  }
}

TEST(Retry, RetryAfterIsSecondsOrADate) {
  // RFC 9110 section 10.2.3's own two, the date being 1999-12-31 23:59:59.
  const int64_t then = 946684799;
  const struct {
    const char * value;
    int64_t now;
    uint64_t ms;
  } rows[] = {{"120", then, 120000}, {"0", then, 0},
      {"Fri, 31 Dec 1999 23:59:59 GMT", then - 90, 90000},
      {"Fri, 31 Dec 1999 23:59:59 GMT", then, 0},
      {"Fri, 31 Dec 1999 23:59:59 GMT", then + 5, 0},
      {"99999999999999999999999999", then, UINT64_MAX}, {"-1", then, 0},
      {"12x", then, 0}, {"1.5", then, 0}, {"soon", then, 0}, {"", then, 0}};
  for (const auto & row : rows) {
    Fields f("Retry-After", row.value);
    EXPECT_EQ(ghcli_retry_after(f.h, row.now), row.ms) << row.value;
  }
  Fields other("Date", "120");
  EXPECT_EQ(ghcli_retry_after(other.h, then), 0u);
}

TEST(Retry, KeepAliveMaySayHowLong) {
  const struct {
    const char * value;
    int found;
    uint64_t s;
  } rows[] = {{"timeout=5, max=100", 1, 5}, {"max=100, timeout=15", 1, 15},
      {"Timeout = 7", 1, 7}, {"max=100", 0, 0}, {"timeout=", 0, 0},
      {"timeouts=5", 0, 0}, {"", 0, 0}, {"timeout=0", 1, 0}};
  for (const auto & row : rows) {
    Fields f("Keep-Alive", row.value);
    uint64_t s = 0;
    EXPECT_EQ(ghcli_keep_alive_timeout(f.h, &s), row.found) << row.value;
    EXPECT_EQ(s, row.s) << row.value;
  }
}

TEST(Retry, ABudgetIsAShareOfTheLastMinutesRequests) {
  GHCLI_RetryBudget b{};
  uint64_t now = 5000000;
  for (int i = 0; i < 200; i++) {
    ghcli_budget_request(&b, now + static_cast<uint64_t>(i) * 100);
  }
  now += 20000;
  int given = 0;
  while (given < 100 && ghcli_budget_retry(&b, now)) {
    given++;
  }
  EXPECT_EQ(given, 30) << "ten, and a tenth of 200";
  now += 59000;
  EXPECT_FALSE(ghcli_budget_retry(&b, now)) << "they count for a minute";
  now += 1000;
  given = 0;
  while (given < 100 && ghcli_budget_retry(&b, now)) {
    given++;
  }
  EXPECT_EQ(given, 10);
}

// Every method of IANA's registry as it stood on 2026-12-22, and whether it is
// idempotent. PRI is in it to be reserved, and is never sent as one.
TEST(Retry, MethodsAreIdempotentAsTheRegistrySays) {
  const char * const yes[] = {"ACL", "BASELINE-CONTROL", "BIND", "CHECKIN", "CHECKOUT",
      "COPY", "DELETE", "GET", "HEAD", "LABEL", "LINK", "MERGE", "MKACTIVITY",
      "MKCALENDAR", "MKCOL", "MKREDIRECTREF", "MKWORKSPACE", "MOVE", "OPTIONS",
      "ORDERPATCH", "PRI", "PROPFIND", "PROPPATCH", "PUT", "QUERY", "REBIND", "REPORT",
      "SEARCH", "TRACE", "UNBIND", "UNCHECKOUT", "UNLINK", "UNLOCK", "UPDATE",
      "UPDATEREDIRECTREF", "VERSION-CONTROL"};
  const char * const no[] = {
      "CONNECT", "LOCK", "PATCH", "POST", "*", "", "get", "GETS", "GE", "UNKNOWN"};
  for (const char * m : yes) {
    EXPECT_TRUE(ghcli_method_is_idempotent(m, std::strlen(m))) << m;
  }
  for (const char * m : no) {
    EXPECT_FALSE(ghcli_method_is_idempotent(m, std::strlen(m))) << m;
  }
}

TEST(RetryPolicy, SaysWhichFieldIsRefused) {
  GHCLI_RetryPolicy p = policy(0);
  const char * field = "unset";
  EXPECT_EQ(ghcli_retry_policy_validate(&p, &field), GHCLI_OK);
  EXPECT_EQ(field, nullptr);
  EXPECT_EQ(p.count, 0u);
  const struct {
    const char * field;
    void (*spoil)(GHCLI_RetryPolicy *);
  } rows[] = {{"count", [](GHCLI_RetryPolicy * x) { x->count = 11; }},
      {"first_delay_ms", [](GHCLI_RetryPolicy * x) { x->first_delay_ms = 0; }},
      {"first_delay_ms", [](GHCLI_RetryPolicy * x) { x->first_delay_ms = 30001; }},
      {"longest_delay_ms",
          [](GHCLI_RetryPolicy * x) { x->longest_delay_ms = 2147483648u; }},
      {"statuses", [](GHCLI_RetryPolicy * x) { x->statuses[0] = 0; }},
      {"statuses", [](GHCLI_RetryPolicy * x) { x->statuses[1] = 399; }},
      {"statuses", [](GHCLI_RetryPolicy * x) { x->statuses[2] = 600; }}};
  for (const auto & row : rows) {
    p = policy(1);
    EXPECT_EQ(ghcli_retry_policy_validate(&p, &field), GHCLI_OK);
    row.spoil(&p);
    EXPECT_EQ(ghcli_retry_policy_validate(&p, &field), GHCLI_ERR_INVALID);
    EXPECT_STREQ(field, row.field);
  }
  EXPECT_EQ(ghcli_retry_policy_validate(nullptr, &field), GHCLI_ERR_INVALID);
  EXPECT_EQ(field, nullptr);
  ghcli_retry_policy_default(nullptr);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

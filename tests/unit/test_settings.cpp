/**
 * @file
 *
 * The limits and the times: their defaults, and which values are refused.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-client/http-client.h>

#include <cstdint>
#include <cstring>
#include <string>

namespace {

template <class T> struct Row {
  const char * name;
  uint64_t T::*field;
  uint64_t standard;
  uint64_t least;
  uint64_t most;
  bool unlimited;
};

constexpr uint64_t kInt = 2147483647u;

const Row<GHCLI_Limits> kLimits[] = {
    {"max_connections_per_key", &GHCLI_Limits::max_connections_per_key,
        6u, 1, kInt, false},
    {"max_connections", &GHCLI_Limits::max_connections,
        256u, 1, kInt, false},
    {"max_waiting", &GHCLI_Limits::max_waiting,
        1000u, 1, kInt, false},
    {"max_response_head_bytes", &GHCLI_Limits::max_response_head_bytes,
        65536u, 512, 16777216u, false},
    {"max_response_fields", &GHCLI_Limits::max_response_fields,
        100u, 1, 65535, false},
    {"max_interim_responses", &GHCLI_Limits::max_interim_responses,
        8u, 1, kInt, false},
    {"max_content_bytes", &GHCLI_Limits::max_content_bytes,
        UINT64_MAX, 1, UINT64_MAX, true},
    {"max_stream_buffered_bytes", &GHCLI_Limits::max_stream_buffered_bytes,
        262144u, 1, kInt, false},
    {"max_decoded_ratio", &GHCLI_Limits::max_decoded_ratio,
        100u, 1, UINT64_MAX, true},
    {"max_memory_bytes", &GHCLI_Limits::max_memory_bytes,
        268435456u, 1, UINT64_MAX - 1, false},
    {"max_websockets_per_key", &GHCLI_Limits::max_websockets_per_key,
        30u, 1, kInt, false},
};

const Row<GHCLI_Timeouts> kTimes[] = {
    {"pool_wait_ms", &GHCLI_Timeouts::pool_wait_ms,
        10000u, 1, kInt, false},
    {"connect_ms", &GHCLI_Timeouts::connect_ms,
        30000u, 1, kInt, false},
    {"handshake_ms", &GHCLI_Timeouts::handshake_ms,
        10000u, 1, kInt, false},
    {"response_head_ms", &GHCLI_Timeouts::response_head_ms,
        60000u, 1, kInt, false},
    {"read_stall_ms", &GHCLI_Timeouts::read_stall_ms,
        30000u, 1, kInt, false},
    {"write_stall_ms", &GHCLI_Timeouts::write_stall_ms,
        30000u, 1, kInt, false},
    {"expect_ms", &GHCLI_Timeouts::expect_ms,
        1000u, 1, kInt, false},
    {"request_ms", &GHCLI_Timeouts::request_ms,
        UINT64_MAX, 1, kInt, true},
    {"pool_idle_ms", &GHCLI_Timeouts::pool_idle_ms,
        60000u, 1, kInt, false},
    {"connection_life_ms", &GHCLI_Timeouts::connection_life_ms,
        1800000u, 1, kInt, false},
};

static_assert(sizeof(GHCLI_Limits) ==
    sizeof(uint64_t) * (sizeof kLimits / sizeof kLimits[0]));
static_assert(sizeof(GHCLI_Timeouts) ==
    sizeof(uint64_t) * (sizeof kTimes / sizeof kTimes[0]));

GHCLI_Limits Limits() {
  GHCLI_Limits l;
  std::memset(&l, 0xA5, sizeof l);
  ghcli_limits_default(&l);
  return l;
}

GHCLI_Timeouts Times() {
  GHCLI_Timeouts t;
  std::memset(&t, 0xA5, sizeof t);
  ghcli_timeouts_default(&t);
  return t;
}

std::string Refused(const GHCLI_Limits & l) {
  const char * field = "untouched";
  const GHCLI_Result r = ghcli_limits_validate(&l, &field);
  EXPECT_EQ(r, field == nullptr ? GHCLI_OK : GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_limits_validate(&l, nullptr), r);
  return field == nullptr ? "" : field;
}

std::string Refused(const GHCLI_Timeouts & t) {
  const char * field = "untouched";
  const GHCLI_Result r = ghcli_timeouts_validate(&t, &field);
  EXPECT_EQ(r, field == nullptr ? GHCLI_OK : GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_timeouts_validate(&t, nullptr), r);
  return field == nullptr ? "" : field;
}

// Each field at its bounds and one step outside them, the others left as in
// @p base, where nothing else stands in the way.
template <class T, size_t N>
void Ranges(const T & base, const Row<T> (&rows)[N]) {
  for (const Row<T> & row : rows) {
    SCOPED_TRACE(row.name);
    T t = base;
    t.*row.field = 0;
    EXPECT_EQ(Refused(t), row.name) << "[check: settings-zero]";
    t.*row.field = row.least - 1;
    EXPECT_EQ(Refused(t), row.name) << "[check: settings-least]";
    t.*row.field = row.least;
    EXPECT_EQ(Refused(t), "");
    t.*row.field = row.most;
    EXPECT_EQ(Refused(t), "");
    if (row.most < UINT64_MAX - 1) {
      t.*row.field = row.most + 1;
      EXPECT_EQ(Refused(t), row.name) << "[check: settings-most]";
    }
    t.*row.field = GHCLI_UNLIMITED;
    EXPECT_EQ(Refused(t), row.unlimited ? "" : row.name)
        << "[check: settings-unlimited]";
  }
}

} // namespace

TEST(Settings, TheDefaultsAreTheStatedOnesAndAreAccepted) {
  const GHCLI_Limits l = Limits();
  for (const auto & row : kLimits) {
    EXPECT_EQ(l.*row.field, row.standard) << row.name << " [check: settings-default]";
  }
  EXPECT_EQ(Refused(l), "");
  const GHCLI_Timeouts t = Times();
  for (const auto & row : kTimes) {
    EXPECT_EQ(t.*row.field, row.standard) << row.name;
  }
  EXPECT_EQ(Refused(t), "");
}

TEST(Settings, EachFieldOutOfItsRangeIsNamed) {
  GHCLI_Limits l = Limits();
  l.max_connections_per_key = 1;
  l.max_response_head_bytes = GHCLI_RESPONSE_HEAD_MIN;
  l.max_stream_buffered_bytes = 1;
  l.max_connections = kInt;
  l.max_memory_bytes = UINT64_MAX - 1;
  for (const auto & row : kLimits) {
    if (row.field == &GHCLI_Limits::max_memory_bytes) {
      continue;
    }
    const Row<GHCLI_Limits> one[] = {row};
    Ranges(l, one);
  }
  l.max_memory_bytes = 0;
  EXPECT_EQ(Refused(l), "max_memory_bytes");
  l.max_memory_bytes = GHCLI_UNLIMITED;
  EXPECT_EQ(Refused(l), "max_memory_bytes");
  GHCLI_Timeouts t = Times();
  t.pool_idle_ms = 1;
  t.connection_life_ms = GHCLI_MS_MAX;
  Ranges(t, kTimes);
}

TEST(Settings, ALimitAboveTheOneItIsPartOfIsRefused) {
  GHCLI_Limits l = Limits();
  l.max_connections = 5;
  l.max_connections_per_key = 5;
  EXPECT_EQ(Refused(l), "");
  l.max_connections_per_key = 6;
  EXPECT_EQ(Refused(l), "max_connections_per_key") << "[check: settings-key]";
  l = Limits();
  l.max_memory_bytes = 1000;
  l.max_stream_buffered_bytes = 1000;
  l.max_response_head_bytes = 1000;
  EXPECT_EQ(Refused(l), "");
  l.max_response_head_bytes = 1001;
  EXPECT_EQ(Refused(l), "max_response_head_bytes") << "[check: settings-head]";
  l.max_response_head_bytes = 1000;
  l.max_stream_buffered_bytes = 1001;
  EXPECT_EQ(Refused(l), "max_stream_buffered_bytes")
      << "[check: settings-stream]";
  GHCLI_Timeouts t = Times();
  t.connection_life_ms = 7;
  t.pool_idle_ms = 7;
  EXPECT_EQ(Refused(t), "");
  t.pool_idle_ms = 8;
  EXPECT_EQ(Refused(t), "pool_idle_ms") << "[check: settings-idle]";
}

TEST(Settings, NullIsRefusedAndNamesNothing) {
  ghcli_limits_default(nullptr);
  ghcli_timeouts_default(nullptr);
  const char * field = "untouched";
  EXPECT_EQ(ghcli_limits_validate(nullptr, &field), GHCLI_ERR_INVALID);
  EXPECT_EQ(field, nullptr);
  field = "untouched";
  EXPECT_EQ(ghcli_timeouts_validate(nullptr, &field), GHCLI_ERR_INVALID);
  EXPECT_EQ(field, nullptr);
  EXPECT_EQ(ghcli_limits_validate(nullptr, nullptr), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_timeouts_validate(nullptr, nullptr), GHCLI_ERR_INVALID);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io HTTP Client.
 *
 * Ghoti.io HTTP Client is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io HTTP Client is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public License
 * for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file
 *
 * The defaults of the limits and the times, and which values are refused.
 */

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/limits.h>

#include <stddef.h>

// Every field once: its position, its name, its least and its most, and
// whether GHCLI_UNLIMITED is a value of it. The defaults and the checks are
// made from these lists. The assertions tie each list to its struct, so a
// field that is in one and not in the other does not compile.
#define LIMITS_FIELDS(X) \
  X(0, max_connections_per_key, GHCLI_DEFAULT_MAX_CONNECTIONS_PER_KEY, \
      1, INT32_MAX, 0) \
  X(1, max_connections, GHCLI_DEFAULT_MAX_CONNECTIONS, \
      1, INT32_MAX, 0) \
  X(2, max_waiting, GHCLI_DEFAULT_MAX_WAITING, \
      1, INT32_MAX, 0) \
  X(3, max_response_head_bytes, GHCLI_DEFAULT_MAX_RESPONSE_HEAD_BYTES, \
      GHCLI_RESPONSE_HEAD_MIN, GHCLI_RESPONSE_HEAD_MAX, 0) \
  X(4, max_response_fields, GHCLI_DEFAULT_MAX_RESPONSE_FIELDS, \
      1, 65535, 0) \
  X(5, max_interim_responses, GHCLI_DEFAULT_MAX_INTERIM_RESPONSES, \
      1, INT32_MAX, 0) \
  X(6, max_content_bytes, GHCLI_DEFAULT_MAX_CONTENT_BYTES, \
      1, UINT64_MAX, 1) \
  X(7, max_stream_buffered_bytes, GHCLI_DEFAULT_MAX_STREAM_BUFFERED_BYTES, \
      1, INT32_MAX, 0) \
  X(8, max_decoded_ratio, GHCLI_DEFAULT_MAX_DECODED_RATIO, \
      1, UINT64_MAX, 1) \
  X(9, max_memory_bytes, GHCLI_DEFAULT_MAX_MEMORY_BYTES, \
      1, UINT64_MAX - 1, 0) \
  X(10, max_websockets_per_key, GHCLI_DEFAULT_MAX_WEBSOCKETS_PER_KEY, \
      1, INT32_MAX, 0)

#define TIMEOUTS_FIELDS(X) \
  X(0, pool_wait_ms, GHCLI_DEFAULT_POOL_WAIT_MS, \
      1, GHCLI_MS_MAX, 0) \
  X(1, connect_ms, GHCLI_DEFAULT_CONNECT_MS, \
      1, GHCLI_MS_MAX, 0) \
  X(2, handshake_ms, GHCLI_DEFAULT_HANDSHAKE_MS, \
      1, GHCLI_MS_MAX, 0) \
  X(3, response_head_ms, GHCLI_DEFAULT_RESPONSE_HEAD_MS, \
      1, GHCLI_MS_MAX, 0) \
  X(4, read_stall_ms, GHCLI_DEFAULT_READ_STALL_MS, \
      1, GHCLI_MS_MAX, 0) \
  X(5, write_stall_ms, GHCLI_DEFAULT_WRITE_STALL_MS, \
      1, GHCLI_MS_MAX, 0) \
  X(6, expect_ms, GHCLI_DEFAULT_EXPECT_MS, \
      1, GHCLI_MS_MAX, 0) \
  X(7, request_ms, GHCLI_DEFAULT_REQUEST_MS, \
      1, GHCLI_MS_MAX, 1) \
  X(8, pool_idle_ms, GHCLI_DEFAULT_POOL_IDLE_MS, \
      1, GHCLI_MS_MAX, 0) \
  X(9, connection_life_ms, GHCLI_DEFAULT_CONNECTION_LIFE_MS, \
      1, GHCLI_MS_MAX, 0)

#define COUNT_FIELD(i, field, value, least, most, unlimited) +1
#define LIMITS_AT(i, field, value, least, most, unlimited) \
  _Static_assert(offsetof(GHCLI_Limits, field) == (i) * sizeof(uint64_t), \
      #field " is not field " #i " of GHCLI_Limits");
#define TIMEOUTS_AT(i, field, value, least, most, unlimited) \
  _Static_assert(offsetof(GHCLI_Timeouts, field) == (i) * sizeof(uint64_t), \
      #field " is not field " #i " of GHCLI_Timeouts");
LIMITS_FIELDS(LIMITS_AT)
TIMEOUTS_FIELDS(TIMEOUTS_AT)
_Static_assert(
    sizeof(GHCLI_Limits) == (0 LIMITS_FIELDS(COUNT_FIELD)) * sizeof(uint64_t),
    "LIMITS_FIELDS does not list every field of GHCLI_Limits");
_Static_assert(sizeof(GHCLI_Timeouts) ==
        (0 TIMEOUTS_FIELDS(COUNT_FIELD)) * sizeof(uint64_t),
    "TIMEOUTS_FIELDS does not list every field of GHCLI_Timeouts");

static int in_range(
    uint64_t value, uint64_t least, uint64_t most, int unlimited) {
  if (value == GHCLI_UNLIMITED) {
    return unlimited;
  }
  return value >= least && value <= most;
}

static GHCLI_Result answer(const char * refused, const char ** out_field) {
  if (out_field != NULL) {
    *out_field = refused;
  }
  return refused == NULL ? GHCLI_OK : GHCLI_ERR_INVALID;
}

#define SET(i, field, value, least, most, unlimited) into->field = (value);
#define CHECK(i, field, value, least, most, unlimited) \
  if (!in_range(from->field, (least), (most), (unlimited))) { \
    return answer(#field, out_field); \
  }

void ghcli_limits_default(GHCLI_Limits * limits) {
  GHCLI_Limits * into = limits;
  if (into == NULL) {
    return;
  }
  LIMITS_FIELDS(SET)
}

GHCLI_Result ghcli_limits_validate(
    const GHCLI_Limits * limits, const char ** out_field) {
  const GHCLI_Limits * from = limits;
  if (from == NULL) {
    (void)answer(NULL, out_field);
    return GHCLI_ERR_INVALID;
  }
  LIMITS_FIELDS(CHECK)
  // A limit above the one it is part of could never be the one reached.
  if (from->max_connections_per_key > from->max_connections) {
    return answer("max_connections_per_key", out_field);
  }
  if (from->max_response_head_bytes > from->max_memory_bytes) {
    return answer("max_response_head_bytes", out_field);
  }
  if (from->max_stream_buffered_bytes > from->max_memory_bytes) {
    return answer("max_stream_buffered_bytes", out_field);
  }
  return answer(NULL, out_field);
}

void ghcli_timeouts_default(GHCLI_Timeouts * timeouts) {
  GHCLI_Timeouts * into = timeouts;
  if (into == NULL) {
    return;
  }
  TIMEOUTS_FIELDS(SET)
}

GHCLI_Result ghcli_timeouts_validate(
    const GHCLI_Timeouts * timeouts, const char ** out_field) {
  const GHCLI_Timeouts * from = timeouts;
  if (from == NULL) {
    (void)answer(NULL, out_field);
    return GHCLI_ERR_INVALID;
  }
  TIMEOUTS_FIELDS(CHECK)
  if (from->pool_idle_ms > from->connection_life_ms) {
    return answer("pool_idle_ms", out_field);
  }
  return answer(NULL, out_field);
}

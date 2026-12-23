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
 * @file retry.h
 *
 * When a request is sent again without the application asking. Some of it always
 * happens: what the server certainly did not act on is sent again, and so is, once, an
 * idempotent request whose kept connection turned out to be closed. The rest is a
 * GHCLI_RetryPolicy, which is off until it is given a count.
 */

#ifndef GHOTI_IO_GHCLI_RETRY_H
#define GHOTI_IO_GHCLI_RETRY_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/core.h>

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** How many statuses a ::GHCLI_RetryPolicy can name. */
#define GHCLI_RETRY_STATUSES 8

/** The most ::GHCLI_RetryPolicy.count. */
#define GHCLI_RETRY_COUNT_MAX 10u

/**
 * @brief Sending a request again because of the status it was answered with.
 *
 * Only an idempotent request is, or one the application calls so
 * (::GHCLI_RequestOptions.idempotent). The delay before the first time is random
 * between nothing and `first_delay_ms`, and that bound doubles each time up to
 * `longest_delay_ms`, so that many clients do not come back at once.
 *
 * All the retries by policy of a client in one minute are at most ten and a tenth of
 * the requests it started in that minute: a server that is failing is not given a
 * multiple of its load. When no more may be made the response is told as it is.
 */
typedef struct GHCLI_RetryPolicy {
  uint32_t count;            ///< How often at most; 0, the default, is never.
  uint32_t first_delay_ms;   ///< The bound of the first delay.
  uint32_t longest_delay_ms; ///< The bound of any.
  /** Which statuses, 400 to 599; those after the first 0 do not count. */
  uint16_t statuses[GHCLI_RETRY_STATUSES];
  /** Wait at least as long as a `Retry-After` asks (RFC 9110 section 10.2.3), and tell
   *  the response at once when that is longer than `longest_delay_ms`. */
  int honor_retry_after;
} GHCLI_RetryPolicy;

/** @brief Set @p policy to its defaults: a count of 0, 500 ms doubling up to 30 s, the
 *         statuses 429 and 503, and `Retry-After` honored. NULL does nothing. */
GHCLI_API void ghcli_retry_policy_default(GHCLI_RetryPolicy * policy);

/**
 * @brief Whether a policy can be used.
 *
 * @param policy What to check.
 * @param out_field Set to the name of the first field that is refused, or to NULL when
 *        there is none. A static string. May be NULL.
 * @return ::GHCLI_OK; ::GHCLI_ERR_INVALID for a field out of its range, a first delay
 *         above the longest, or a count without a status, or NULL.
 */
GHCLI_API GHCLI_Result ghcli_retry_policy_validate(
    const GHCLI_RetryPolicy * policy, const char ** out_field);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_RETRY_H

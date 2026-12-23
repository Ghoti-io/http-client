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
 * What decides about sending a request again (retry.c). It has no clock and no socket:
 * what it needs to know it is told.
 */

#ifndef GHOTI_IO_GHCLI_SRC_CLIENT_RETRY_H
#define GHOTI_IO_GHCLI_SRC_CLIENT_RETRY_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/request.h>
#include <ghoti.io/http-client/retry.h>

#include <ghoti.io/http/headers.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** How often a request is sent at most without a policy: the first time included. */
#define GHCLI_ATTEMPTS_MAX 3u

typedef enum GHCLI_RetryHow {
  GHCLI_RETRY_STOP = 0, ///< Tell the application what happened.
  GHCLI_RETRY_AGAIN,    ///< On any connection.
  GHCLI_RETRY_NEW,      ///< On one that was never used.
  GHCLI_RETRY_PLAIN,    ///< On any, without `Expect`.
  GHCLI_RETRY_LATER,    ///< On any, after a delay: the policy's.
  GHCLI_RETRY_COUNT     ///< Number of these; not itself one.
} GHCLI_RetryHow;

/** What became of an attempt, and what may be done about it. */
typedef struct GHCLI_RetryFacts {
  int status;                ///< Of the final head, or 0 when it ended without one.
  GHCLI_Cause cause;         ///< Without one, why.
  GHCLI_Processed processed; ///< Without one, whether the server acted on it.
  int reused;                ///< The connection had been used before.
  int expected;              ///< It was sent with `Expect: 100-continue`.
  int idempotent;            ///< By its method or by the application's word.
  int repeatable;            ///< Its content can be sent again, or none of it was taken.
  const GHCLI_RetryPolicy * policy;
} GHCLI_RetryFacts;

/** What was done already for one request. All zero at first. */
typedef struct GHCLI_RetrySoFar {
  unsigned automatic; ///< Retries but for the policy's.
  unsigned by_policy;
  int unclear;        ///< One was made though the server may have acted.
  int misdirected;    ///< One was made because of a 421.
  int plain;          ///< One was made without `Expect`.
} GHCLI_RetrySoFar;

/** Decide, and count what is decided. */
GHCLI_RetryHow ghcli_retry_decide(
    const GHCLI_RetryFacts * facts, GHCLI_RetrySoFar * so_far);

/** Whether IANA's registry says that a method is idempotent. */
int ghcli_method_is_idempotent(const char * method, size_t len);
/** Whether it says that a method is safe. */
int ghcli_method_is_safe(const char * method, size_t len);

/** The delay before the @p nth retry of a policy, from 1; @p random is any number. */
uint64_t ghcli_retry_delay(
    const GHCLI_RetryPolicy * policy, unsigned nth, uint64_t random);

/** The delay a `Retry-After` asks for, 0 when there is none that can be read. */
uint64_t ghcli_retry_after(const GHTTP_Headers * fields, int64_t now_unix_s);

/** The seconds in the `timeout` of a `Keep-Alive` field. Nonzero when there is one. */
int ghcli_keep_alive_timeout(const GHTTP_Headers * fields, uint64_t * out_s);

/** The seconds of a minute, by which retries are kept to a share of the requests. */
#define GHCLI_BUDGET_SECONDS 60u
/** Retries by policy that a minute always allows. */
#define GHCLI_BUDGET_FLOOR 10u

/** What a client did in the last minute. All zero at first; not guarded. */
typedef struct GHCLI_RetryBudget {
  uint64_t second; ///< The newest that is counted.
  uint32_t requests[GHCLI_BUDGET_SECONDS];
  uint32_t retries[GHCLI_BUDGET_SECONDS];
} GHCLI_RetryBudget;

/** Count a request that was started. */
void ghcli_budget_request(GHCLI_RetryBudget * budget, uint64_t now_ms);

/** Whether a retry by policy may be made; it is counted if so. */
int ghcli_budget_retry(GHCLI_RetryBudget * budget, uint64_t now_ms);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_SRC_CLIENT_RETRY_H

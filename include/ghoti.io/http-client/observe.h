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
 * @file observe.h
 *
 * What a client says about itself: counts, and what is open now. What one request did is in
 * ::GHCLI_End, and each time it was sent in ::GHCLI_Attempt (request.h).
 *
 * Everything here is a number. No URL, field or content is in any of it, so it can be
 * written to a log as it is.
 */

#ifndef GHOTI_IO_GHCLI_OBSERVE_H
#define GHOTI_IO_GHCLI_OBSERVE_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/client.h>
#include <ghoti.io/http-client/request.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief A client's counts since it was made, and what it has now.
 *
 * A request counts from when its loop first takes it up. The requests that a cache makes on
 * its own are in `cache_checks` and `attempts`, and in none of the other counts of requests.
 */
typedef struct GHCLI_ClientStats {
  uint64_t requests;                     ///< Begun.
  uint64_t ended;                        ///< Of those, how many are over.
  uint64_t causes[GHCLI_CAUSE_COUNT];    ///< Ended for each ::GHCLI_Cause; NONE is whole.
  uint64_t cache[GHCLI_CACHE_OUTCOME_COUNT]; ///< Ended with each ::GHCLI_CacheOutcome.
  uint64_t cache_checks;     ///< Questions a cache asked behind a stale response.
  uint64_t attempts;         ///< Times a request was sent.
  uint64_t retries;          ///< Times one was sent again for a failure or a status.
  uint64_t redirects;        ///< Redirects followed.
  uint64_t content_sent;     ///< Octets of request content that were taken.
  uint64_t content_received; ///< Octets of response content as they came.
  uint64_t content_told;     ///< Octets of it given to applications, decoded.
  uint64_t connections_opened; ///< That were made.
  uint64_t connections_failed; ///< That could not be.
  uint64_t connections_reused; ///< Times a request got one that had served another.
  uint64_t connections_open;   ///< Now.
  uint64_t connections_idle;   ///< Now, of those, with nothing to do.
  uint64_t connecting;         ///< Now.
  uint64_t waiting;            ///< Requests that wait for one now.
} GHCLI_ClientStats;

/**
 * @brief Read a client's counts. From any thread.
 *
 * @return ::GHCLI_OK; ::GHCLI_ERR_INVALID for a NULL argument.
 */
GHCLI_API GHCLI_Result ghcli_client_stats(
    GHCLI_Client * client, GHCLI_ClientStats * out_stats);

/** @brief How many requests of the client are not yet released and over; 0 for NULL. This
 *         is what keeps ghcli_client_destroy() waiting, with the connections. */
GHCLI_API size_t ghcli_client_outstanding(GHCLI_Client * client);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_OBSERVE_H

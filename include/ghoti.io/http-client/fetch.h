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
 * @file fetch.h
 *
 * A whole response in one call, for small ones.
 */

#ifndef GHOTI_IO_GHCLI_FETCH_H
#define GHOTI_IO_GHCLI_FETCH_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/core.h>
#include <ghoti.io/http-client/request.h>
#include <ghoti.io/http-client/url.h>

#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/http/headers.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief What ghcli_fetch() got. Everything is valid during the call only. */
typedef struct GHCLI_Fetched {
  GHCLI_End end; ///< How it ended. Only with ::GHCLI_OK is the rest whole.
  const GHCLI_Url * url; ///< Where it came from: another than was asked, after a redirect.
  int status;    ///< The status code; 0 when no final head came.
  int decoded;   ///< As ::GHCLI_Head.decoded.
  const GHTTP_Headers * fields;   ///< The final head's fields; NULL without one.
  const GHTTP_Headers * trailers; ///< The trailers; NULL without any.
  const uint8_t * content;        ///< The content; never NULL.
  size_t content_len;             ///< How much of it.
} GHCLI_Fetched;

/** @brief Told once, from the loop, how a fetch ended. */
typedef void (*GHCLI_FetchedFn)(void * user, const GHCLI_Fetched * fetched);

/**
 * @brief Make a request and collect its response.
 *
 * @param client The client.
 * @param loop The calling thread's loop.
 * @param options The request. `handler` and `user` are not read, and content can only be
 *        ::GHCLI_CONTENT_BYTES.
 * @param max_bytes The most content to hold. A response with more ends as
 *        ::GHCLI_CAUSE_LIMIT with the setting `max_bytes`. There is no default, and 0 is
 *        refused.
 * @param done Told the outcome.
 * @param user Passed to @p done.
 * @param out_request Receives the request, for canceling it: release it with
 *        ghcli_request_release(), and then @p done is not called if it was not yet.
 *        NULL when that is not wanted.
 * @return ::GHCLI_OK, and @p done follows; or as ghcli_request_create() and
 *         ghcli_request_start().
 */
GHCLI_API GHCLI_Result ghcli_fetch(GHCLI_Client * client, GCU_Loop * loop,
    const GHCLI_RequestOptions * options, size_t max_bytes, GHCLI_FetchedFn done,
    void * user, GHCLI_Request ** out_request);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_FETCH_H

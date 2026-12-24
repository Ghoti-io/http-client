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
 * @file limits.h
 *
 * How much a client may hold and how long it waits.
 */

#ifndef GHOTI_IO_GHCLI_LIMITS_H
#define GHOTI_IO_GHCLI_LIMITS_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/core.h>

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief No limit.
 *
 * For ::GHCLI_Limits.max_content_bytes, ::GHCLI_Limits.max_decoded_ratio and
 * ::GHCLI_Timeouts.request_ms only.
 * Every other field needs a limit. Zero never means "no limit": it is refused.
 */
#define GHCLI_UNLIMITED UINT64_MAX

/** The longest time a field of ::GHCLI_Timeouts may name: about 24 days. */
#define GHCLI_MS_MAX ((uint64_t)INT32_MAX)

/** The least ::GHCLI_Limits.max_response_head_bytes: a status line and a few
 *  fields. */
#define GHCLI_RESPONSE_HEAD_MIN 512u

/** The most ::GHCLI_Limits.max_response_head_bytes. */
#define GHCLI_RESPONSE_HEAD_MAX ((uint64_t)16 << 20)

/**
 * @name Defaults
 * The reason for each is in `documentation/design.md`.
 * @{
 */
#define GHCLI_DEFAULT_MAX_CONNECTIONS_PER_KEY 6u
#define GHCLI_DEFAULT_MAX_CONNECTIONS 256u
#define GHCLI_DEFAULT_MAX_WAITING 1000u
#define GHCLI_DEFAULT_MAX_RESPONSE_HEAD_BYTES 65536u
#define GHCLI_DEFAULT_MAX_RESPONSE_FIELDS 100u
#define GHCLI_DEFAULT_MAX_INTERIM_RESPONSES 8u
#define GHCLI_DEFAULT_MAX_CONTENT_BYTES GHCLI_UNLIMITED
#define GHCLI_DEFAULT_MAX_DECODED_RATIO 100u
#define GHCLI_DEFAULT_MAX_STREAM_BUFFERED_BYTES ((uint64_t)256 << 10)
#define GHCLI_DEFAULT_MAX_MEMORY_BYTES ((uint64_t)256 << 20)
#define GHCLI_DEFAULT_MAX_WEBSOCKETS_PER_KEY 30u
#define GHCLI_DEFAULT_POOL_WAIT_MS 10000u
#define GHCLI_DEFAULT_CONNECT_MS 30000u
#define GHCLI_DEFAULT_HANDSHAKE_MS 10000u
#define GHCLI_DEFAULT_RESPONSE_HEAD_MS 60000u
#define GHCLI_DEFAULT_READ_STALL_MS 30000u
#define GHCLI_DEFAULT_WRITE_STALL_MS 30000u
#define GHCLI_DEFAULT_EXPECT_MS 1000u
#define GHCLI_DEFAULT_REQUEST_MS GHCLI_UNLIMITED
#define GHCLI_DEFAULT_POOL_IDLE_MS 60000u
#define GHCLI_DEFAULT_CONNECTION_LIFE_MS 1800000u
/** @} */

/**
 * @brief How much one client may hold or take in.
 *
 * Going over a limit is ::GHCLI_ERR_LIMIT, never a shortened result. Set the
 * defaults with ghcli_limits_default() first, then change what is wanted.
 */
typedef struct GHCLI_Limits {
  /**
   * Connections open at once, on one event loop, to one place: the same scheme,
   * host, port and TLS settings, by the same proxy. RFC 9112 section 9.4 asks a
   * client to be conservative; six is what browsers settled on. At most
   * ::GHCLI_Limits.max_connections.
   */
  uint64_t max_connections_per_key;
  /**
   * Connections open at once in the whole client, idle ones included.
   */
  uint64_t max_connections;
  /**
   * Requests waiting for a connection, one being opened for them included. One more is refused at once, so a server
   * that has stopped answering cannot make the queue grow without end.
   */
  uint64_t max_waiting;
  /**
   * The head of one response, or its trailers, in bytes: the status line and
   * every field. At most ::GHCLI_Limits.max_memory_bytes.
   */
  uint64_t max_response_head_bytes;
  /**
   * Fields in one head, or in the trailers.
   */
  uint64_t max_response_fields;
  /**
   * Interim (1xx) responses before the final one. RFC 9110 section 15.2 lets a
   * server send any number, so without a limit a request need never end.
   */
  uint64_t max_interim_responses;
  /**
   * The content of one response, counted as received and again as decoded.
   * ::GHCLI_UNLIMITED by default, because content is handed over as it arrives and
   * only ::GHCLI_Limits.max_stream_buffered_bytes of it is held.
   */
  uint64_t max_content_bytes;
  /**
   * Content received and not yet read by the application, for one response. At
   * this many bytes the server is made to wait. HTTP/2 announces it as a window,
   * which cannot pass 2^31-1 (RFC 9113 section 6.9.1). Until the server has
   * acknowledged a window below 65,535 it may still use that many (section 6.9.2).
   * At most ::GHCLI_Limits.max_memory_bytes.
   */
  uint64_t max_stream_buffered_bytes;
  /**
   * How many times larger than what was received decoded content may be, once it is
   * over 1 MiB: what a small response can be made to cost. gzip can reach 1,032.
   */
  uint64_t max_decoded_ratio;
  /**
   * Memory for all of the client: connections, heads, content waiting to be read.
   */
  uint64_t max_memory_bytes;
  /**
   * WebSockets over HTTP/1.1 at once, on one event loop, to one place, each of which has a
   * connection to itself. They are not counted among
   * ::GHCLI_Limits.max_connections_per_key, but are among
   * ::GHCLI_Limits.max_connections.
   */
  uint64_t max_websockets_per_key;
} GHCLI_Limits;

/**
 * @brief How long one client waits, in milliseconds.
 *
 * Set the defaults with ghcli_timeouts_default() first, then change what is
 * wanted.
 */
typedef struct GHCLI_Timeouts {
  /**
   * How long a request waits for a connection when all are in use. While one is opened
   * for it, ::GHCLI_Timeouts.connect_ms and handshake_ms count instead.
   */
  uint64_t pool_wait_ms;
  /**
   * From the start of a connection to its opening: looking up the name and trying
   * every address. The TLS handshake is not part of it.
   */
  uint64_t connect_ms;
  /**
   * The TLS handshake, fetching revocation evidence included.
   */
  uint64_t handshake_ms;
  /**
   * From the end of the request to the end of the final response's head. An
   * interim response does not start it again. It also bounds the wait for an HTTP/2
   * stream when the server allows none and no other request is ahead.
   */
  uint64_t response_head_ms;
  /**
   * The longest wait between two pieces of a response's content. Time in which the
   * application has not read what is there does not count.
   */
  uint64_t read_stall_ms;
  /**
   * The longest wait for the server to take more of a request.
   */
  uint64_t write_stall_ms;
  /**
   * How long content waits for a 100 (Continue) that was asked for. After it the
   * content is sent anyway, as RFC 9110 section 10.1.1 has it.
   */
  uint64_t expect_ms;
  /**
   * The whole request, redirects and retries included. ::GHCLI_UNLIMITED by
   * default: any other value would cut a long download short, and the limits above
   * already end one that has stopped.
   */
  uint64_t request_ms;
  /**
   * How long a connection is kept with no request on it, unless its server says less
   * in a `Keep-Alive` field. At most
   * ::GHCLI_Timeouts.connection_life_ms.
   */
  uint64_t pool_idle_ms;
  /**
   * How old a connection may be when a request is put on it, so that a changed
   * address is noticed.
   */
  uint64_t connection_life_ms;
} GHCLI_Timeouts;

/**
 * @brief Set every field of @p limits to its default.
 *
 * @param limits What to set; NULL does nothing.
 */
GHCLI_API void ghcli_limits_default(GHCLI_Limits * limits);

/**
 * @brief Whether a client can be made with @p limits.
 *
 * @param limits What to check.
 * @param out_field Set to the name of the first field that is refused, such as
 *        "max_waiting", or to NULL when there is none. A static string. May
 *        be NULL.
 * @return ::GHCLI_OK, or ::GHCLI_ERR_INVALID when a field is zero, is out of
 *         its range, or does not agree with another, or @p limits is NULL.
 */
GHCLI_API GHCLI_Result ghcli_limits_validate(
    const GHCLI_Limits * limits, const char ** out_field);

/**
 * @brief Set every field of @p timeouts to its default.
 *
 * @param timeouts What to set; NULL does nothing.
 */
GHCLI_API void ghcli_timeouts_default(GHCLI_Timeouts * timeouts);

/**
 * @brief Whether a client can be made with @p timeouts.
 *
 * @param timeouts What to check.
 * @param out_field Set to the name of the first field that is refused, such as
 *        "connect_ms", or to NULL when there is none. A static string. May
 *        be NULL.
 * @return ::GHCLI_OK, or ::GHCLI_ERR_INVALID when a field is zero, is out of
 *         its range, or does not agree with another, or @p timeouts is NULL.
 */
GHCLI_API GHCLI_Result ghcli_timeouts_validate(
    const GHCLI_Timeouts * timeouts, const char ** out_field);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_LIMITS_H

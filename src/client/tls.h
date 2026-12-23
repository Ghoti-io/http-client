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
 * What TLS connections are made with: one endpoint for each identity, and the sessions
 * they left (tls.c, sessions.c).
 */

#ifndef GHOTI_IO_GHCLI_SRC_CLIENT_TLS_H
#define GHOTI_IO_GHCLI_SRC_CLIENT_TLS_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/limits.h>
#include <ghoti.io/http-client/request.h>
#include <ghoti.io/http-client/tls.h>

#include <ghoti.io/net/budget.h>
#include <ghoti.io/net/conn.h>
#include <ghoti.io/net/resolve.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct GHCLI_Tls GHCLI_Tls;
typedef struct GHCLI_Sessions GHCLI_Sessions;

/** How many sessions are kept for one origin and identity. */
#define GHCLI_SESSIONS_PER_ORIGIN 2

/** What a TLS client is made with besides its settings. */
typedef struct GHCLI_TlsMaking {
  const GHCLI_Allocator * base; ///< For the system's roots, which are no request's.
  GNIO_Budget * budget;         ///< For the rest.
  const GNIO_Resolver * resolver;
  uint64_t handshake_ms;
} GHCLI_TlsMaking;

/**
 * Make it; NULL in @p out_tls for ::GHCLI_TLS_NONE. On failure @p out_why says what is
 * wrong, in a static string, unless it is memory.
 */
GHCLI_Result ghcli_tls_create(const GHCLI_TlsSettings * settings,
    const GHCLI_TlsMaking * with, GHCLI_Tls ** out_tls, const char ** out_why);

/** Take it apart. 0 while a connection or a fetch still uses it: call it again. */
int ghcli_tls_destroy(GHCLI_Tls * tls);

/** The number of the endpoint for the origin of @p url that offers @p protocol: the same
 *  one each time. Without a URL, one that has no certificate of the client's. */
size_t ghcli_tls_choose(
    const GHCLI_Tls * tls, const GHCLI_Url * url, GHCLI_Protocol protocol);

/** The endpoint of a number. */
GNIO_TlsEndpoint * ghcli_tls_endpoint(const GHCLI_Tls * tls, size_t number);

/** The sessions kept; NULL for none. */
GHCLI_Sessions * ghcli_tls_sessions(const GHCLI_Tls * tls);

/** Why a connection's TLS failed, in this library's words. */
GHCLI_Cause ghcli_tls_cause(GTLS_Result failure);

/** What there is to report of @p conn. */
void ghcli_tls_report(const GNIO_Conn * conn, GHCLI_TlsReport * out);

/** A store of at most @p max sessions, or NULL without memory. */
GHCLI_Sessions * ghcli_sessions_create(const GHCLI_Allocator * allocator, size_t max);

/** Free it and what it keeps; NULL does nothing. */
void ghcli_sessions_destroy(GHCLI_Sessions * sessions);

/** Keep @p session, whose reference it takes, for an endpoint and an origin. */
void ghcli_sessions_put(GHCLI_Sessions * sessions, size_t endpoint,
    const GHCLI_Url * url, GNIO_TlsSession * session);

/**
 * The newest session for an endpoint and an origin that is good at @p unix_s, or NULL;
 * the caller releases it. A TLS 1.3 one is taken out, since it is used once.
 */
GNIO_TlsSession * ghcli_sessions_take(GHCLI_Sessions * sessions, size_t endpoint,
    const GHCLI_Url * url, int64_t unix_s);

/** Forget every session of an endpoint and an origin. */
void ghcli_sessions_forget(
    GHCLI_Sessions * sessions, size_t endpoint, const GHCLI_Url * url);

/** How many there are. */
size_t ghcli_sessions_count(GHCLI_Sessions * sessions);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_SRC_CLIENT_TLS_H

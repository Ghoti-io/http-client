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
 * The exchange that has an HTTP proxy open a tunnel (RFC 9110 section 9.3.6), without a
 * connection: what to send is taken out, and what comes is fed in.
 */

#ifndef GHOTI_IO_GHCLI_SRC_PROXY_CONNECT_H
#define GHOTI_IO_GHCLI_SRC_PROXY_CONNECT_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/auth.h>
#include <ghoti.io/http-client/url.h>

#include <ghoti.io/http/headers.h>
#include <ghoti.io/net/route.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** What a proxy is asked with. Borrowed until the exchange is destroyed, but for `host`. */
typedef struct GHCLI_ConnectAsk {
  const GHCLI_Allocator * allocator;
  const GHCLI_Url * proxy;     ///< The proxy itself.
  GHCLI_Credentials * store;   ///< Who asks; or NULL.
  const char * user_agent;     ///< Empty for none.
  const char * host; ///< Where to: an IPv6 address without its brackets.
  uint16_t port;
} GHCLI_ConnectAsk;

/** What came of it. */
typedef struct GHCLI_ConnectReport {
  int status;             ///< Of a response that opened nothing; 0 without one.
  GHTTP_Headers * fields; ///< Its fields; NULL without.
  uint8_t * content;      ///< And its content, as far as it is kept.
  size_t content_len;
  int content_cut;        ///< There was more, or was to be.
  GHCLI_AuthScheme auth;  ///< What the proxy was told of who asks.
  int again; ///< It wants to know who asks, and will be told on another connection.
} GHCLI_ConnectReport;

typedef struct GHCLI_Connect GHCLI_Connect;

/** Begin: there is something to send. */
GHCLI_Result ghcli_connect_create(const GHCLI_ConnectAsk * ask, GHCLI_Connect ** out);

/** What to send now; 0 octets for nothing. ghcli_connect_sent() forgets it. */
const uint8_t * ghcli_connect_output(const GHCLI_Connect * connect, size_t * out_len);
void ghcli_connect_sent(GHCLI_Connect * connect);

/**
 * What the proxy sent; nothing for the end of all it does.
 *
 * @param out_used With ::GNIO_HOP_OPEN, how much of it was the response.
 */
GNIO_HopStep ghcli_connect_feed(GHCLI_Connect * connect, const uint8_t * data,
    size_t len, size_t * out_used);

/** What is known by now. Valid until the exchange goes on; the fields and the content may
 *  be taken out, with NULL left in their place. */
GHCLI_ConnectReport * ghcli_connect_report(GHCLI_Connect * connect);

/** Overwrite and free it; NULL does nothing. */
void ghcli_connect_destroy(GHCLI_Connect * connect);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_SRC_PROXY_CONNECT_H

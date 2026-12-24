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
 * What the client's files know of a chain (chain.c), and the ways that a client has made
 * of chains (way.c).
 */

#ifndef GHOTI_IO_GHCLI_SRC_PROXY_PROXY_H
#define GHOTI_IO_GHCLI_SRC_PROXY_PROXY_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/auth.h>
#include <ghoti.io/http-client/proxy.h>

#include <ghoti.io/net/route.h>

#include <stddef.h>
#include <stdint.h>

#include "../client/internal.h"

#ifdef __cplusplus
extern "C" {
#endif

// ---- A chain -----------------------------------------------------------------------------

/** One proxy of a chain. */
typedef struct GHCLI_ChainProxy {
  GHCLI_ProxyKind kind;
  GHCLI_Url * url; ///< Where it is; `https:` for ::GHCLI_PROXY_HTTPS alone.
  GHCLI_Credentials * store; ///< For HTTP, who asks; or NULL.
  char * username;           ///< For SOCKS5, the same; or NULL.
  char * password;
} GHCLI_ChainProxy;

/** Another holder of a chain; returns it. NULL stays NULL. */
GHCLI_ProxyChain * ghcli_proxy_chain_ref(const GHCLI_ProxyChain * chain);
size_t ghcli_proxy_chain_count(const GHCLI_ProxyChain * chain);
const GHCLI_ChainProxy * ghcli_proxy_chain_at(
    const GHCLI_ProxyChain * chain, size_t index);
/** Whether one of its proxies needs TLS. */
int ghcli_proxy_chain_needs_tls(const GHCLI_ProxyChain * chain);

// ---- A way -------------------------------------------------------------------------------

/** How many ways a client keeps that nothing uses. */
#define GHCLI_WAYS_MAX 64u

// A GHCLI_Way is a chain as one client goes by it: its routes for `net`, with the client's
// TLS endpoints and its exchanges in them. The same chain is the same way as long as the
// client keeps it, which is what connections are shared by.

/** The way of a chain, one use of which is the caller's. ::GHCLI_ERR_UNSUPPORTED for one
 *  that needs TLS when the client has none; or ::GHCLI_ERR_OOM. */
GHCLI_Result ghcli_way_get(
    GHCLI_Settings * settings, const GHCLI_ProxyChain * chain, GHCLI_Way ** out_way);
/** Another use; returns it. NULL stays NULL. */
GHCLI_Way * ghcli_way_ref(GHCLI_Way * way);
/** That use is over; NULL does nothing. From any thread. */
void ghcli_way_release(GHCLI_Way * way);

const GHCLI_ProxyChain * ghcli_way_chain(const GHCLI_Way * way);
/** The route through all of its proxies, */
const GNIO_Route * ghcli_way_route(const GHCLI_Way * way);
/** and the one to its last; NULL when that is the only one. */
const GNIO_Route * ghcli_way_route_to_last(const GHCLI_Way * way);

/** What a client speaks TLS with the proxy at @p url by. */
GNIO_TlsEndpoint * ghcli_way_tls(
    const GHCLI_Settings * settings, const GHCLI_Url * url);

/** Forget those of a client that is being destroyed. */
void ghcli_ways_clear(GHCLI_Settings * settings);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_SRC_PROXY_PROXY_H

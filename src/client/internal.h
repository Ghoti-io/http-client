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
 * What the client's files share.
 */

#ifndef GHOTI_IO_GHCLI_SRC_CLIENT_INTERNAL_H
#define GHOTI_IO_GHCLI_SRC_CLIENT_INTERNAL_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/client.h>
#include <ghoti.io/http-client/proxy.h>
#include <ghoti.io/http-client/request.h>
#include <ghoti.io/http-client/websocket.h>

#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/cutil/mutex.h>
#include <ghoti.io/compress/registry.h>
#include <ghoti.io/net/budget.h>
#include <ghoti.io/net/clock.h>
#include <ghoti.io/net/dial.h>
#include <ghoti.io/net/pool.h>

#include <stddef.h>
#include <stdint.h>

#include "retry.h"
#include "tls.h"

#ifdef __cplusplus
extern "C" {
#endif

/** How many servers are remembered to want HTTP/1.1. */
#define GHCLI_OLD_ORIGINS_MAX 1024u

/** A server that asked for HTTP/1.1 (origins.c). */
typedef struct GHCLI_OldOrigin GHCLI_OldOrigin;

/** The connections of one loop (lane.c). */
typedef struct GHCLI_Lane GHCLI_Lane;

/** A chain of proxies as a client goes by it (../proxy/proxy.h). */
typedef struct GHCLI_Way GHCLI_Way;

/** A turn at opening a WebSocket (turn.h). */
typedef struct GHCLI_Turn GHCLI_Turn;

struct GHCLI_Client {
  const GHCLI_Allocator * base;  ///< Where the client itself is.
  GNIO_Budget * budget;
  const GHCLI_Allocator * alloc; ///< The budget's: for everything else.
  GHCLI_Limits limits;
  GHCLI_Timeouts timeouts;
  GNIO_AddressRule rule;
  int ruled;                     ///< `rule` applies.
  GHCLI_AllowFn allow;
  void * allow_user;
  char * user_agent;             ///< From `alloc`; empty for none.
  GNIO_Dialer * dialer;          ///< NULL once it is being destroyed.
  GHCLI_Tls * tls;               ///< NULL without TLS.
  GCU_Atomic_Size request_count; ///< Requests not yet freed.
  GCU_Atomic_Size connections;   ///< Links and lanes not yet freed.
  GHCLI_RetryPolicy retry;
  GHCLI_RedirectPolicy redirect;
  GHCLI_Credentials * credentials;
  GHCLI_Cache * cache;           ///< NULL for none.
  /** What keeps its responses apart from those of others; 0 for nothing. */
  uint64_t cache_partition;
  struct GHCLI_Request * checks; ///< Those of the cache under way (cached.c); under `lock`.
  GHCLI_Cookies * cookies;       ///< NULL for none.
  GHCLI_Hsts * hsts;             ///< NULL for none.
  GHCLI_Url ** cleartext;        ///< Origins that secrets go to without TLS.
  size_t cleartext_count;
  gcomp_registry_t * codings;    ///< Only read once there is a client.
  GNIO_PoolTotal * total;        ///< What the lanes' pools share.
  GCU_MUTEX_T lock;
  GHCLI_Lane * lanes;            ///< Under the lock.
  GHCLI_RetryBudget retries;     ///< Under the lock.
  GHCLI_Protocol protocol;
  GHCLI_OldOrigin * old_origins; ///< The newest first; under the lock.
  size_t old_origin_count;
  GHCLI_ProxyChain * proxy;
  GHCLI_ChooseProxyFn choose_proxy;
  void * choose_proxy_user;
  int proxy_past_rule;
  GHCLI_Tls * proxy_tls;         ///< NULL when `tls` is for proxies too.
  GHCLI_Way * ways;              ///< Under the lock.
  size_t way_count;
  GHCLI_Turn * turns;            ///< Under the lock.
};

/** The clock every engine and time limit is on. */
uint64_t ghcli_now_ms(void);

/** Remember that the server of @p url wants HTTP/1.1, for as long as there is a client.
 *  Without memory for it, it is asked again. */
void ghcli_origins_note_old(GHCLI_Client * client, const GHCLI_Url * url);
/** Whether it is remembered. */
int ghcli_origins_is_old(GHCLI_Client * client, const GHCLI_Url * url);
void ghcli_origins_clear(GHCLI_Client * client);

/** Keep something with a request, freed with @p free_fn when the request is. One. */
void ghcli_request_attach(
    GHCLI_Request * request, void * extra, void (*free_fn)(void * extra));

// ---- A request that becomes a tunnel --------------------------------------------------

/** The most fields that ask for one. */
#define GHCLI_TUNNEL_FIELDS_MAX 4u

/** What a request needs to know to become one, and whom it tells (websocket.c). */
typedef struct GHCLI_TunnelUse {
  const char * protocol; ///< What it switches to. A static string.
  /** The fields that ask for it, made anew for each attempt. They are valid until the next
   *  call; at most ::GHCLI_TUNNEL_FIELDS_MAX. */
  GHCLI_Result (*ask)(void * user, int http2, const GHCLI_Field ** out_fields,
      size_t * out_count);
  /** The connection, or the stream, is over, with @p result and @p cause. The request ends
   *  with ghcli_request_close_tunnel(), or when it is canceled. */
  void (*over)(void * user, GHCLI_Result result, GHCLI_Cause cause, const char * setting);
  /** The time given to ghcli_request_alarm() has come. */
  void (*alarm)(void * user);
} GHCLI_TunnelUse;

/**
 * As ghcli_request_create(), for a GET that is to become a tunnel. Its `user` is given to
 * @p use too.
 *
 * The answer comes as any other does. When ghcli_request_is_tunnel() says so in `on_head`,
 * the server has switched: octets go both ways with ghcli_request_send() and `on_content`,
 * and `request_ms` holds no longer. One at a time is asked of a place in HTTP/1.1 (turn.h).
 * With ::GHCLI_PROTOCOL_ANY it goes as a stream of a connection of HTTP/2 that is there
 * already and whose server said that it takes such (RFC 8441 section 3), else in HTTP/1.1.
 */
GHCLI_Result ghcli_request_create_tunnel(GHCLI_Client * client,
    const GHCLI_RequestOptions * options, const GHCLI_TunnelUse * use,
    GHCLI_Request ** out_request);
int ghcli_request_is_tunnel(const GHCLI_Request * request);
/** Have `alarm` called at @p at_ms, instead of at any time given before;
 *  UINT64_MAX for never. Between enter and leave, or in a callback. */
void ghcli_request_alarm(GHCLI_Request * request, uint64_t at_ms);
/** Cut the tunnel; `over` is called if it was not. */
void ghcli_request_cut_tunnel(GHCLI_Request * request);
/** End the request, once `over` was called. */
void ghcli_request_close_tunnel(GHCLI_Request * request, GHCLI_Result result,
    GHCLI_Cause cause, const char * setting);

// ---- What fibers need of a WebSocket (websocket.c) --------------------------------------

/** Free @p extra when the WebSocket is freed. */
void ghcli_ws_attach(
    GHCLI_WebSocket * ws, void * extra, void (*extra_free)(void * extra));
/** Whether either side has said that it is done. */
int ghcli_ws_is_closing(const GHCLI_WebSocket * ws);
/** End it for want of memory. */
void ghcli_ws_run_out(GHCLI_WebSocket * ws);

// ---- Ways in ----------------------------------------------------------------------------

/** The first and the last of every way in from outside its callbacks, on its loop's thread.
 *  The request is not freed in between. */
void ghcli_request_enter(GHCLI_Request * request);

/** Cancel what the cache asks behind stale responses (cached.c). */
void ghcli_cached_cancel_checks(GHCLI_Client * client);
void ghcli_request_leave(GHCLI_Request * request);
/** Whether it was not released: no callback of the application's begins when it was. */
int ghcli_request_is_heard(const GHCLI_Request * request);

/** End a request in progress for a reason of the library's own, from its loop. */
void ghcli_request_fail(GHCLI_Request * request, GHCLI_Result result,
    GHCLI_Cause cause, const char * setting);

/** The allocator of a request's client. */
const GHCLI_Allocator * ghcli_request_allocator(const GHCLI_Request * request);

/** Add a copy of every field of @p from to a new @p out_to. */
GHCLI_Result ghcli_fields_copy(const GHCLI_Allocator * allocator,
    const GHTTP_Headers * from, GHTTP_Headers ** out_to);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_SRC_CLIENT_INTERNAL_H

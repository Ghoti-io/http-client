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
 * @file link.h
 *
 * A connection of a client's, with the engine that speaks on it (link.c), and the pool
 * that a loop's connections are kept in (lane.c).
 *
 * A link belongs to its place in the pool and never to a request: requests come and go
 * on it. Everything here is called on the loop's thread, but for ghcli_lanes_drain().
 */

#ifndef GHOTI_IO_GHCLI_SRC_CLIENT_LINK_H
#define GHOTI_IO_GHCLI_SRC_CLIENT_LINK_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/cutil/socket.h>
#include <ghoti.io/net/address.h>
#include <ghoti.io/net/dial.h>
#include <ghoti.io/net/pool.h>

#include <stddef.h>
#include <stdint.h>

#include "../engine/engine.h"
#include "internal.h"

#ifdef __cplusplus
extern "C" {
#endif

// ---- A loop's pool ---------------------------------------------------------------------

/** What a request asks a connection for. Borrowed. */
typedef struct GHCLI_Route {
  const GHCLI_Url * url;
  const GNIO_AddressRule * rule; ///< NULL for none.
  GHCLI_Protocol protocol; ///< Never ::GHCLI_PROTOCOL_ANY for an `http:` URL.
  int anonymous; ///< No certificate of the client's: another origin sent it here.
  GHCLI_Way * way; ///< The proxies to go through; NULL for none. Then there is no `rule`.
  int forward; ///< The last of them is sent the request, to pass it on.
  int tunnel;  ///< A connection of HTTP/1.1 that becomes one: kept apart, with its own cap.
  int early;   ///< What waits for it may be sent as early data.
} GHCLI_Route;

/**
 * Wait for a connection in the pool of @p loop, which is made if there is none.
 *
 * @p fn is told with @p user, whose first member must be a GHCLI_Route that stays valid
 * until then. A place's data is its GHCLI_Link.
 */
GNIO_Result ghcli_lane_acquire(GHCLI_Settings * settings, GCU_Loop * loop,
    const GHCLI_Route * route, GNIO_PoolUse use, GNIO_PoolReadyFn fn, void * user,
    GNIO_PoolWait ** out_wait);

/** Let every connection go; from any thread. Nonzero when there is no pool left. */
int ghcli_lanes_drain(GHCLI_Client * client);

// ---- A connection ------------------------------------------------------------------------

typedef struct GHCLI_Link {
  GHCLI_Client * client;
  GHCLI_Settings * set; ///< Held: what it was made with.
  GCU_Loop * loop;
  GNIO_PoolPlace * place;
  GNIO_Pool * pool; // the place's, for as long as the link has the place
  size_t refs;

  // Which.
  GHCLI_Url * url;
  size_t tls_number; ///< Of its TLS endpoint.
  GHCLI_Protocol protocol; ///< As asked for, and then as it is.
  int anonymous;   ///< As in the route it was opened for;
  GHCLI_Way * way; ///< the same, of which this is a use;
  int forward;     ///< the same: `url` is the last proxy's.
  int ruled;       ///< `rule` applies.
  GNIO_AddressRule rule;

  // What opening it came to. The phase stays at the last one reached.
  GHCLI_Phase phase;
  GHCLI_Result why;
  GHCLI_Cause cause;
  const char * setting;
  GNIO_DialReport report;
  uint64_t dialed_at; ///< When the dial was done.
  uint64_t tls_ms;    ///< How long the handshake took after it.
  GHCLI_TlsReport tls; ///< With whom `url` says.
  GHCLI_ProxyReport proxy; ///< What failed there, but for the next two;
  GHTTP_Headers * proxy_fields;
  uint8_t * proxy_content;

  GNIO_Dial * dial;
  uint64_t dial_until; ///< When it has taken too long, however often it is dialed.
  size_t dials;
  GNIO_Conn * conn;
  int conn_over;  ///< It has ended.
  int opened;     ///< The pool was told that it is open,
  int removed;    ///< and that it is no more.
  int closing;    ///< This side has closed it, or is about to.
  uint64_t close_at; ///< When a close that is under way is cut short.

  GHCLI_Engine * engine;
  size_t room;    ///< What the pool believes.
  size_t over;    ///< Uses that ended and that the pool has not been told of.
  int depth;
  int again;
  int paused;
  int eof; ///< One of link.c's Eof.
  int eof_told;
  // Early data (RFC 8446 section 2.3).
  int early;           ///< What it was opened for may be sent so.
  int early_identified; ///< The session it resumes says who the client is.
  GHCLI_Protocol early_protocol; ///< What the session spoke; ANY when nothing is early.
  int writing_early;   ///< The handshake is under way, and the engine is there already.
  int early_allowed;   ///< What was begun meanwhile may go now.
  int wrote_early;     ///< Some did.
  int early_lost;      ///< Refused, and it cannot be sent again as it was written.
  uint8_t * early_copy; ///< What went, until the server has said that it has it.
  size_t early_len;

  uint8_t * held; ///< What the engine did not take of an on_data.
  size_t held_at;
  size_t held_len;
  GCU_Loop_Op timer;
  uint64_t timer_at;
} GHCLI_Link;

/** Begin a connection for @p place. Another result than ::GNIO_OK: nothing was begun,
 *  and the place's data says why if there is any. */
GNIO_Result ghcli_link_open(GHCLI_Settings * settings, GCU_Loop * loop,
    GNIO_PoolPlace * place, const GHCLI_Route * route);

/** The server asked to renegotiate, which `tls` has refused. HTTP/2 does not go on after it
 *  (RFC 9113 section 9.2.1). */
void ghcli_link_renegotiated(GHCLI_Link * link);

/** What a route's connection is with: the server, or the proxy that passes requests on. */
const GHCLI_Url * ghcli_link_target(const GHCLI_Route * route);

/** Fill in what tells its connections from others with the same target: the proxies on
 *  the way, the TLS endpoint, and the name to check the certificate against. All is borrowed
 *  from the client and the route. Returns the endpoint's number, for its sessions. */
size_t ghcli_link_options(const GHCLI_Settings * settings, const GHCLI_Route * route,
    GNIO_DialOptions * options);

/** Room for an IPv6 address in brackets. */
#define GHCLI_LITERAL_MAX 64u

/** A URL's host as `net` has it, an IPv6 address in brackets, which @p room is for. */
const char * ghcli_link_host(
    const GHCLI_Url * url, char room[GHCLI_LITERAL_MAX], size_t * out_len);

/** The pool wants it closed. */
void ghcli_link_close(GHCLI_Link * link);

/** The place is no more. */
void ghcli_link_unref(GHCLI_Link * link);

/** The first and the last of every way in. Octets move in the outermost leave. */
void ghcli_link_enter(GHCLI_Link * link);
void ghcli_link_leave(GHCLI_Link * link);

/** Move octets now, in the outermost way in, and leave without moving any. */
void ghcli_link_steps(GHCLI_Link * link);
void ghcli_link_settle(GHCLI_Link * link);

/** Begin a request, one use of the place being its. */
GHCLI_Result ghcli_link_begin(GHCLI_Link * link, GHCLI_EngineStream * stream,
    const GHCLI_EngineHandler * handler, void * user, const GHCLI_EngineRequest * ask);

/** That use is over, also when it was not begun. Inside a way in. */
void ghcli_link_done(GHCLI_Link * link);

/** A response says how long the server keeps the connection. */
void ghcli_link_heard(GHCLI_Link * link, const GHTTP_Headers * fields);

/** Give back a place on it that the pool gave, without a request. */
void ghcli_link_decline(GHCLI_Link * link);

/** Where it is connected to, as an address and a port; empty through a proxy. */
void ghcli_link_place(const GHCLI_Link * link, char place[GCU_SOCKET_ADDRESS_STRING_MAX]);
/** The same of a URL's own address; empty for a name. */
void ghcli_link_url_place(
    const GHCLI_Url * url, char place[GCU_SOCKET_ADDRESS_STRING_MAX]);

/** Whether a name is this machine, and dialed as that without being looked up. */
int ghcli_link_is_localhost(const GHCLI_Url * url);
/** Whether a URL is of this machine: that, or a loopback address. */
int ghcli_link_is_here(const GHCLI_Url * url);

/** Whether a rule lets a URL's own address be gone to. It does any name but `localhost`:
 *  where that leads is for whoever looks it up. */
int ghcli_link_is_allowed(const GHCLI_Url * url, const GNIO_AddressRule * rule);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_SRC_CLIENT_LINK_H

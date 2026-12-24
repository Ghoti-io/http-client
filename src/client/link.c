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
 * A connection and the engine that speaks on it (link.h).
 *
 * The engine knows the protocol and has no socket; `net`'s connection has the socket and
 * knows no protocol. This file joins one of each. Every way in, from the loop, the pool
 * or a request, is between ghcli_link_enter() and ghcli_link_leave(). The outermost
 * leave carries octets both ways until nothing moves, tells the pool what the connection
 * can still take, sets the one timer, and gives the place back once all has ended. So no
 * engine and no connection is freed under a call that is still using it.
 *
 * **Counts.** The place, a dial, a connection, a timer in flight and each way in hold one
 * each, and the last frees the link.
 */

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/cutil/socket.h>

#include <string.h>

#include "../engine/h1.h"
#include "../engine/h2.h"
#include "../proxy/connect.h"
#include "../proxy/proxy.h"
#include "link.h"
#include "retry.h"

/** How long an orderly close may take to send what is left of it. */
#define CLOSE_MS 1000u

/** How the server's side of the connection ended. */
typedef enum Eof {
  EOF_NONE = 0,
  EOF_CLEAN, ///< With a FIN, and over TLS its close_notify, after everything before.
  EOF_CUT    ///< Any other way.
} Eof;

// ---- Counts --------------------------------------------------------------------------

static void ref(GHCLI_Link * l) {
  l->refs++;
}

void ghcli_link_unref(GHCLI_Link * l) {
  if (l == NULL || --l->refs > 0) {
    return;
  }
  GHCLI_Client * c = l->client;
  if (l->engine != NULL) {
    ghcli_engine_destroy(l->engine);
  }
  gcu_allocator_free(c->alloc, l->held);
  gcu_allocator_free(c->alloc, l->early_copy);
  gcu_allocator_free(c->alloc, l->proxy_content);
  ghttp_headers_destroy(l->proxy_fields);
  ghcli_way_release(l->way);
  ghcli_settings_release(l->set); // after what is of it
  ghcli_url_free(l->url);
  gcu_allocator_free(c->alloc, l);
  // Last: the client may be destroyed once it is.
  (void)gcu_atomic_size_fetch_sub(&c->connections, 1);
}

// Whether a cause is about whom the connection is with.
static int is_theirs(GHCLI_Cause cause) {
  return cause != GHCLI_CAUSE_MEMORY && cause != GHCLI_CAUSE_INTERNAL &&
      cause != GHCLI_CAUSE_LIMIT && cause != GHCLI_CAUSE_PROXY_REFUSED &&
      cause != GHCLI_CAUSE_PROXY_AUTH && cause != GHCLI_CAUSE_PROXY;
}

// Its requests are told, or before there can be any it is kept for the one that waits:
// the first reason is the one.
static void fail(GHCLI_Link * l, GHCLI_Result why, GHCLI_Cause cause,
    const char * setting) {
  if (l->opened) {
    ghcli_engine_fail(l->engine, why, cause);
  } else if (l->cause == GHCLI_CAUSE_NONE) {
    if (l->forward && l->proxy.failed == 0 && is_theirs(cause)) {
      l->proxy.failed = ghcli_proxy_chain_count(ghcli_way_chain(l->way));
    }
    if (l->proxy.failed > 0 && is_theirs(cause)) {
      l->proxy.cause = cause;
      cause = GHCLI_CAUSE_PROXY;
    }
    l->why = why;
    l->cause = cause;
    l->setting = setting;
  }
}

static int is_dead(const GHCLI_Link * l) {
  return l->engine == NULL || ghcli_engine_closing(l->engine) != GHCLI_ENGINE_OPEN;
}

// ---- Closing ---------------------------------------------------------------------------

static void close_now(GHCLI_Link * l) {
  l->closing = 1;
  if (l->dial != NULL) {
    // A connection it has made already ends with it, through on_end.
    GNIO_Dial * dial = l->dial;
    l->dial = NULL;
    (void)gnio_dial_cancel(dial);
    ghcli_link_unref(l);
  } else if (l->conn != NULL) {
    (void)gnio_conn_close(l->conn, GNIO_END_LOCAL);
  }
}

// With a close_notify over TLS (RFC 9846 section 6.1) and a FIN. The response was read
// to its end, so there is nothing to wait for from the server.
static void close_in_order(GHCLI_Link * l) {
  l->closing = 1;
  l->close_at = ghcli_now_ms() + CLOSE_MS;
  if (gnio_conn_close_staged(l->conn, 0, 0) == GNIO_ERR_INVALID && l->conn != NULL) {
    close_now(l);
  }
}

void ghcli_link_close(GHCLI_Link * l) {
  ghcli_link_enter(l);
  if (l->engine != NULL && l->opened) {
    (void)ghcli_engine_drain(l->engine, ghcli_now_ms());
  } else {
    close_now(l);
  }
  ghcli_link_leave(l);
}

// ---- Carrying octets --------------------------------------------------------------------

static void feed_held(GHCLI_Link * l) {
  while (l->held_len > 0 && ghcli_engine_wants_read(l->engine)) {
    size_t taken = 0;
    (void)ghcli_engine_feed(
        l->engine, ghcli_now_ms(), l->held + l->held_at, l->held_len, &taken);
    if (taken == 0) {
      return;
    }
    l->held_at += taken;
    l->held_len -= taken;
  }
}

// Keep what went early: the server may refuse it, and then it is sent again.
static int keep_early(GHCLI_Link * l, const uint8_t * data, size_t len) {
  const GHCLI_Allocator * a = l->client->alloc;
  uint8_t * all = gcu_allocator_realloc(a, l->early_copy, l->early_len + len);
  if (all == NULL) {
    return 0;
  }
  memcpy(all + l->early_len, data, len);
  l->early_copy = all;
  l->early_len += len;
  return 1;
}

// While the handshake runs, only what may be replayed goes, and only as much of it as the
// session permits. What does not waits in the engine.
static void write_early(GHCLI_Link * l) {
  while (l->early_allowed && l->conn != NULL && !l->closing) {
    size_t len = 0;
    const uint8_t * out = ghcli_engine_output(l->engine, &len);
    size_t taken = 0;
    if (len == 0 ||
        gnio_conn_write_early(l->conn, out, len, &taken) != GNIO_OK || taken == 0) {
      return;
    }
    l->wrote_early = 1;
    if (!keep_early(l, out, taken)) {
      fail(l, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
      return;
    }
    (void)ghcli_engine_output_consume(l->engine, ghcli_now_ms(), taken);
  }
}

static void drop_early(GHCLI_Link * l) {
  gcu_allocator_free(l->client->alloc, l->early_copy);
  l->early_copy = NULL;
  l->early_len = 0;
}

static void write_output(GHCLI_Link * l) {
  if (l->writing_early) {
    write_early(l);
    return;
  }
  while (l->conn != NULL && !l->closing) {
    size_t len = 0;
    const uint8_t * out = ghcli_engine_output(l->engine, &len);
    const size_t room = gnio_conn_output_room(l->conn);
    if (len == 0 || room == 0) {
      return; // on_drain comes back
    }
    if (len > room) {
      len = room;
    }
    const GNIO_Result w = gnio_conn_write(l->conn, out, len);
    if (w == GNIO_ERR_OOM) {
      fail(l, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
      return;
    }
    if (w != GNIO_OK) {
      return; // It has ended, and on_end says so.
    }
    (void)ghcli_engine_output_consume(l->engine, ghcli_now_ms(), len);
  }
}

// Reading stops while the engine holds as much as it may, which is what makes the server
// wait.
static void set_reading(GHCLI_Link * l) {
  if (l->conn == NULL || l->closing) {
    return;
  }
  const int want = l->held_len == 0 && ghcli_engine_wants_read(l->engine);
  if (!want && !l->paused) {
    l->paused = 1;
    (void)gnio_conn_pause_read(l->conn);
  } else if (want && l->paused) {
    l->paused = 0;
    (void)gnio_conn_resume_read(l->conn); // may call on_data
  }
}

// The room comes first: a use that is over leaves the place idle, and it is given out
// again only if there is any.
static void tell_pool(GHCLI_Link * l) {
  if (!l->opened || l->removed) {
    return;
  }
  // One of settings that the client has no more takes nothing new once it has served, and
  // goes when it is done. One that was opened for a request still gets to take it.
  const int retired = gcu_atomic_int_load(&l->set->is_replaced) &&
      gnio_pool_place_uses(l->place) > 0;
  const size_t room =
      is_dead(l) || l->conn == NULL || retired ? 0 : ghcli_engine_room(l->engine);
  // Until the handshake is over there is room for the one it was opened for.
  if (!l->writing_early && room != l->room) {
    l->room = room;
    (void)gnio_pool_set_room(l->place, room);
  }
  int served = 0;
  while (l->over > 0) {
    l->over--;
    served = 1;
    (void)gnio_pool_release(l->place);
  }
  // Saying that there is no room does not close it, so it is closed: what it still carries
  // goes on to its end.
  if (served && retired && !is_dead(l) && l->conn != NULL) {
    (void)ghcli_engine_drain(l->engine, ghcli_now_ms()); // a GOAWAY, in HTTP/2
    l->again = 1;
  }
}

static void step(GHCLI_Link * l) {
  if (l->engine == NULL) {
    return;
  }
  if (!is_dead(l)) {
    feed_held(l);
    if (l->held_len == 0 && l->eof != EOF_NONE && !l->eof_told) {
      l->eof_told = 1;
      (void)ghcli_engine_eof(l->engine, ghcli_now_ms(), l->eof == EOF_CLEAN);
    }
  }
  write_output(l);
  if (is_dead(l)) {
    if (l->conn != NULL && !l->closing) {
      size_t left = 0;
      (void)ghcli_engine_output(l->engine, &left);
      if (ghcli_engine_closing(l->engine) == GHCLI_ENGINE_ABORT) {
        close_now(l);
      } else if (left == 0) {
        close_in_order(l);
      }
    }
  } else {
    set_reading(l);
  }
  tell_pool(l);
}

// ---- The timer ----------------------------------------------------------------------------

// Zero when there is something to time and no timer for it.
static int arm(GHCLI_Link * l) {
  uint64_t at = GHCLI_NO_DEADLINE;
  if (l->conn != NULL && l->closing) {
    at = l->close_at;
  } else if (l->engine != NULL) {
    at = ghcli_engine_next_deadline(l->engine);
  }
  if (gcu_loop_op_is_pending(&l->timer)) {
    if (at < l->timer_at) {
      l->timer_at = at; // on_timer() sets it again
      (void)gcu_loop_timer_cancel(l->loop, &l->timer);
    }
    return 1;
  }
  if (at == GHCLI_NO_DEADLINE) {
    return 1;
  }
  const uint64_t now = ghcli_now_ms();
  l->timer_at = at;
  ref(l);
  if (gcu_loop_timer_start(l->loop, &l->timer, at > now ? at - now : 0) !=
      GCU_LOOP_OK) {
    ghcli_link_unref(l);
    return 0;
  }
  return 1;
}

static void on_timer(GCU_Loop_Op * op, void * user) {
  GHCLI_Link * l = user;
  ghcli_link_enter(l);
  if (op->result.status == GCU_LOOP_OK) {
    const uint64_t now = ghcli_now_ms();
    if (l->closing) {
      if (now >= l->close_at) {
        close_now(l);
      }
    } else if (l->engine != NULL) {
      (void)ghcli_engine_tick(l->engine, now);
    }
  }
  ghcli_link_leave(l);
  ghcli_link_unref(l);
}

// ---- The ways in ------------------------------------------------------------------------------

void ghcli_link_enter(GHCLI_Link * l) {
  ref(l);
  l->depth++;
}

void ghcli_link_steps(GHCLI_Link * l) {
  do {
    l->again = 0;
    step(l);
  } while (l->again);
}

static int is_alive(const GHCLI_Link * l) {
  return l->dial != NULL || l->conn != NULL || !is_dead(l);
}

void ghcli_link_settle(GHCLI_Link * l) {
  if (is_alive(l) && !arm(l)) {
    // Nothing would end it in time, so it ends here.
    fail(l, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
    close_now(l);
    ghcli_link_steps(l);
  }
  l->depth = 0;
  if (!is_alive(l)) {
    // Nothing is left of it but the place.
    if (gcu_loop_op_is_pending(&l->timer)) {
      (void)gcu_loop_timer_cancel(l->loop, &l->timer);
    }
    if (!l->removed) {
      l->removed = 1;
      (void)gnio_pool_remove(l->place, GNIO_ERR_IO);
    }
  }
  ghcli_link_unref(l);
}

void ghcli_link_leave(GHCLI_Link * l) {
  if (l->depth > 1) {
    l->depth--;
    l->again = 1;
    ghcli_link_unref(l);
  } else {
    ghcli_link_steps(l);
    ghcli_link_settle(l);
  }
}

// ---- What requests do --------------------------------------------------------------------------

void ghcli_link_decline(GHCLI_Link * l) {
  ref(l);
  l->room -= l->room > 0;
  ghcli_link_done(l);
}

GHCLI_Result ghcli_link_begin(GHCLI_Link * l, GHCLI_EngineStream * stream,
    const GHCLI_EngineHandler * handler, void * user, const GHCLI_EngineRequest * ask) {
  ref(l);
  l->room -= l->room > 0; // The pool counted it as it gave the place.
  return ghcli_engine_begin(l->engine, ghcli_now_ms(), stream, handler, user, ask);
}

void ghcli_link_done(GHCLI_Link * l) {
  l->over++;
  l->again = 1;
  ghcli_link_unref(l); // never the last: this is inside a way in
}

// A second less than the server says, or half of it when it says little: its time began
// when it sent the response and a request takes time to reach it. RFC 9112 section 9.3
// has no such hint; servers send one, and a connection kept past it is one that fails.
void ghcli_link_heard(GHCLI_Link * l, const GHTTP_Headers * fields) {
  uint64_t s = 0;
  if (l->protocol != GHCLI_PROTOCOL_HTTP2 && ghcli_keep_alive_timeout(fields, &s)) {
    const uint64_t most = GHCLI_MS_MAX / 1000;
    const uint64_t ms = (s < most ? s : most) * 1000;
    (void)gnio_pool_limit_idle(l->place, ms > 2000 ? ms - 1000 : ms / 2);
  }
}

// ---- The connection's callbacks ----------------------------------------------------------------

static void take_conn(GHCLI_Link * l, GNIO_Conn * conn) {
  if (l->conn == NULL && !l->conn_over) {
    ref(l);
    l->conn = conn;
  }
}

// The version that the server chose of those it was offered. Zero when it is none that may
// be used: `tls` has refused an answer that was not offered.
static int settle_protocol(GHCLI_Link * l, const GNIO_Conn * conn) {
  if (l->url->scheme != GHCLI_SCHEME_HTTPS) {
    return 1;
  }
  const unsigned char * name = NULL;
  size_t len = 0;
  const int two = gnio_conn_tls_alpn(conn, &name, &len) == GTLS_OK && len == 2 &&
      memcmp(name, "h2", 2) == 0;
  if (!two && l->protocol == GHCLI_PROTOCOL_HTTP2) {
    fail(l, GHCLI_ERR_UNSUPPORTED, GHCLI_CAUSE_PROTOCOL, NULL);
    return 0;
  }
  l->protocol = two ? GHCLI_PROTOCOL_HTTP2 : GHCLI_PROTOCOL_HTTP1;
  return 1;
}

static GHCLI_Result make_engine(GHCLI_Link * l, GHCLI_Protocol protocol) {
  return ghcli_engine_create(protocol == GHCLI_PROTOCOL_HTTP2 ? ghcli_engine_h2_ops()
                                                              : ghcli_engine_h1_ops(),
      NULL, &l->set->limits, &l->set->timeouts, l->client->alloc, ghcli_now_ms(),
      &l->engine);
}

// The handshake of a connection that was in use already is over. What the server did not
// take is sent again, ahead of everything else, when the version is the one it was written
// in (RFC 8446 section 4.2.10); when it is not, the connection is of no use.
static void early_over(GHCLI_Link * l, GNIO_Conn * conn) {
  l->writing_early = 0;
  const GHCLI_Protocol spoke = l->early_protocol;
  GTLS_EarlyStatus status = GTLS_EARLY_NONE;
  (void)gnio_conn_tls_early_status(conn, &status);
  l->protocol = GHCLI_PROTOCOL_ANY;
  if (!settle_protocol(l, conn) || l->protocol != spoke) {
    l->protocol = spoke;
    l->early_lost = 1;
    fail(l, GHCLI_ERR_IO, GHCLI_CAUSE_PROTOCOL, NULL);
    close_now(l);
  } else if (status != GTLS_EARLY_ACCEPTED && l->early_len > 0 &&
      gnio_conn_write(conn, l->early_copy, l->early_len) != GNIO_OK) {
    l->early_lost = 1;
    fail(l, GHCLI_ERR_IO, GHCLI_CAUSE_PROTOCOL, NULL);
    close_now(l);
  }
  drop_early(l);
  l->tls_ms = ghcli_now_ms() - l->dialed_at;
}

static void on_open(GNIO_Conn * conn, void * ctx) {
  GHCLI_Link * l = ctx;
  ghcli_link_enter(l);
  take_conn(l, conn);
  if (l->writing_early) {
    early_over(l, conn);
    ghcli_link_leave(l);
    return;
  }
  if (!settle_protocol(l, conn)) {
    close_now(l);
    ghcli_link_leave(l);
    return;
  }
  const GHCLI_Result made = make_engine(l, l->protocol);
  if (made != GHCLI_OK) {
    fail(l, made,
        made == GHCLI_ERR_OOM ? GHCLI_CAUSE_MEMORY : GHCLI_CAUSE_INTERNAL, NULL);
    close_now(l);
  } else {
    l->opened = 1;
    l->tls_ms =
        l->url->scheme == GHCLI_SCHEME_HTTPS ? ghcli_now_ms() - l->dialed_at : 0;
    l->room = ghcli_engine_room(l->engine);
    (void)gnio_pool_opened(l->place, l->room);
  }
  ghcli_link_leave(l);
}

// Keep what the engine has no room for. The leave pauses reading while there is any, so
// this is at most what `net` hands over at a time, and a second one before that.
static void hold(GHCLI_Link * l, const uint8_t * data, size_t len) {
  const GHCLI_Allocator * a = l->client->alloc;
  uint8_t * all = gcu_allocator_malloc(a, l->held_len + len);
  if (all == NULL) {
    fail(l, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
    return;
  }
  if (l->held_len > 0) {
    memcpy(all, l->held + l->held_at, l->held_len);
  }
  memcpy(all + l->held_len, data, len);
  gcu_allocator_free(a, l->held);
  l->held = all;
  l->held_at = 0;
  l->held_len += len;
}

static void on_data(
    GNIO_Conn * conn, void * ctx, const uint8_t * data, size_t len) {
  (void)conn;
  GHCLI_Link * l = ctx;
  if (is_dead(l)) {
    return;
  }
  ghcli_link_enter(l);
  size_t taken = 0;
  if (l->held_len == 0) {
    (void)ghcli_engine_feed(l->engine, ghcli_now_ms(), data, len, &taken);
  }
  if (!is_dead(l) && taken < len) {
    hold(l, data + taken, len - taken);
  }
  ghcli_link_leave(l);
}

static void on_read_eof(GNIO_Conn * conn, void * ctx) {
  (void)conn;
  GHCLI_Link * l = ctx;
  ghcli_link_enter(l);
  l->eof = EOF_CLEAN;
  ghcli_link_leave(l);
}

static void on_drain(GNIO_Conn * conn, void * ctx) {
  (void)conn;
  GHCLI_Link * l = ctx;
  ghcli_link_enter(l);
  ghcli_link_leave(l);
}

void ghcli_link_renegotiated(GHCLI_Link * l) {
  ghcli_link_enter(l);
  if (l->protocol == GHCLI_PROTOCOL_HTTP2 && l->opened) {
    fail(l, GHCLI_ERR_CORRUPT, GHCLI_CAUSE_PROTOCOL, NULL);
  }
  ghcli_link_leave(l);
}

static void on_tls_renegotiation(GNIO_Conn * conn, void * ctx) {
  (void)conn;
  ghcli_link_renegotiated(ctx);
}

// Those of servers. None is kept with a proxy.
static GHCLI_Sessions * sessions_of(const GHCLI_Link * l) {
  return l->forward || l->set->tls == NULL ? NULL : ghcli_tls_sessions(l->set->tls);
}

// A server may give a session at any time, so one that comes after a response is kept
// too.
static void on_tls_session(GNIO_Conn * conn, void * ctx, GNIO_TlsSession * session) {
  (void)conn;
  GHCLI_Link * l = ctx;
  GHCLI_Sessions * all = sessions_of(l);
  if (all == NULL) {
    gnio_tls_session_release(session);
  } else {
    ghcli_sessions_put(all, l->tls_number, l->url, session);
  }
}

static void fail_for_tls(GHCLI_Link * l, GHCLI_Cause cause) {
  fail(l,
      cause == GHCLI_CAUSE_MEMORY        ? GHCLI_ERR_OOM
          : cause == GHCLI_CAUSE_INTERNAL ? GHCLI_ERR_INTERNAL
          : cause == GHCLI_CAUSE_TLS      ? GHCLI_ERR_IO
          : cause == GHCLI_CAUSE_PROTOCOL ? GHCLI_ERR_CORRUPT
                                          : GHCLI_ERR_REFUSED,
      cause, NULL);
}

// Whatever failed may have been a session's doing, so the next connection has none.
static void fail_tls(GHCLI_Link * l) {
  GHCLI_Sessions * all = sessions_of(l);
  if (all != NULL) {
    ghcli_sessions_forget(all, l->tls_number, l->url);
  }
  fail_for_tls(l, ghcli_tls_cause(l->tls.failure));
}

static void on_conn_end(GNIO_Conn * conn, void * ctx, GNIO_EndReason reason) {
  GHCLI_Link * l = ctx;
  ghcli_link_enter(l);
  const int taken = l->conn != NULL;
  ghcli_tls_report(conn, &l->tls);
  l->conn = NULL;
  l->conn_over = 1;
  if (reason == GNIO_END_OOM) {
    fail(l, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
  } else if (reason == GNIO_END_HANDSHAKE_DEADLINE) {
    fail(l, GHCLI_ERR_IO, GHCLI_CAUSE_TIMEOUT, "handshake_ms");
  } else if (reason == GNIO_END_TLS_FAILED ||
      ((!l->opened || l->writing_early) && !l->closing)) {
    fail_tls(l);
  } else if (l->eof == EOF_NONE) {
    l->eof = EOF_CUT;
  }
  ghcli_link_leave(l);
  // The dial's caller owns it. It is freed when the call into it returns.
  gnio_conn_destroy(conn);
  if (taken) {
    ghcli_link_unref(l);
  }
}

// ---- Dialing --------------------------------------------------------------------------------------

static GNIO_Result start_dial(GHCLI_Link * l);
static void fail_begin(GHCLI_Link * l, GNIO_Result result);

// What an HTTP proxy said that did not open the tunnel. Nonzero when that settles it.
static int hear_proxy(GHCLI_Link * l, GHCLI_Connect * exchange, int whole) {
  GHCLI_ConnectReport * r = ghcli_connect_report(exchange);
  l->proxy.auth = r->auth;
  if (r->status == 0) {
    return 0;
  }
  // It asked who asks and there is an answer, for which this connection was no good. More
  // than two for each proxy are refusals that do not say so.
  const size_t most = 2 * ghcli_proxy_chain_count(ghcli_way_chain(l->way));
  if (r->again && l->dials <= most && ghcli_now_ms() < l->dial_until) {
    // It did not fail: whatever does so next is no longer its doing.
    memset(&l->proxy, 0, sizeof l->proxy);
    memset(&l->report, 0, sizeof l->report);
    const GNIO_Result dialed = start_dial(l);
    if (dialed != GNIO_OK) {
      fail_begin(l, dialed);
    }
    return 1;
  }
  l->proxy.status = r->status;
  l->proxy.content_len = r->content_len;
  l->proxy.content_cut = r->content_cut || !whole;
  l->proxy_fields = r->fields;
  l->proxy_content = r->content;
  r->fields = NULL;
  r->content = NULL;
  fail(l, GHCLI_ERR_REFUSED,
      r->status == 407 ? GHCLI_CAUSE_PROXY_AUTH : GHCLI_CAUSE_PROXY_REFUSED, NULL);
  return 1;
}

// A proxy on the way to where it was to go failed.
static void fail_hop(GHCLI_Link * l, const GNIO_DialReport * report) {
  const GNIO_DialFailure failure = report->failure;
  GHCLI_Cause cause = GHCLI_CAUSE_CONNECT;
  l->proxy.failed = report->hop;
  if (report->hop_state != NULL &&
      hear_proxy(l, report->hop_state,
          failure == GNIO_DIAL_HOP_REFUSED || failure == GNIO_DIAL_HOP_AUTH)) {
    return;
  }
  switch (failure) {
  case GNIO_DIAL_HOP_REFUSED:
    l->proxy.socks_reply = report->hop_reply;
    fail(l, GHCLI_ERR_REFUSED, GHCLI_CAUSE_PROXY_REFUSED, NULL);
    return;
  case GNIO_DIAL_HOP_AUTH:
    fail(l, GHCLI_ERR_REFUSED, GHCLI_CAUSE_PROXY_AUTH, NULL);
    return;
  case GNIO_DIAL_HOP_TLS:
    l->proxy.tls.failure = report->hop_tls_failure;
    l->proxy.tls.alert_sent = report->hop_tls_alert;
    l->proxy.tls.alert_received = report->hop_tls_peer_alert;
    fail_for_tls(l, ghcli_tls_cause(report->hop_tls_failure));
    return;
  case GNIO_DIAL_HOP_FAILED:
    cause = GHCLI_CAUSE_PROTOCOL;
    break;
  case GNIO_DIAL_HOP_DEADLINE:
  case GNIO_DIAL_DEADLINE:
    fail(l, GHCLI_ERR_IO, GHCLI_CAUSE_TIMEOUT, "connect_ms");
    return;
  case GNIO_DIAL_NOT_FOUND:
  case GNIO_DIAL_TRY_AGAIN:
  case GNIO_DIAL_RESOLVER:
    cause = GHCLI_CAUSE_RESOLVE;
    break;
  default:
    break;
  }
  fail(l, cause == GHCLI_CAUSE_PROTOCOL ? GHCLI_ERR_CORRUPT : GHCLI_ERR_IO, cause,
      NULL);
}

// Why a dial failed, in this library's words.
static void fail_dial(
    GHCLI_Link * l, GNIO_Result result, const GNIO_DialReport * report) {
  if (result == GNIO_ERR_OOM) {
    fail(l, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
    return;
  }
  if (report->hop > 0) {
    fail_hop(l, report);
    return;
  }
  switch (report->failure) {
  case GNIO_DIAL_NOT_ALLOWED:
    fail(l, GHCLI_ERR_REFUSED, GHCLI_CAUSE_POLICY, NULL);
    break;
  case GNIO_DIAL_DEADLINE:
    fail(l, GHCLI_ERR_IO, GHCLI_CAUSE_TIMEOUT, "connect_ms");
    break;
  case GNIO_DIAL_NOT_FOUND:
  case GNIO_DIAL_TRY_AGAIN:
  case GNIO_DIAL_RESOLVER:
    fail(l, GHCLI_ERR_IO, GHCLI_CAUSE_RESOLVE, NULL);
    break;
  default:
    fail(l, GHCLI_ERR_IO, GHCLI_CAUSE_CONNECT, NULL);
    break;
  }
}

static void on_dialed(void * user, GNIO_Dial * dial, GNIO_Result result,
    GNIO_Conn * conn, const GNIO_DialReport * report) {
  (void)dial;
  GHCLI_Link * l = user;
  ghcli_link_enter(l);
  l->dial = NULL;
  l->report = *report;
  l->report.hop_state = NULL; // gone after this
  l->dialed_at = ghcli_now_ms();
  if (result == GNIO_OK) {
    l->phase = GHCLI_PHASE_SECURING; // on_open comes after the handshake
    take_conn(l, conn);
    // What may go early needs an engine now, and the pool gives the one that waits.
    if (l->early_protocol != GHCLI_PROTOCOL_ANY && l->conn != NULL && !l->opened &&
        make_engine(l, l->early_protocol) == GHCLI_OK) {
      l->protocol = l->early_protocol;
      l->writing_early = 1;
      l->opened = 1;
      l->room = 1;
      (void)gnio_pool_opened(l->place, l->room);
      // The request is wanted now: after a turn of the loop the server may have
      // answered, and nothing goes early once its answer has been read.
      (void)gnio_pool_serve(l->pool);
    }
  } else {
    fail_dial(l, result, report);
  }
  ghcli_link_leave(l);
  ghcli_link_unref(l);
}

// RFC 6761 section 6.3: `localhost`, and any name under it, is this machine.
int ghcli_link_is_localhost(const GHCLI_Url * u) {
  static const char name[] = "localhost";
  const size_t n = sizeof name - 1;
  size_t len = u->host_len;
  if (u->host_kind != GHCLI_HOST_NAME) {
    return 0;
  }
  if (u->host[len - 1] == '.') {
    len--;
  }
  return len >= n && memcmp(u->host + len - n, name, n) == 0 &&
      (len == n || u->host[len - n - 1] == '.');
}

int ghcli_link_is_here(const GHCLI_Url * u) {
  static const uint8_t loopback[16] = {[15] = 1};
  return (u->host_kind == GHCLI_HOST_IPV4 && u->address[0] == 127) ||
      (u->host_kind == GHCLI_HOST_IPV6 && memcmp(u->address, loopback, 16) == 0) ||
      ghcli_link_is_localhost(u);
}

const char * ghcli_link_host(
    const GHCLI_Url * u, char room[GHCLI_LITERAL_MAX], size_t * out_len) {
  if (u->host_kind != GHCLI_HOST_IPV6 || u->host_len + 2 > GHCLI_LITERAL_MAX) {
    *out_len = u->host_len;
    return u->host;
  }
  room[0] = '[';
  memcpy(room + 1, u->host, u->host_len);
  room[u->host_len + 1] = ']';
  *out_len = u->host_len + 2;
  return room;
}

static GCU_Socket_Result address_of(const GHCLI_Url * u, GCU_Socket_Address * out) {
  return u->host_kind == GHCLI_HOST_IPV6
      ? gcu_socket_address_ipv6(out, u->address, 0, u->port)
      : gcu_socket_address_ipv4(out, u->address, u->port);
}

int ghcli_link_is_allowed(const GHCLI_Url * u, const GNIO_AddressRule * rule) {
  GCU_Socket_Address one;
  if (u->host_kind == GHCLI_HOST_NAME) {
    return !ghcli_link_is_localhost(u) || (rule->allow & GNIO_ADDRESS_LOOPBACK) != 0;
  }
  return address_of(u, &one) == GCU_SOCKET_OK && gnio_address_allowed(rule, &one);
}

void ghcli_link_place(const GHCLI_Link * l, char place[GCU_SOCKET_ADDRESS_STRING_MAX]) {
  place[0] = '\0';
  if (l->way == NULL) {
    (void)gcu_socket_address_format(
        &l->report.peer, place, GCU_SOCKET_ADDRESS_STRING_MAX);
  }
}

void ghcli_link_url_place(
    const GHCLI_Url * u, char place[GCU_SOCKET_ADDRESS_STRING_MAX]) {
  GCU_Socket_Address one;
  place[0] = '\0';
  if (u->host_kind != GHCLI_HOST_NAME && address_of(u, &one) == GCU_SOCKET_OK) {
    (void)gcu_socket_address_format(&one, place, GCU_SOCKET_ADDRESS_STRING_MAX);
  }
}

static GNIO_Result dial_url(GHCLI_Link * l, const GNIO_DialOptions * o) {
  const GHCLI_Url * u = l->url;
  GNIO_Dialer * dialer = l->set->dialer;
  if (o->route != NULL) {
    // The last proxy is told the host as it is written, and nothing is looked up here.
    char room[GHCLI_LITERAL_MAX];
    size_t len = 0;
    const char * host = ghcli_link_host(u, room, &len);
    return gnio_dial_name(dialer, l->loop, host, len, u->port, o, &l->dial);
  }
  if (ghcli_link_is_localhost(u)) {
    static const uint8_t v6[16] = {[15] = 1};
    static const uint8_t v4[4] = {127, 0, 0, 1};
    GCU_Socket_Address both[2];
    if (gcu_socket_address_ipv6(&both[0], v6, 0, u->port) != GCU_SOCKET_OK ||
        gcu_socket_address_ipv4(&both[1], v4, u->port) != GCU_SOCKET_OK) {
      return GNIO_ERR_INTERNAL;
    }
    return gnio_dial_address(dialer, l->loop, both, 2, o, &l->dial);
  }
  if (u->host_kind == GHCLI_HOST_NAME) {
    return gnio_dial_name(dialer, l->loop, u->host, u->host_len, u->port, o, &l->dial);
  }
  GCU_Socket_Address one;
  return address_of(u, &one) == GCU_SOCKET_OK
      ? gnio_dial_address(dialer, l->loop, &one, 1, o, &l->dial)
      : GNIO_ERR_INTERNAL;
}

static const GHCLI_ChainProxy * last_proxy(const GHCLI_Way * way) {
  const GHCLI_ProxyChain * chain = ghcli_way_chain(way);
  return ghcli_proxy_chain_at(chain, ghcli_proxy_chain_count(chain) - 1);
}

const GHCLI_Url * ghcli_link_target(const GHCLI_Route * route) {
  return route->forward ? last_proxy(route->way)->url : route->url;
}

size_t ghcli_link_options(
    const GHCLI_Settings * c, const GHCLI_Route * route, GNIO_DialOptions * o) {
  const GHCLI_Url * u = ghcli_link_target(route);
  size_t number = 0;
  if (route->way != NULL) {
    o->route = route->forward ? ghcli_way_route_to_last(route->way)
                              : ghcli_way_route(route->way);
  }
  if (u->scheme != GHCLI_SCHEME_HTTPS) {
    return number;
  }
  if (route->forward) {
    o->tls = ghcli_way_tls(c, u);
  } else {
    number = ghcli_tls_choose(c->tls, route->anonymous ? NULL : u, route->protocol);
    o->tls = ghcli_tls_endpoint(c->tls, number);
  }
  // Given even where a name is dialed: `localhost` is dialed by its addresses.
  o->tls_host = u->host;
  o->tls_host_len = u->host_len;
  if (u->host_kind == GHCLI_HOST_NAME && u->host_len > 1 &&
      u->host[u->host_len - 1] == '.') {
    o->tls_host_len--; // RFC 6066 section 3: without the root's dot
  }
  return number;
}

static void fail_begin(GHCLI_Link * l, GNIO_Result r) {
  if (r == GNIO_ERR_REFUSED) {
    fail(l, GHCLI_ERR_LIMIT, GHCLI_CAUSE_LIMIT, "max_memory_bytes");
  } else if (r == GNIO_ERR_OOM) {
    fail(l, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
  } else if (r == GNIO_ERR_LIMIT) {
    // As many names are being looked up as the resolver takes.
    fail(l, GHCLI_ERR_LIMIT, GHCLI_CAUSE_RESOLVE, NULL);
  } else {
    fail(l, GHCLI_ERR_INTERNAL, GHCLI_CAUSE_INTERNAL, NULL);
  }
}

// Dial, or dial again in what is left of the time. Inside a way in.
static GNIO_Result start_dial(GHCLI_Link * l) {
  GNIO_DialOptions o;
  memset(&o, 0, sizeof o);
  o.handler.on_open = on_open;
  o.handler.on_data = on_data;
  o.handler.on_read_eof = on_read_eof;
  o.handler.on_drain = on_drain;
  o.handler.on_end = on_conn_end;
  o.handler.on_tls_session = on_tls_session;
  o.handler.on_tls_renegotiation = on_tls_renegotiation;
  o.ctx = l;
  o.on_dialed = on_dialed;
  o.user = l;
  o.address_rule = l->ruled ? &l->rule : NULL;
  const uint64_t now = ghcli_now_ms();
  o.dial_ms = l->dial_until > now ? l->dial_until - now : 1;
  // Its target is `url` already, the last proxy's when that passes requests on.
  const GHCLI_Route route = {.url = l->url,
      .protocol = l->protocol,
      .anonymous = l->anonymous,
      .way = l->way,
      .forward = l->forward};
  l->tls_number = ghcli_link_options(l->set, &route, &o);
  GNIO_TlsSession * session = NULL;
  GHCLI_Sessions * all = sessions_of(l);
  if (o.tls != NULL && all != NULL) {
    session = ghcli_sessions_take(
        all, l->tls_number, l->url, gnio_clock_unix_s(gnio_clock_system()));
  }
  o.session = session;
  // Only for a request that may go early: nothing else would use the offer.
  o.offer_early_data = session != NULL && l->early;
  l->early_protocol = GHCLI_PROTOCOL_ANY;
  GTLS_SessionInfo info;
  if (l->early && session != NULL &&
      gnio_tls_session_info(session, &info) == GNIO_OK && info.max_early_data > 0) {
    const int two = info.alpn_len == 2 && memcmp(info.alpn, "h2", 2) == 0;
    const GHCLI_Protocol spoke = two ? GHCLI_PROTOCOL_HTTP2 : GHCLI_PROTOCOL_HTTP1;
    if (l->protocol == GHCLI_PROTOCOL_ANY || l->protocol == spoke) {
      l->early_protocol = spoke;
      l->early_identified = info.client_authenticated;
    }
  }
  ref(l);
  l->dials++;
  const GNIO_Result dialed = dial_url(l, &o);
  gnio_tls_session_release(session);
  if (dialed != GNIO_OK) {
    ghcli_link_unref(l);
  }
  return dialed;
}

GNIO_Result ghcli_link_open(GHCLI_Settings * set, GCU_Loop * loop,
    GNIO_PoolPlace * place, const GHCLI_Route * route) {
  GHCLI_Client * c = set->client;
  GHCLI_Link * l = gcu_allocator_calloc(c->alloc, 1, sizeof *l);
  if (l == NULL) {
    return GNIO_ERR_OOM;
  }
  (void)gcu_atomic_size_fetch_add(&c->connections, 1);
  l->client = c;
  l->set = ghcli_settings_ref(set);
  l->loop = loop;
  l->place = place;
  l->refs = 1; // the place's
  l->phase = GHCLI_PHASE_CONNECTING;
  l->protocol = route->protocol;
  l->anonymous = route->anonymous;
  l->way = ghcli_way_ref(route->way);
  l->forward = route->forward;
  l->early = route->early;
  if (route->rule != NULL) {
    l->ruled = 1;
    l->rule = *route->rule;
  }
  const uint64_t now = ghcli_now_ms();
  const uint64_t most = set->timeouts.connect_ms;
  l->dial_until = most < GHCLI_NO_DEADLINE - now ? now + most : GHCLI_NO_DEADLINE;
  gcu_loop_op_init(&l->timer, on_timer, l);
  (void)gnio_pool_place_set_data(place, l);
  if (ghcli_url_resolve(ghcli_link_target(route), "", 0, GHCLI_REFERENCE_STRICT, c->alloc,
          &l->url) != GHCLI_OK) {
    fail_begin(l, GNIO_ERR_OOM);
    l->removed = 1;
    return GNIO_ERR_OOM;
  }
  ghcli_link_enter(l);
  const GNIO_Result dialed = start_dial(l);
  if (dialed != GNIO_OK) {
    fail_begin(l, dialed);
    l->removed = 1; // The pool does it.
  }
  ghcli_link_leave(l);
  return dialed;
}

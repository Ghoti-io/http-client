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
 * A request on its connection (request.h).
 *
 * The engine knows the protocol and has no socket; `net`'s connection has the socket and
 * knows no protocol. This file joins one of each for one request. Every way in from the
 * loop or the application is between enter() and leave(). The outermost leave() carries
 * octets both ways until nothing moves (step()), and then sets the one timer or, once
 * the request has ended, takes everything apart. So no engine or connection is freed
 * under a call that is still using it, and no callback of the application's nests in
 * another of the same request but for what it calls itself.
 *
 * **Counts.** The application's handle, the run from start to end, a dial, a connection, a
 * posted call and a timer in flight hold one each, and the last frees the request.
 */

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/request.h>

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/cutil/mutex.h>
#include <ghoti.io/net/conn.h>

#include <string.h>

#include "../engine/engine.h"
#include "../engine/h1.h"
#include "internal.h"

/** How the server's side of the connection ended. */
typedef enum Eof {
  EOF_NONE = 0,
  EOF_CLEAN, ///< With a FIN, and over TLS its close_notify, after everything before.
  EOF_CUT    ///< Any other way.
} Eof;

struct GHCLI_Request {
  GHCLI_Client * client;
  GCU_Atomic_Int refs;
  GCU_Atomic_Int silent; // released, so no callback begins

  GCU_MUTEX_T lock;
  // Under the lock.
  GCU_Loop * loop;
  GCU_Loop_Op post;
  int posted;
  int started;
  int canceled;
  int over; // ended: the loop may be gone, so nothing is posted to it

  // As it was asked for; not changed after create.
  GHCLI_RequestHandler handler;
  void * user;
  GHCLI_Url * url;
  char * text;     // the block that the strings below are in
  GHCLI_EngineRequest ask;
  GNIO_AddressRule rule;
  int ruled;
  GHCLI_Timeouts timeouts;
  const uint8_t * body; // for GHCLI_CONTENT_BYTES
  size_t body_len;
  int streams;          // content comes from the application
  void * extra;
  void (*extra_free)(void * extra);

  // The loop's.
  int begun;
  int ended;
  int torn;
  int depth;
  int again;
  int sending; // in ghcli_request_send(), which looks at `room` instead of being told
  int room;
  int counted; // in the client's connections
  GHCLI_Phase phase;
  uint64_t total_at; // when request_ms has passed; GHCLI_NO_DEADLINE for never
  GNIO_Dial * dial;
  GNIO_DialReport report;
  GNIO_Conn * conn;  // with a count, from when it is open or its handshake begins
  int conn_over;     // it has ended
  size_t endpoint;   // the number of its TLS endpoint
  GHCLI_TlsReport tls;
  int paused;
  Eof eof;
  int eof_told;
  uint8_t * held; // what the engine did not take of an on_data
  size_t held_at;
  size_t held_len;
  GHCLI_Engine * engine;
  GHCLI_EngineStream stream;
  size_t body_at;
  int body_done;
  GHCLI_Result why; // with why_cause: the library's own reason to cancel
  GHCLI_Cause why_cause;
  const char * why_setting;
  GCU_Loop_Op timer;
  uint64_t timer_at;
};

// ---- Names ------------------------------------------------------------------------

const char * ghcli_cause_string(GHCLI_Cause cause) {
  static const char * const names[] = {"none", "policy", "resolve", "connect",
      "tls", "cert-name", "cert-expired", "cert-not-yet-valid", "cert-issuer",
      "cert-revoked", "cert-unchecked", "cert-invalid", "cert-policy", "protocol",
      "cut", "limit", "timeout", "refused", "canceled", "memory", "internal"};
  _Static_assert(sizeof names / sizeof *names == GHCLI_CAUSE_COUNT, "a name each");
  return (unsigned)cause < GHCLI_CAUSE_COUNT ? names[cause] : "unknown";
}

const char * ghcli_phase_string(GHCLI_Phase phase) {
  static const char * const names[] = {
      "starting", "connecting", "securing", "sending", "waiting", "receiving"};
  _Static_assert(sizeof names / sizeof *names == GHCLI_PHASE_COUNT, "a name each");
  return (unsigned)phase < GHCLI_PHASE_COUNT ? names[phase] : "unknown";
}

// ---- Counts -----------------------------------------------------------------------

static void ref(GHCLI_Request * r) {
  (void)gcu_atomic_int_fetch_add(&r->refs, 1);
}

static void unref(GHCLI_Request * r) {
  if (gcu_atomic_int_fetch_sub(&r->refs, 1) != 1) {
    return;
  }
  GHCLI_Client * c = r->client;
  if (r->extra_free != NULL) {
    r->extra_free(r->extra);
  }
  gcu_allocator_free(c->alloc, r->held);
  gcu_allocator_free(c->alloc, r->text);
  ghcli_url_free(r->url);
  (void)GCU_MUTEX_DESTROY(r->lock);
  gcu_allocator_free(c->alloc, r);
  // Last: the client may be destroyed once it is.
  (void)gcu_atomic_size_fetch_sub(&c->request_count, 1);
}

// How many there are with this one.
static uint64_t count_connection(GHCLI_Request * r) {
  r->counted = 1;
  return gcu_atomic_size_fetch_add(&r->client->connections, 1) + 1;
}

static void uncount_connection(GHCLI_Request * r) {
  if (r->counted && r->dial == NULL && r->conn == NULL) {
    r->counted = 0;
    (void)gcu_atomic_size_fetch_sub(&r->client->connections, 1);
  }
}

const GHCLI_Allocator * ghcli_request_allocator(const GHCLI_Request * r) {
  return r->client->alloc;
}

void ghcli_request_attach(
    GHCLI_Request * r, void * extra, void (*free_fn)(void * extra)) {
  r->extra = extra;
  r->extra_free = free_fn;
}

static int heard(const GHCLI_Request * r) {
  return gcu_atomic_int_load(&r->silent) == 0;
}

// ---- The end ----------------------------------------------------------------------

static void finish(GHCLI_Request * r, GHCLI_Result result, GHCLI_Cause cause,
    GHCLI_Processed processed, const char * setting, uint32_t code) {
  if (r->ended) {
    return;
  }
  r->ended = 1;
  (void)GCU_MUTEX_LOCK(r->lock);
  r->over = 1;
  (void)GCU_MUTEX_UNLOCK(r->lock);
  if (r->conn != NULL) {
    ghcli_tls_report(r->conn, &r->tls);
  }
  const GHCLI_End end = {.result = result,
      .cause = cause,
      .phase = r->phase,
      .processed = processed,
      .setting = setting,
      .code = code,
      .dial = r->report,
      .tls = r->tls};
  if (heard(r)) {
    r->handler.on_end(r->user, r, &end);
  }
}

void ghcli_request_fail(GHCLI_Request * r, GHCLI_Result result, GHCLI_Cause cause,
    const char * setting) {
  if (r->ended) {
    return;
  }
  if (r->stream.engine == NULL) {
    finish(r, result, cause, GHCLI_PROCESSED_NO, setting, 0);
    return;
  }
  // The engine says whether the server may have acted on it; tell_end() the rest.
  r->why = result;
  r->why_cause = cause;
  r->why_setting = setting;
  (void)ghcli_engine_cancel(&r->stream, ghcli_now_ms());
}

// ---- What the engine reports ---------------------------------------------------------

static void tell_interim(void * user, const GHCLI_EngineHead * head) {
  GHCLI_Request * r = user;
  if (r->handler.on_interim != NULL && heard(r)) {
    r->handler.on_interim(r->user, r, head);
  }
}

static void tell_head(void * user, const GHCLI_EngineHead * head) {
  GHCLI_Request * r = user;
  r->phase = GHCLI_PHASE_RECEIVING;
  if (r->handler.on_head != NULL && heard(r)) {
    r->handler.on_head(r->user, r, head);
  }
}

static void tell_content(void * user, const uint8_t * data, size_t len) {
  GHCLI_Request * r = user;
  if (r->handler.on_content != NULL && heard(r)) {
    r->handler.on_content(r->user, r, data, len);
  } else {
    (void)ghcli_engine_consume(&r->stream, ghcli_now_ms(), len);
  }
}

static void tell_trailers(void * user, const GHTTP_Headers * trailers) {
  GHCLI_Request * r = user;
  if (r->handler.on_trailers != NULL && heard(r)) {
    r->handler.on_trailers(r->user, r, trailers);
  }
}

static void tell_room(void * user) {
  GHCLI_Request * r = user;
  if (!r->streams) {
    r->again = 1; // step() sends the rest of the body
  } else if (r->sending) {
    r->room = 1;
  } else if (heard(r)) {
    r->handler.on_room(r->user, r);
  }
}

static void tell_end(void * user, const GHCLI_EngineEnd * end) {
  GHCLI_Request * r = user;
  if (end->cause == GHCLI_CAUSE_CANCELED && r->why_cause != GHCLI_CAUSE_NONE) {
    finish(r, r->why, r->why_cause, end->processed, r->why_setting, 0);
  } else {
    finish(r, end->result, end->cause, end->processed, end->setting, end->code);
  }
}

static const GHCLI_EngineHandler HANDLER = {.on_interim = tell_interim,
    .on_head = tell_head,
    .on_content = tell_content,
    .on_trailers = tell_trailers,
    .on_room = tell_room,
    .on_end = tell_end};

// ---- Carrying octets --------------------------------------------------------------------

// The request's content was handed over, or no more of it is wanted.
static void content_over(GHCLI_Request * r) {
  if (r->phase == GHCLI_PHASE_SENDING) {
    r->phase = GHCLI_PHASE_WAITING;
  }
}

static void send_body(GHCLI_Request * r) {
  if (r->body_done || r->streams || r->ended || !r->stream.sending) {
    return;
  }
  size_t taken = 0;
  if (ghcli_engine_send(&r->stream, ghcli_now_ms(), r->body + r->body_at,
          r->body_len - r->body_at, 1, &taken) != GHCLI_OK) {
    return; // It has ended, and said so.
  }
  r->body_at += taken;
  if (r->body_at == r->body_len) {
    r->body_done = 1;
    content_over(r);
  }
}

static void feed_held(GHCLI_Request * r) {
  while (r->held_len > 0 && !r->ended && ghcli_engine_wants_read(r->engine)) {
    size_t taken = 0;
    (void)ghcli_engine_feed(
        r->engine, ghcli_now_ms(), r->held + r->held_at, r->held_len, &taken);
    if (taken == 0) {
      return;
    }
    r->held_at += taken;
    r->held_len -= taken;
  }
}

static void write_output(GHCLI_Request * r) {
  while (!r->ended && r->conn != NULL) {
    size_t len = 0;
    const uint8_t * out = ghcli_engine_output(r->engine, &len);
    const size_t room = gnio_conn_output_room(r->conn);
    if (len == 0 || room == 0) {
      return; // on_drain comes back
    }
    if (len > room) {
      len = room;
    }
    const GNIO_Result w = gnio_conn_write(r->conn, out, len);
    if (w == GNIO_ERR_OOM) {
      ghcli_request_fail(r, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
      return;
    }
    if (w != GNIO_OK) {
      return; // It has ended, and on_end says so.
    }
    (void)ghcli_engine_output_consume(r->engine, ghcli_now_ms(), len);
  }
}

// Reading stops while the engine holds as much as it may, which is what makes the server
// wait.
static void set_reading(GHCLI_Request * r) {
  if (r->ended || r->conn == NULL) {
    return;
  }
  const int want = r->held_len == 0 && ghcli_engine_wants_read(r->engine);
  if (!want && !r->paused) {
    r->paused = 1;
    (void)gnio_conn_pause_read(r->conn);
  } else if (want && r->paused) {
    r->paused = 0;
    (void)gnio_conn_resume_read(r->conn); // may call on_data
  }
}

static void step(GHCLI_Request * r) {
  if (r->engine == NULL || r->ended) {
    return;
  }
  feed_held(r);
  if (!r->ended && r->held_len == 0 && r->eof != EOF_NONE && !r->eof_told) {
    r->eof_told = 1;
    (void)ghcli_engine_eof(r->engine, ghcli_now_ms(), r->eof == EOF_CLEAN);
  }
  if (!r->ended) {
    send_body(r);
    write_output(r);
    set_reading(r);
  }
}

// ---- The timer ----------------------------------------------------------------------------

static void arm(GHCLI_Request * r) {
  // Until there is a connection the whole time is the dial's to keep.
  uint64_t at = r->engine ? ghcli_engine_next_deadline(r->engine) : GHCLI_NO_DEADLINE;
  if (r->conn != NULL && r->total_at < at) {
    at = r->total_at;
  }
  if (gcu_loop_op_is_pending(&r->timer)) {
    if (at < r->timer_at) {
      r->timer_at = at; // on_timer() sets it again
      (void)gcu_loop_timer_cancel(r->loop, &r->timer);
    }
    return;
  }
  if (at == GHCLI_NO_DEADLINE) {
    return;
  }
  const uint64_t now = ghcli_now_ms();
  r->timer_at = at;
  ref(r);
  if (gcu_loop_timer_start(r->loop, &r->timer, at > now ? at - now : 0) !=
      GCU_LOOP_OK) {
    unref(r);
    ghcli_request_fail(r, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
  }
}

// ---- Taking it apart -----------------------------------------------------------------------

static void teardown(GHCLI_Request * r) {
  if (r->torn) {
    return;
  }
  r->torn = 1;
  if (r->dial != NULL) {
    // A connection it has made already ends with it, through on_end.
    GNIO_Dial * dial = r->dial;
    r->dial = NULL;
    (void)gnio_dial_cancel(dial);
    unref(r);
  } else if (r->conn != NULL) {
    (void)gnio_conn_close(r->conn, GNIO_END_LOCAL);
  }
  uncount_connection(r);
  if (gcu_loop_op_is_pending(&r->timer)) {
    (void)gcu_loop_timer_cancel(r->loop, &r->timer);
  }
  if (r->engine != NULL) {
    ghcli_engine_destroy(r->engine);
    r->engine = NULL;
  }
  unref(r); // the run's
}

static void enter(GHCLI_Request * r) {
  ref(r);
  r->depth++;
}

static void steps(GHCLI_Request * r) {
  do {
    r->again = 0;
    step(r);
  } while (r->again && !r->ended);
}

// The outermost way out, with nothing left to move.
static void settle(GHCLI_Request * r) {
  if (!r->ended && r->begun) {
    arm(r);
  }
  r->depth = 0;
  if (r->ended) {
    teardown(r);
  }
}

static void leave(GHCLI_Request * r) {
  if (r->depth > 1) {
    r->depth--;
    r->again = 1;
  } else {
    steps(r);
    settle(r);
  }
  unref(r);
}

static void on_timer(GCU_Loop_Op * op, void * user) {
  GHCLI_Request * r = user;
  enter(r);
  if (!r->ended && op->result.status == GCU_LOOP_OK) {
    const uint64_t now = ghcli_now_ms();
    if (now >= r->total_at) {
      ghcli_request_fail(r, GHCLI_ERR_IO, GHCLI_CAUSE_TIMEOUT, "request_ms");
    } else if (r->engine != NULL) {
      (void)ghcli_engine_tick(r->engine, now);
    }
  }
  leave(r);
  unref(r);
}

// ---- The connection's callbacks ----------------------------------------------------------------

static void take_conn(GHCLI_Request * r, GNIO_Conn * conn) {
  if (r->conn == NULL && !r->conn_over) {
    ref(r);
    r->conn = conn;
  }
}

static void on_open(GNIO_Conn * conn, void * ctx) {
  GHCLI_Request * r = ctx;
  enter(r);
  take_conn(r, conn);
  const uint64_t now = ghcli_now_ms();
  GHCLI_Result made = ghcli_engine_create(ghcli_engine_h1_ops(), NULL,
      &r->client->limits, &r->timeouts, r->client->alloc, now, &r->engine);
  if (made == GHCLI_OK) {
    r->phase = GHCLI_PHASE_SENDING;
    made = ghcli_engine_begin(r->engine, now, &r->stream, &HANDLER, r, &r->ask);
  }
  if (made != GHCLI_OK) {
    ghcli_request_fail(r, made,
        made == GHCLI_ERR_OOM ? GHCLI_CAUSE_MEMORY : GHCLI_CAUSE_INTERNAL, NULL);
  } else if (!r->stream.sending) {
    content_over(r);
  } else if (r->streams) {
    tell_room(r);
  }
  leave(r);
}

// Keep what the engine has no room for. leave() pauses reading while there is any, so
// this is at most what `net` hands over at a time, and a second one before that.
static void hold(GHCLI_Request * r, const uint8_t * data, size_t len) {
  const GHCLI_Allocator * a = r->client->alloc;
  uint8_t * all = gcu_allocator_malloc(a, r->held_len + len);
  if (all == NULL) {
    ghcli_request_fail(r, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
    return;
  }
  if (r->held_len > 0) {
    memcpy(all, r->held + r->held_at, r->held_len);
  }
  memcpy(all + r->held_len, data, len);
  gcu_allocator_free(a, r->held);
  r->held = all;
  r->held_at = 0;
  r->held_len += len;
}

static void on_data(
    GNIO_Conn * conn, void * ctx, const uint8_t * data, size_t len) {
  (void)conn;
  GHCLI_Request * r = ctx;
  if (r->ended || r->engine == NULL) {
    return;
  }
  enter(r);
  size_t taken = 0;
  if (r->held_len == 0) {
    (void)ghcli_engine_feed(r->engine, ghcli_now_ms(), data, len, &taken);
  }
  if (!r->ended && taken < len) {
    hold(r, data + taken, len - taken);
  }
  leave(r);
}

static void on_read_eof(GNIO_Conn * conn, void * ctx) {
  (void)conn;
  GHCLI_Request * r = ctx;
  enter(r);
  r->eof = EOF_CLEAN;
  leave(r);
}

static void on_drain(GNIO_Conn * conn, void * ctx) {
  (void)conn;
  GHCLI_Request * r = ctx;
  enter(r);
  leave(r);
}

// A server may give a session at any time, so one that comes after the response is kept
// too.
static void on_tls_session(GNIO_Conn * conn, void * ctx, GNIO_TlsSession * session) {
  (void)conn;
  GHCLI_Request * r = ctx;
  GHCLI_Sessions * all = ghcli_tls_sessions(r->client->tls);
  if (all == NULL) {
    gnio_tls_session_release(session);
  } else {
    ghcli_sessions_put(all, r->endpoint, r->url, session);
  }
}

// Whatever failed may have been a session's doing, so the next connection has none.
static void fail_tls(GHCLI_Request * r) {
  GHCLI_Sessions * all = ghcli_tls_sessions(r->client->tls);
  if (all != NULL) {
    ghcli_sessions_forget(all, r->endpoint, r->url);
  }
  const GHCLI_Cause cause = ghcli_tls_cause(r->tls.failure);
  ghcli_request_fail(r,
      cause == GHCLI_CAUSE_MEMORY        ? GHCLI_ERR_OOM
          : cause == GHCLI_CAUSE_INTERNAL ? GHCLI_ERR_INTERNAL
          : cause == GHCLI_CAUSE_TLS      ? GHCLI_ERR_IO
                                          : GHCLI_ERR_REFUSED,
      cause, NULL);
}

static void on_conn_end(GNIO_Conn * conn, void * ctx, GNIO_EndReason reason) {
  GHCLI_Request * r = ctx;
  enter(r);
  const int taken = r->conn != NULL;
  ghcli_tls_report(conn, &r->tls);
  r->conn = NULL;
  r->conn_over = 1;
  uncount_connection(r);
  if (!r->ended) {
    if (reason == GNIO_END_OOM) {
      ghcli_request_fail(r, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
    } else if (reason == GNIO_END_HANDSHAKE_DEADLINE) {
      ghcli_request_fail(r, GHCLI_ERR_IO, GHCLI_CAUSE_TIMEOUT, "handshake_ms");
    } else if (reason == GNIO_END_TLS_FAILED || r->engine == NULL) {
      fail_tls(r);
    } else if (r->eof == EOF_NONE) {
      r->eof = EOF_CUT;
    }
  }
  leave(r);
  // The dial's caller owns it. It is freed when the call into it returns.
  gnio_conn_destroy(conn);
  if (taken) {
    unref(r);
  }
}

// ---- Dialing --------------------------------------------------------------------------------------

// Why a dial failed, in this library's words.
static void fail_dial(GHCLI_Request * r, GNIO_Result result, GNIO_DialFailure failure) {
  if (result == GNIO_ERR_OOM) {
    ghcli_request_fail(r, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
    return;
  }
  switch (failure) {
  case GNIO_DIAL_NOT_ALLOWED:
    ghcli_request_fail(r, GHCLI_ERR_REFUSED, GHCLI_CAUSE_POLICY, NULL);
    break;
  case GNIO_DIAL_DEADLINE:
    ghcli_request_fail(r, GHCLI_ERR_IO, GHCLI_CAUSE_TIMEOUT,
        r->timeouts.request_ms < r->timeouts.connect_ms ? "request_ms" : "connect_ms");
    break;
  case GNIO_DIAL_NOT_FOUND:
  case GNIO_DIAL_TRY_AGAIN:
  case GNIO_DIAL_RESOLVER:
    ghcli_request_fail(r, GHCLI_ERR_IO, GHCLI_CAUSE_RESOLVE, NULL);
    break;
  default:
    ghcli_request_fail(r, GHCLI_ERR_IO, GHCLI_CAUSE_CONNECT, NULL);
    break;
  }
}

static void on_dialed(void * user, GNIO_Dial * dial, GNIO_Result result,
    GNIO_Conn * conn, const GNIO_DialReport * report) {
  (void)dial;
  GHCLI_Request * r = user;
  enter(r);
  r->dial = NULL;
  r->report = *report;
  if (result == GNIO_OK && !r->conn_over && r->conn == NULL) {
    r->phase = GHCLI_PHASE_SECURING; // on_open comes after the handshake
    take_conn(r, conn);
  }
  uncount_connection(r);
  if (result != GNIO_OK) {
    fail_dial(r, result, report->failure);
  }
  leave(r);
  unref(r);
}

// RFC 6761 section 6.3: `localhost`, and any name under it, is this machine.
static int is_localhost(const GHCLI_Url * u) {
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

static GNIO_Result dial_url(GHCLI_Request * r, const GNIO_DialOptions * o) {
  const GHCLI_Url * u = r->url;
  GNIO_Dialer * dialer = r->client->dialer;
  if (is_localhost(u)) {
    static const uint8_t v6[16] = {[15] = 1};
    static const uint8_t v4[4] = {127, 0, 0, 1};
    GCU_Socket_Address both[2];
    if (gcu_socket_address_ipv6(&both[0], v6, 0, u->port) != GCU_SOCKET_OK ||
        gcu_socket_address_ipv4(&both[1], v4, u->port) != GCU_SOCKET_OK) {
      return GNIO_ERR_INTERNAL;
    }
    return gnio_dial_address(dialer, r->loop, both, 2, o, &r->dial);
  }
  if (u->host_kind == GHCLI_HOST_NAME) {
    return gnio_dial_name(dialer, r->loop, u->host, u->host_len, u->port, o, &r->dial);
  }
  GCU_Socket_Address one;
  const GCU_Socket_Result made = u->host_kind == GHCLI_HOST_IPV6
      ? gcu_socket_address_ipv6(&one, u->address, 0, u->port)
      : gcu_socket_address_ipv4(&one, u->address, u->port);
  return made == GCU_SOCKET_OK
      ? gnio_dial_address(dialer, r->loop, &one, 1, o, &r->dial)
      : GNIO_ERR_INTERNAL;
}

// The endpoint, the name to check the certificate against, and a session to resume,
// which the caller releases.
static GNIO_TlsSession * secure(GHCLI_Request * r, GNIO_DialOptions * o) {
  const GHCLI_Url * u = r->url;
  GHCLI_Tls * tls = r->client->tls;
  GHCLI_Sessions * all = ghcli_tls_sessions(tls);
  r->endpoint = ghcli_tls_choose(tls, u);
  o->tls = ghcli_tls_endpoint(tls, r->endpoint);
  // Given even where a name is dialed: `localhost` is dialed by its addresses.
  o->tls_host = u->host;
  o->tls_host_len = u->host_len;
  if (u->host_kind == GHCLI_HOST_NAME && u->host_len > 1 &&
      u->host[u->host_len - 1] == '.') {
    o->tls_host_len--; // RFC 6066 section 3: without the root's dot
  }
  o->session = all == NULL ? NULL
                           : ghcli_sessions_take(all, r->endpoint, u,
                                 gnio_clock_unix_s(gnio_clock_system()));
  return o->session;
}

static void begin(GHCLI_Request * r) {
  GHCLI_Client * c = r->client;
  r->begun = 1;
  const uint64_t total = r->timeouts.request_ms;
  const uint64_t now = ghcli_now_ms();
  r->total_at = total >= GHCLI_NO_DEADLINE - now ? GHCLI_NO_DEADLINE : now + total;
  if (c->allow != NULL && !c->allow(c->allow_user, r->url)) {
    ghcli_request_fail(r, GHCLI_ERR_REFUSED, GHCLI_CAUSE_POLICY, NULL);
    return;
  }
  if (count_connection(r) > c->limits.max_connections) {
    ghcli_request_fail(r, GHCLI_ERR_LIMIT, GHCLI_CAUSE_LIMIT, "max_connections");
    return;
  }
  r->phase = GHCLI_PHASE_CONNECTING;
  GNIO_DialOptions o;
  memset(&o, 0, sizeof o);
  o.handler.on_open = on_open;
  o.handler.on_data = on_data;
  o.handler.on_read_eof = on_read_eof;
  o.handler.on_drain = on_drain;
  o.handler.on_end = on_conn_end;
  o.handler.on_tls_session = on_tls_session;
  o.ctx = r;
  o.on_dialed = on_dialed;
  o.user = r;
  o.address_rule = r->ruled ? &r->rule : NULL;
  o.dial_ms = total < r->timeouts.connect_ms ? total : r->timeouts.connect_ms;
  GNIO_TlsSession * session =
      r->url->scheme == GHCLI_SCHEME_HTTPS ? secure(r, &o) : NULL;
  ref(r);
  const GNIO_Result dialed = dial_url(r, &o);
  gnio_tls_session_release(session);
  if (dialed == GNIO_OK) {
    return;
  }
  unref(r);
  if (dialed == GNIO_ERR_REFUSED) {
    ghcli_request_fail(
        r, GHCLI_ERR_LIMIT, GHCLI_CAUSE_LIMIT, "max_memory_bytes");
  } else if (dialed == GNIO_ERR_OOM) {
    ghcli_request_fail(r, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
  } else if (dialed == GNIO_ERR_LIMIT) {
    // As many names are being looked up as the resolver takes.
    ghcli_request_fail(r, GHCLI_ERR_LIMIT, GHCLI_CAUSE_RESOLVE, NULL);
  } else {
    ghcli_request_fail(r, GHCLI_ERR_INTERNAL, GHCLI_CAUSE_INTERNAL, NULL);
  }
}

// ---- Between threads ---------------------------------------------------------------------------------

static void on_post(GCU_Loop_Op * op, void * user) {
  GHCLI_Request * r = user;
  (void)GCU_MUTEX_LOCK(r->lock);
  r->posted = 0;
  const int canceled = r->canceled || op->result.status != GCU_LOOP_OK;
  (void)GCU_MUTEX_UNLOCK(r->lock);
  enter(r);
  if (canceled) {
    ghcli_request_fail(r, GHCLI_ERR_IO, GHCLI_CAUSE_CANCELED, NULL);
  } else if (!r->begun && !r->ended) {
    begin(r);
  }
  leave(r);
  unref(r);
}

// With the lock held, and the request started. One post stands for all that was asked.
static GHCLI_Result post(GHCLI_Request * r) {
  if (r->posted || r->over) {
    return GHCLI_OK;
  }
  ref(r);
  r->posted = 1;
  const GCU_Loop_Result p = gcu_loop_post(r->loop, &r->post);
  if (p == GCU_LOOP_OK) {
    return GHCLI_OK;
  }
  r->posted = 0;
  (void)gcu_atomic_int_fetch_sub(&r->refs, 1); // never the last: the caller has one
  return p == GCU_LOOP_ERR_OS ? GHCLI_ERR_IO : GHCLI_ERR_INVALID;
}

GHCLI_Result ghcli_request_start(GHCLI_Request * r, GCU_Loop * loop) {
  if (r == NULL || loop == NULL) {
    return GHCLI_ERR_INVALID;
  }
  GHCLI_Result result = GHCLI_ERR_INVALID;
  (void)GCU_MUTEX_LOCK(r->lock);
  if (!r->started) {
    r->loop = loop;
    r->started = 1;
    ref(r); // the run's
    result = post(r);
    if (result != GHCLI_OK) {
      r->started = 0;
      (void)gcu_atomic_int_fetch_sub(&r->refs, 1);
    }
  }
  (void)GCU_MUTEX_UNLOCK(r->lock);
  return result;
}

GHCLI_Result ghcli_request_cancel(GHCLI_Request * r) {
  if (r == NULL) {
    return GHCLI_ERR_INVALID;
  }
  GHCLI_Result result = GHCLI_ERR_INVALID;
  (void)GCU_MUTEX_LOCK(r->lock);
  if (r->started) {
    r->canceled = 1;
    result = post(r);
  }
  (void)GCU_MUTEX_UNLOCK(r->lock);
  return result;
}

void ghcli_request_release(GHCLI_Request * r) {
  if (r == NULL) {
    return;
  }
  gcu_atomic_int_store(&r->silent, 1);
  (void)ghcli_request_cancel(r);
  unref(r);
}

// ---- What the application sends -------------------------------------------------------------------------

GHCLI_Result ghcli_request_send(GHCLI_Request * r, const void * data, size_t len,
    int end, size_t * out_taken) {
  if (r == NULL || out_taken == NULL || !r->streams || r->ended ||
      r->stream.engine == NULL) {
    return GHCLI_ERR_INVALID;
  }
  *out_taken = 0;
  enter(r);
  if (r->depth > 1) {
    // Inside a callback: octets move when that returns, and so does `on_room`.
    const GHCLI_Result nested =
        ghcli_engine_send(&r->stream, ghcli_now_ms(), data, len, end, out_taken);
    if (nested == GHCLI_OK && end && *out_taken == len) {
      content_over(r);
    }
    leave(r);
    return nested;
  }
  // Were `on_room` called from in here, a caller would hear that there is room before
  // it hears that there was not, and wait for good.
  const uint8_t * at = data;
  size_t left = len;
  GHCLI_Result result;
  r->sending = 1;
  do {
    r->room = 0;
    size_t taken = 0;
    result = ghcli_engine_send(&r->stream, ghcli_now_ms(), at, left, end, &taken);
    if (taken > 0) {
      at += taken;
      left -= taken;
    }
    if (result == GHCLI_OK && end && left == 0) {
      content_over(r);
    }
    steps(r);
  } while (result == GHCLI_OK && left > 0 && r->room && !r->ended &&
      r->stream.sending);
  r->sending = 0;
  settle(r);
  unref(r);
  *out_taken = len - left;
  return result;
}

GHCLI_Result ghcli_request_send_trailers(
    GHCLI_Request * r, const GHCLI_Field * fields, size_t field_count) {
  if (r == NULL || !r->streams || r->ended || r->stream.engine == NULL) {
    return GHCLI_ERR_INVALID;
  }
  enter(r);
  const GHCLI_Result result =
      ghcli_engine_send_trailers(&r->stream, ghcli_now_ms(), fields, field_count);
  if (result == GHCLI_OK) {
    content_over(r);
  }
  leave(r);
  return result;
}

GHCLI_Result ghcli_request_consume(GHCLI_Request * r, size_t len) {
  if (r == NULL) {
    return GHCLI_ERR_INVALID;
  }
  if (r->ended) {
    return GHCLI_OK;
  }
  if (r->stream.engine == NULL) {
    return len == 0 ? GHCLI_OK : GHCLI_ERR_INVALID;
  }
  enter(r);
  const GHCLI_Result result = ghcli_engine_consume(&r->stream, ghcli_now_ms(), len);
  leave(r);
  return result;
}

// ---- Making one --------------------------------------------------------------------------------------------

// Copies of what the options point at, in one block: two passes over the same code, the
// first of which only counts.
typedef struct Block {
  char * base; // NULL while counting
  size_t at;
  int over;    // more than a size_t counts
} Block;

static const char * put(Block * b, const void * data, size_t len) {
  if (len > SIZE_MAX - b->at) {
    b->over = 1;
    return NULL;
  }
  char * to = b->base ? b->base + b->at : NULL;
  if (to != NULL && len > 0) {
    memcpy(to, data, len);
  }
  b->at += len;
  return to;
}

static int is_user_agent(const GHCLI_Field * f) {
  static const char name[] = "user-agent";
  if (f->name == NULL || f->name_len != sizeof name - 1) {
    return 0;
  }
  for (size_t i = 0; i < f->name_len; i++) {
    const char c = f->name[i];
    if ((c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c) != name[i]) {
      return 0;
    }
  }
  return 1;
}

static void fill(GHCLI_Request * r, const GHCLI_RequestOptions * o, Block * b) {
  const GHCLI_Client * c = r->client;
  GHCLI_EngineRequest * q = &r->ask;
  // The fields come first, where the block is aligned for them.
  size_t count = o->field_count;
  int own = c->user_agent[0] != '\0';
  for (size_t i = 0; i < o->field_count; i++) {
    own = own && !is_user_agent(&o->fields[i]);
  }
  count += own ? 1 : 0;
  GHCLI_EngineField * fields = (GHCLI_EngineField *)(void *)b->base;
  b->at += count * sizeof *fields;
  for (size_t i = 0; i < o->field_count; i++) {
    const GHCLI_Field * f = &o->fields[i];
    const char * name = put(b, f->name, f->name_len);
    const char * value = put(b, f->value, f->value_len);
    if (fields != NULL) {
      fields[i] = (GHCLI_EngineField){
          name, f->name_len, value, f->value_len, f->sensitive};
    }
  }
  if (own && fields != NULL) {
    fields[count - 1] = (GHCLI_EngineField){
        "User-Agent", 10, c->user_agent, strlen(c->user_agent), 0};
  }
  q->fields = count ? fields : NULL;
  q->field_count = count;
  const char * method = o->method ? o->method : "GET";
  q->method_len = strlen(method);
  q->method = put(b, method, q->method_len);
  q->scheme = r->url->scheme == GHCLI_SCHEME_HTTPS ? "https" : "http";
  size_t host = 0;
  (void)ghcli_url_write_host(r->url, NULL, 0, &host);
  char * authority = (char *)(uintptr_t)put(b, "", 0);
  if (authority != NULL) {
    (void)ghcli_url_write_host(r->url, authority, host + 1, NULL);
  }
  b->at += host + 1;
  q->authority = authority;
  q->authority_len = host;
  q->target = put(b, r->url->path, r->url->path_len);
  q->target_len = r->url->path_len;
  if (r->url->query != NULL) {
    (void)put(b, "?", 1);
    (void)put(b, r->url->query, r->url->query_len);
    q->target_len += 1 + r->url->query_len;
  }
  if (o->content_kind == GHCLI_CONTENT_BYTES) {
    r->body_len = (size_t)o->content_length;
    r->body = (const uint8_t *)put(b, o->content, r->body_len);
  }
}

static int options_are_whole(const GHCLI_RequestOptions * o) {
  if (o == NULL || o->url == NULL || o->handler.on_end == NULL ||
      (o->fields == NULL && o->field_count != 0) ||
      o->field_count >= SIZE_MAX / sizeof(GHCLI_EngineField) / 2) {
    return 0;
  }
  for (size_t i = 0; i < o->field_count; i++) {
    const GHCLI_Field * f = &o->fields[i];
    if (f->name == NULL || (f->value == NULL && f->value_len != 0)) {
      return 0;
    }
  }
  switch (o->content_kind) {
  case GHCLI_CONTENT_NONE:
    return 1;
  case GHCLI_CONTENT_BYTES:
    return (o->content != NULL || o->content_length == 0) &&
        o->content_length <= SIZE_MAX;
  case GHCLI_CONTENT_LENGTH:
  case GHCLI_CONTENT_STREAMED:
    return o->handler.on_room != NULL;
  }
  return 0;
}

static GHCLI_Result prepare(GHCLI_Request * r, const GHCLI_RequestOptions * o) {
  GHCLI_Client * c = r->client;
  // The same place without its fragment (RFC 3986 section 5.2.2).
  GHCLI_Result result = ghcli_url_resolve(
      o->url, "", 0, GHCLI_REFERENCE_STRICT, c->alloc, &r->url);
  if (result != GHCLI_OK) {
    return result;
  }
  Block b = {NULL, 0, 0};
  fill(r, o, &b);
  if (b.over) {
    return GHCLI_ERR_OOM;
  }
  r->text = gcu_allocator_malloc(c->alloc, b.at);
  if (r->text == NULL) {
    return GHCLI_ERR_OOM;
  }
  b = (Block){r->text, 0, 0};
  fill(r, o, &b);
  GHCLI_EngineRequest * q = &r->ask;
  q->expect_continue = o->expect_continue != 0;
  q->content_length = o->content_length;
  q->content = o->content_kind == GHCLI_CONTENT_NONE ? GHCLI_ENGINE_CONTENT_NONE
      : o->content_kind == GHCLI_CONTENT_STREAMED    ? GHCLI_ENGINE_CONTENT_STREAMED
                                                     : GHCLI_ENGINE_CONTENT_LENGTH;
  r->streams = o->content_kind == GHCLI_CONTENT_LENGTH ||
      o->content_kind == GHCLI_CONTENT_STREAMED;
  // A tunnel is not an exchange, and HTTP/1.1's engine refuses it too.
  const int tunnel = q->method_len == 7 && memcmp(q->method, "CONNECT", 7) == 0;
  return tunnel || !ghcli_engine_request_is_good(q) ? GHCLI_ERR_INVALID : GHCLI_OK;
}

GHCLI_Result ghcli_request_create(GHCLI_Client * client,
    const GHCLI_RequestOptions * options, GHCLI_Request ** out_request) {
  if (client == NULL || out_request == NULL || !options_are_whole(options)) {
    return GHCLI_ERR_INVALID;
  }
  if (options->url->scheme != GHCLI_SCHEME_HTTP && client->tls == NULL) {
    return GHCLI_ERR_UNSUPPORTED;
  }
  GHCLI_Timeouts timeouts = client->timeouts;
  if (options->request_ms != 0) {
    timeouts.request_ms = options->request_ms;
  }
  if (ghcli_timeouts_validate(&timeouts, NULL) != GHCLI_OK) {
    return GHCLI_ERR_INVALID;
  }
  GHCLI_Request * r = gcu_allocator_calloc(client->alloc, 1, sizeof *r);
  if (r == NULL) {
    return GHCLI_ERR_OOM;
  }
  if (GCU_MUTEX_CREATE(r->lock) != 0) {
    gcu_allocator_free(client->alloc, r);
    return GHCLI_ERR_OOM;
  }
  (void)gcu_atomic_size_fetch_add(&client->request_count, 1);
  r->client = client;
  gcu_atomic_int_init(&r->refs, 1);
  gcu_atomic_int_init(&r->silent, 0);
  r->handler = options->handler;
  r->user = options->user;
  r->timeouts = timeouts;
  r->total_at = GHCLI_NO_DEADLINE;
  r->ruled = client->ruled || options->address_rule != NULL;
  r->rule.allow = client->ruled ? client->rule.allow : GNIO_ADDRESS_ALL;
  if (options->address_rule != NULL) {
    r->rule.allow &= options->address_rule->allow;
  }
  gcu_loop_op_init(&r->post, on_post, r);
  gcu_loop_op_init(&r->timer, on_timer, r);
  const GHCLI_Result result = prepare(r, options);
  if (result != GHCLI_OK) {
    unref(r);
    return result;
  }
  *out_request = r;
  return GHCLI_OK;
}

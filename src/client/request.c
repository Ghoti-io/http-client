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
 * A request (request.h), which has a connection (link.h) for each time it is sent.
 *
 * It waits for one in the pool of its loop, is told that it has one, and begins on it.
 * When that attempt has ended it is over, or it waits again: retry.c decides. Every way
 * in from the loop or the application is between enter() and leave(), and what touches
 * the connection between ghcli_link_enter() and ghcli_link_leave() inside of that. The
 * outermost leave() sets the one timer or, once the request has ended, takes it apart.
 * No callback of the application's nests in another of the same request but for what it
 * calls itself.
 *
 * **Counts.** The application's handle, the run from start to end, a posted call, a
 * timer in flight and each way in hold one each, and the last frees the request.
 */

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/request.h>

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/cutil/mutex.h>
#include <ghoti.io/http/h2frame.h>
#include <ghoti.io/net/pool.h>
#include <ghoti.io/security/random.h>

#include <string.h>

#include "../engine/engine.h"
#include "../engine/h2.h"
#include "internal.h"
#include "link.h"
#include "retry.h"

struct GHCLI_Request {
  GHCLI_Route route; // first, as ghcli_lane_acquire() has it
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
  uint64_t request_ms;
  const uint8_t * body; // for GHCLI_CONTENT_BYTES
  size_t body_len;
  int streams;          // content comes from the application
  int idempotent;
  int once;
  GHCLI_Protocol protocol;
  void * extra;
  void (*extra_free)(void * extra);

  // The loop's.
  int begun;
  int ended;
  int torn;
  int depth;
  int sending; // in ghcli_request_send(), which looks at `room` instead of being told
  int room;
  GHCLI_Phase phase; // while it has a connection; see phase_now()
  uint64_t total_at; // when request_ms has passed; GHCLI_NO_DEADLINE for never
  uint64_t retry_at; // when it is sent again; GHCLI_NO_DEADLINE when no delay runs
  GNIO_PoolWait * wait;
  GHCLI_Link * link; // from the begin of an attempt to its end
  GHCLI_EngineStream stream;
  size_t body_at;
  GHCLI_Result why; // with why_cause: the library's own reason to cancel
  GHCLI_Cause why_cause;
  const char * why_setting;
  GCU_Loop_Op timer;
  uint64_t timer_at;
  int resetting; // it was canceled to be set to an earlier time

  // Of all its attempts.
  GHCLI_RetrySoFar so_far;
  GHCLI_RetryHow plan; // the attempt under way is given up for this
  uint64_t delay_ms;
  uint32_t attempts;
  uint32_t rewinds;
  int reused;    // the last one's connection had been used
  int sent;      // the application gave content that was taken
  GHCLI_Processed worst;
  GNIO_DialReport report;
  GHCLI_TlsReport tls;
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
      "starting", "queued", "connecting", "securing", "sending", "waiting", "receiving"};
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
  gcu_allocator_free(c->alloc, r->text);
  ghcli_url_free(r->url);
  (void)GCU_MUTEX_DESTROY(r->lock);
  gcu_allocator_free(c->alloc, r);
  // Last: the client may be destroyed once it is.
  (void)gcu_atomic_size_fetch_sub(&c->request_count, 1);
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

static void enter(GHCLI_Request * r) {
  ref(r);
  r->depth++;
}

static void leave(GHCLI_Request * r);

// ---- The end ----------------------------------------------------------------------

// The connection that is being opened for it, if one is.
static const GHCLI_Link * coming(const GHCLI_Request * r) {
  const GNIO_PoolPlace * place = gnio_pool_wait_place(r->wait);
  return place == NULL ? NULL : gnio_pool_place_data(place);
}

static GHCLI_Phase phase_now(const GHCLI_Request * r) {
  if (r->wait == NULL) {
    return r->phase;
  }
  const GHCLI_Link * l = coming(r);
  return l == NULL ? GHCLI_PHASE_QUEUED : l->phase;
}

// What is known of a connection.
static void note(GHCLI_Request * r, const GHCLI_Link * l) {
  if (l != NULL) {
    r->report = l->report;
    r->tls = l->tls;
    if (l->conn != NULL) {
      ghcli_tls_report(l->conn, &r->tls);
    }
  }
}

static void finish(GHCLI_Request * r, GHCLI_Result result, GHCLI_Cause cause,
    GHCLI_Processed processed, const char * setting, uint32_t code) {
  if (r->ended) {
    return;
  }
  r->ended = 1;
  (void)GCU_MUTEX_LOCK(r->lock);
  r->over = 1;
  (void)GCU_MUTEX_UNLOCK(r->lock);
  const GHCLI_Phase phase = phase_now(r);
  if (r->wait != NULL) {
    note(r, coming(r));
    (void)gnio_pool_cancel(r->wait);
    r->wait = NULL;
  }
  const GHCLI_End end = {.result = result,
      .cause = cause,
      .phase = phase,
      .processed = processed > r->worst ? processed : r->worst,
      .setting = setting,
      .code = code,
      .attempts = r->attempts,
      .reused = r->reused,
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
  GHCLI_Link * l = r->link;
  ghcli_link_enter(l);
  (void)ghcli_engine_cancel(&r->stream, ghcli_now_ms());
  ghcli_link_leave(l);
}

// ---- Sending it again ---------------------------------------------------------------

// How long the policy has it wait; zero when that is too long, or too often.
static int set_delay(GHCLI_Request * r, const GHTTP_Headers * fields) {
  GHCLI_Client * c = r->client;
  const GHCLI_RetryPolicy * p = &c->retry;
  uint64_t random = 0;
  if (gsec_random_bytes(&random, sizeof random, NULL) != GSEC_OK) {
    random = UINT64_MAX; // the bound, or near it: late rather than all at once
  }
  uint64_t ms = ghcli_retry_delay(p, r->so_far.by_policy, random);
  if (p->honor_retry_after) {
    const uint64_t after =
        ghcli_retry_after(fields, gnio_clock_unix_s(gnio_clock_system()));
    if (after > p->longest_delay_ms) {
      return 0;
    }
    ms += after;
    ms = ms < p->longest_delay_ms ? ms : p->longest_delay_ms;
  }
  const uint64_t now = ghcli_now_ms();
  if (now >= r->total_at || r->total_at - now <= ms) {
    return 0; // request_ms would end it first
  }
  r->delay_ms = ms;
  (void)GCU_MUTEX_LOCK(c->lock);
  const int may = ghcli_budget_retry(&c->retries, now);
  (void)GCU_MUTEX_UNLOCK(c->lock);
  return may;
}

// Whether to send it again after what @p f says, and how. The application's content is
// back at its start after a yes.
static GHCLI_RetryHow decide(
    GHCLI_Request * r, GHCLI_RetryFacts f, const GHTTP_Headers * fields) {
  if (r->once || r->why_cause != GHCLI_CAUSE_NONE || !heard(r)) {
    return GHCLI_RETRY_STOP;
  }
  f.reused = r->reused;
  f.expected = r->ask.expect_continue;
  f.idempotent = r->idempotent;
  f.repeatable = !r->sent || r->handler.on_rewind != NULL;
  f.policy = &r->client->retry;
  const GHCLI_RetryHow how = ghcli_retry_decide(&f, &r->so_far);
  if (how == GHCLI_RETRY_STOP || (how == GHCLI_RETRY_LATER && !set_delay(r, fields))) {
    return GHCLI_RETRY_STOP;
  }
  if (r->sent) {
    if (!r->handler.on_rewind(r->user, r)) {
      return GHCLI_RETRY_STOP;
    }
    r->sent = 0;
    r->rewinds++;
  }
  return how;
}

static void on_ready(void * user, GNIO_PoolWait * wait, GNIO_PoolOutcome outcome,
    GNIO_PoolPlace * place, GNIO_Result result);

// Wait for a connection.
static void attempt(GHCLI_Request * r, GNIO_PoolUse use) {
  r->retry_at = GHCLI_NO_DEADLINE;
  r->route.protocol = r->protocol != GHCLI_PROTOCOL_ANY ? r->protocol
      : r->url->scheme != GHCLI_SCHEME_HTTPS || ghcli_origins_is_old(r->client, r->url)
      ? GHCLI_PROTOCOL_HTTP1
      : GHCLI_PROTOCOL_ANY;
  switch (ghcli_lane_acquire(
      r->client, r->loop, &r->route, use, on_ready, r, &r->wait)) {
  case GNIO_OK:
    break;
  case GNIO_ERR_LIMIT:
    ghcli_request_fail(r, GHCLI_ERR_LIMIT, GHCLI_CAUSE_LIMIT, "max_waiting");
    break;
  case GNIO_ERR_OOM:
    ghcli_request_fail(r, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
    break;
  case GNIO_ERR_REFUSED: // The loop's connections are being let go.
    ghcli_request_fail(r, GHCLI_ERR_IO, GHCLI_CAUSE_CANCELED, NULL);
    break;
  default:
    ghcli_request_fail(r, GHCLI_ERR_INTERNAL, GHCLI_CAUSE_INTERNAL, NULL);
    break;
  }
}

static void again(GHCLI_Request * r, GHCLI_RetryHow how) {
  r->plan = GHCLI_RETRY_STOP;
  r->phase = GHCLI_PHASE_QUEUED;
  r->body_at = 0;
  memset(&r->report, 0, sizeof r->report);
  memset(&r->tls, 0, sizeof r->tls);
  if (how == GHCLI_RETRY_LATER) {
    r->retry_at = ghcli_now_ms() + r->delay_ms;
    return;
  }
  if (how == GHCLI_RETRY_PLAIN) {
    r->ask.expect_continue = 0;
  }
  attempt(r, how == GHCLI_RETRY_NEW ? GNIO_POOL_NEW : GNIO_POOL_ANY);
}

// ---- What the engine reports ---------------------------------------------------------

static void tell_interim(void * user, const GHCLI_EngineHead * head) {
  GHCLI_Request * r = user;
  enter(r);
  if (r->handler.on_interim != NULL && heard(r)) {
    r->handler.on_interim(r->user, r, head);
  }
  leave(r);
}

static void tell_head(void * user, const GHCLI_EngineHead * head) {
  GHCLI_Request * r = user;
  enter(r);
  r->phase = GHCLI_PHASE_RECEIVING;
  ghcli_link_heard(r->link, head->fields);
  const GHCLI_RetryHow how =
      decide(r, (GHCLI_RetryFacts){.status = head->status}, head->fields);
  if (how != GHCLI_RETRY_STOP) {
    // A server that does not serve this origin, or refuses `Expect`, did nothing.
    if (head->status != 421 && head->status != 417) {
      r->worst = GHCLI_PROCESSED_YES;
    }
    // The engine reads what is left of the response if that is short, and the
    // connection is kept.
    r->plan = how;
    (void)ghcli_engine_cancel(&r->stream, ghcli_now_ms());
  } else if (r->handler.on_head != NULL && heard(r)) {
    r->handler.on_head(r->user, r, head);
  }
  leave(r);
}

static void tell_content(void * user, const uint8_t * data, size_t len) {
  GHCLI_Request * r = user;
  enter(r);
  if (r->handler.on_content != NULL && heard(r)) {
    r->handler.on_content(r->user, r, data, len);
  } else {
    (void)ghcli_engine_consume(&r->stream, ghcli_now_ms(), len);
  }
  leave(r);
}

static void tell_trailers(void * user, const GHTTP_Headers * trailers) {
  GHCLI_Request * r = user;
  enter(r);
  if (r->handler.on_trailers != NULL && heard(r)) {
    r->handler.on_trailers(r->user, r, trailers);
  }
  leave(r);
}

// The request's content was handed over, or no more of it is wanted.
static void content_over(GHCLI_Request * r) {
  if (r->phase == GHCLI_PHASE_SENDING) {
    r->phase = GHCLI_PHASE_WAITING;
  }
}

static void send_body(GHCLI_Request * r) {
  size_t taken = 0;
  if (ghcli_engine_send(&r->stream, ghcli_now_ms(), r->body + r->body_at,
          r->body_len - r->body_at, 1, &taken) != GHCLI_OK ||
      r->stream.engine == NULL) {
    return; // It has ended, and said so.
  }
  r->body_at += taken;
  if (r->body_at == r->body_len) {
    content_over(r);
  }
}

static void tell_room(void * user) {
  GHCLI_Request * r = user;
  enter(r);
  if (!r->streams) {
    send_body(r);
  } else if (r->sending) {
    r->room = 1;
  } else if (heard(r)) {
    r->handler.on_room(r->user, r);
  }
  leave(r);
}

static void tell_end(void * user, const GHCLI_EngineEnd * end) {
  GHCLI_Request * r = user;
  enter(r);
  GHCLI_Link * l = r->link;
  note(r, l);
  r->link = NULL;
  ghcli_link_done(l);
  if (end->cause == GHCLI_CAUSE_CANCELED && r->why_cause != GHCLI_CAUSE_NONE) {
    finish(r, r->why, r->why_cause, end->processed, r->why_setting, 0);
  } else if (r->plan != GHCLI_RETRY_STOP) {
    again(r, r->plan);
  } else {
    const int old = end->code == GHTTP_H2_HTTP_1_1_REQUIRED;
    if (old && r->protocol == GHCLI_PROTOCOL_ANY) {
      ghcli_origins_note_old(r->client, r->url);
    }
    const GHCLI_RetryHow how =
        end->result == GHCLI_OK || (old && r->protocol != GHCLI_PROTOCOL_ANY)
        ? GHCLI_RETRY_STOP
        : decide(r,
              (GHCLI_RetryFacts){.cause = end->cause, .processed = end->processed},
              NULL);
    if (how == GHCLI_RETRY_STOP) {
      finish(r, end->result, end->cause, end->processed, end->setting, end->code);
    } else {
      r->worst = end->processed > r->worst ? end->processed : r->worst;
      again(r, how);
    }
  }
  leave(r);
}

static const GHCLI_EngineHandler HANDLER = {.on_interim = tell_interim,
    .on_head = tell_head,
    .on_content = tell_content,
    .on_trailers = tell_trailers,
    .on_room = tell_room,
    .on_end = tell_end};

// ---- Its connection ---------------------------------------------------------------------

static void start_on(GHCLI_Request * r, GHCLI_Link * l) {
  ghcli_link_enter(l);
  r->link = l;
  r->reused = gnio_pool_place_uses(l->place) > 1;
  r->phase = GHCLI_PHASE_SENDING;
  const GHCLI_Result begun = ghcli_link_begin(l, &r->stream, &HANDLER, r, &r->ask);
  if (begun != GHCLI_OK) {
    note(r, l);
    r->link = NULL;
    ghcli_link_done(l);
    // Content of unknown length cannot be sent to a server of HTTP/1.0, nor a head to one
    // of HTTP/2 that has said it is too large.
    ghcli_request_fail(r, begun,
        begun == GHCLI_ERR_OOM ? GHCLI_CAUSE_MEMORY
            : begun == GHCLI_ERR_UNSUPPORTED ? GHCLI_CAUSE_PROTOCOL
            : begun == GHCLI_ERR_LIMIT       ? GHCLI_CAUSE_LIMIT
                                             : GHCLI_CAUSE_INTERNAL,
        begun == GHCLI_ERR_LIMIT ? GHCLI_H2_HEAD_LIMIT : NULL);
  } else {
    r->attempts++;
    if (r->stream.sending) {
      tell_room(r);
    } else {
      content_over(r);
    }
  }
  ghcli_link_leave(l);
}

static void on_ready(void * user, GNIO_PoolWait * wait, GNIO_PoolOutcome outcome,
    GNIO_PoolPlace * place, GNIO_Result result) {
  (void)wait;
  GHCLI_Request * r = user;
  GHCLI_Link * l = place == NULL ? NULL : gnio_pool_place_data(place);
  enter(r);
  r->wait = NULL;
  switch (outcome) {
  case GNIO_POOL_READY:
    start_on(r, l);
    break;
  case GNIO_POOL_FAILED:
    note(r, l);
    if (l != NULL && l->cause != GHCLI_CAUSE_NONE) {
      r->phase = l->phase;
      ghcli_request_fail(r, l->why, l->cause, l->setting);
    } else if (result == GNIO_ERR_OOM) {
      ghcli_request_fail(r, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
    } else {
      ghcli_request_fail(r, GHCLI_ERR_INTERNAL, GHCLI_CAUSE_INTERNAL, NULL);
    }
    break;
  case GNIO_POOL_TIMED_OUT:
    ghcli_request_fail(r, GHCLI_ERR_IO, GHCLI_CAUSE_TIMEOUT, "pool_wait_ms");
    break;
  default: // Its loop is being destroyed, or its client.
    ghcli_request_fail(r, GHCLI_ERR_IO, GHCLI_CAUSE_CANCELED, NULL);
    break;
  }
  leave(r);
}

// ---- The timer ----------------------------------------------------------------------------

static void arm(GHCLI_Request * r) {
  const uint64_t at = r->total_at < r->retry_at ? r->total_at : r->retry_at;
  if (gcu_loop_op_is_pending(&r->timer)) {
    if (at < r->timer_at) {
      r->timer_at = at; // on_timer() sets it again
      r->resetting = 1;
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

static void on_timer(GCU_Loop_Op * op, void * user) {
  GHCLI_Request * r = user;
  enter(r);
  if (!r->ended) {
    const uint64_t now = ghcli_now_ms();
    if (op->result.status != GCU_LOOP_OK && !r->resetting) {
      ghcli_request_fail(r, GHCLI_ERR_IO, GHCLI_CAUSE_CANCELED, NULL);
    } else if (now >= r->total_at) {
      ghcli_request_fail(r, GHCLI_ERR_IO, GHCLI_CAUSE_TIMEOUT, "request_ms");
    } else if (now >= r->retry_at) {
      attempt(r, GNIO_POOL_ANY);
    }
  }
  r->resetting = 0;
  leave(r);
  unref(r);
}

// ---- The ways in and out --------------------------------------------------------------------

static void leave(GHCLI_Request * r) {
  if (r->depth > 1) {
    r->depth--;
  } else {
    if (!r->ended && r->begun) {
      arm(r);
    }
    r->depth = 0;
    if (r->ended && !r->torn) {
      r->torn = 1;
      if (gcu_loop_op_is_pending(&r->timer)) {
        (void)gcu_loop_timer_cancel(r->loop, &r->timer);
      }
      unref(r); // the run's
    }
  }
  unref(r);
}

static void begin(GHCLI_Request * r) {
  GHCLI_Client * c = r->client;
  r->begun = 1;
  const uint64_t total = r->request_ms;
  const uint64_t now = ghcli_now_ms();
  r->total_at = total >= GHCLI_NO_DEADLINE - now ? GHCLI_NO_DEADLINE : now + total;
  if (c->allow != NULL && !c->allow(c->allow_user, r->url)) {
    ghcli_request_fail(r, GHCLI_ERR_REFUSED, GHCLI_CAUSE_POLICY, NULL);
    return;
  }
  (void)GCU_MUTEX_LOCK(c->lock);
  ghcli_budget_request(&c->retries, now);
  (void)GCU_MUTEX_UNLOCK(c->lock);
  r->phase = GHCLI_PHASE_QUEUED;
  attempt(r, GNIO_POOL_ANY);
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
  if (r == NULL || out_taken == NULL || !r->streams || r->ended) {
    return GHCLI_ERR_INVALID;
  }
  *out_taken = 0;
  if (r->stream.engine == NULL) {
    // Between two attempts nothing is taken, and `on_room` follows.
    return r->attempts > 0 ? GHCLI_OK : GHCLI_ERR_INVALID;
  }
  enter(r);
  GHCLI_Link * l = r->link;
  ghcli_link_enter(l);
  if (l->depth > 1) {
    // Inside a callback: octets move when that returns, and so does `on_room`.
    const GHCLI_Result nested =
        ghcli_engine_send(&r->stream, ghcli_now_ms(), data, len, end, out_taken);
    if (nested == GHCLI_OK) {
      const int whole = end && *out_taken == len;
      r->sent = r->sent || whole || *out_taken > 0;
      if (whole) {
        content_over(r);
      }
    }
    ghcli_link_leave(l);
    leave(r);
    return nested;
  }
  // Were `on_room` called from in here, a caller would hear that there is room before
  // it hears that there was not, and wait for good.
  const uint8_t * at = data;
  size_t left = len;
  const uint32_t rewinds = r->rewinds;
  GHCLI_Result result;
  r->sending = 1;
  do {
    r->room = 0;
    size_t taken = 0;
    result = ghcli_engine_send(&r->stream, ghcli_now_ms(), at, left, end, &taken);
    if (taken > 0) {
      at += taken;
      left -= taken;
      r->sent = 1;
    }
    if (result == GHCLI_OK && end && left == 0) {
      r->sent = 1;
      content_over(r);
    }
    ghcli_link_steps(l);
  } while (result == GHCLI_OK && left > 0 && r->room && !r->ended &&
      r->stream.sending);
  r->sending = 0;
  ghcli_link_settle(l);
  // Taken by an attempt that is over, it was for nothing.
  *out_taken = r->rewinds == rewinds ? len - left : 0;
  leave(r);
  return result;
}

GHCLI_Result ghcli_request_send_trailers(
    GHCLI_Request * r, const GHCLI_Field * fields, size_t field_count) {
  if (r == NULL || !r->streams || r->ended) {
    return GHCLI_ERR_INVALID;
  }
  if (r->stream.engine == NULL) {
    return r->attempts > 0 ? GHCLI_ERR_REFUSED : GHCLI_ERR_INVALID;
  }
  enter(r);
  GHCLI_Link * l = r->link;
  ghcli_link_enter(l);
  const GHCLI_Result result =
      ghcli_engine_send_trailers(&r->stream, ghcli_now_ms(), fields, field_count);
  if (result == GHCLI_OK) {
    r->sent = 1;
    content_over(r);
  }
  ghcli_link_leave(l);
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
  GHCLI_Link * l = r->link;
  ghcli_link_enter(l);
  const GHCLI_Result result = ghcli_engine_consume(&r->stream, ghcli_now_ms(), len);
  ghcli_link_leave(l);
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
      (unsigned)o->protocol > GHCLI_PROTOCOL_HTTP2 ||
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
  r->idempotent =
      o->idempotent || ghcli_method_is_idempotent(q->method, q->method_len);
  r->route = (GHCLI_Route){r->url, r->ruled ? &r->rule : NULL, r->protocol};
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
  r->request_ms = timeouts.request_ms;
  r->once = options->once != 0;
  r->protocol =
      options->protocol != GHCLI_PROTOCOL_ANY ? options->protocol : client->protocol;
  r->retry_at = GHCLI_NO_DEADLINE;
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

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
 * When that attempt has ended it is over, or it waits again: retry.c decides, and
 * redirect.c whether that is for another place. Every way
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
#include <ghoti.io/security/secret.h>

#include <stdio.h>
#include <string.h>

#include "../auth/auth.h"
#include "../decode/decode.h"
#include "../engine/engine.h"
#include "../engine/h2.h"
#include "../proxy/proxy.h"
#include "../state/state.h"
#include "internal.h"
#include "link.h"
#include "redirect.h"
#include "request_internal.h"
#include "retry.h"
#include "turn.h"

/** How often one that waits for its turn looks by itself: a wake can fail. */
#define TURN_RECHECK_MS 1000u

// ---- Names ------------------------------------------------------------------------

const char * ghcli_cause_string(GHCLI_Cause cause) {
  static const char * const names[] = {"none", "policy", "insecure", "resolve",
      "connect", "tls", "cert-name", "cert-expired", "cert-not-yet-valid", "cert-issuer",
      "cert-revoked", "cert-unchecked", "cert-invalid", "cert-policy", "protocol",
      "content", "cut", "limit", "timeout", "refused", "proxy", "proxy-refused",
      "proxy-auth", "canceled", "memory", "internal", "draining"};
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
  ghcli_auth_answer_clear(&r->who.answer);
  ghcli_auth_answer_clear(&r->proxy_who.answer);
  ghcli_credentials_release(r->given);
  ghcli_credentials_release(r->credentials);
  ghttp_headers_destroy(r->proxy_fields);
  gcu_allocator_free(c->alloc, r->proxy_content);
  gcu_allocator_free(c->alloc, r->absolute);
  ghcli_way_release(r->route.way);
  ghcli_decoder_destroy(r->decoder);
  ghttp_headers_destroy(r->trailers);
  gcu_allocator_free(c->alloc, r->text);
  gcu_allocator_free(c->alloc, r->place);
  gcu_allocator_free(c->alloc, r->tunnel);
  ghcli_url_free(r->next.to);
  ghcli_url_free(r->site);
  ghcli_url_free(r->url);
  ghcli_cached_leave(r);
  ghcli_settings_release(r->set); // after what is of it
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
static void attempt(GHCLI_Request * r, GNIO_PoolUse use);
static void follow(GHCLI_Request * r);
static void arrive(GHCLI_Request * r);

void ghcli_request_enter(GHCLI_Request * r) {
  enter(r);
}

void ghcli_request_leave(GHCLI_Request * r) {
  leave(r);
}

int ghcli_request_is_heard(const GHCLI_Request * r) {
  return heard(r);
}

// ---- Turns ------------------------------------------------------------------------

static void give_turns(GHCLI_Request * r) {
  if (r->tunnel != NULL) {
    ghcli_turn_give(r->client, &r->tunnel->by_address);
    ghcli_turn_give(r->client, &r->tunnel->by_name);
    r->tunnel->turn_until = 0;
  }
}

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

// What failed at a proxy. Others may have waited for the same connection, so it is copied;
// what there is no memory for is left out.
static void note_proxy(GHCLI_Request * r, const GHCLI_Link * l) {
  const GHCLI_Allocator * a = r->client->alloc;
  const size_t count = r->proxy.count;
  r->proxy = l->proxy;
  r->proxy.count = count;
  if (l->proxy_fields != NULL && r->proxy_fields == NULL) {
    (void)ghcli_fields_copy(a, l->proxy_fields, &r->proxy_fields);
  }
  if (l->proxy.content_len > 0 && r->proxy_content == NULL) {
    r->proxy_content = gcu_allocator_malloc(a, l->proxy.content_len);
    if (r->proxy_content != NULL) {
      memcpy(r->proxy_content, l->proxy_content, l->proxy.content_len);
    } else {
      r->proxy.content_len = 0;
      r->proxy.content_cut = 1;
    }
  }
}

// What is known of a connection.
static void note(GHCLI_Request * r, const GHCLI_Link * l) {
  if (l == NULL) {
    return;
  }
  r->report = l->report;
  if (l->proxy.failed > 0) {
    note_proxy(r, l);
  }
  GHCLI_TlsReport * tls = &r->tls;
  if (l->forward) {
    if (l->report.hop > 0) {
      return; // It never came to the one that TLS would be with.
    }
    tls = &r->proxy.tls;
  }
  *tls = l->tls;
  if (l->conn != NULL) {
    ghcli_tls_report(l->conn, tls);
  }
}

// Milliseconds since it began.
static uint64_t so_long(const GHCLI_Request * r) {
  return ghcli_now_ms() - r->started_at;
}

static void count(GHCLI_Request * r, uint64_t * one) {
  (void)GCU_MUTEX_LOCK(r->client->lock);
  (*one)++;
  (void)GCU_MUTEX_UNLOCK(r->client->lock);
}

// The attempt under way is over.
static void attempt_over(
    GHCLI_Request * r, int sent, GHCLI_Cause cause, GHCLI_Processed processed) {
  if (r->handler.on_attempt == NULL || !heard(r)) {
    return;
  }
  GHCLI_Attempt told = {.number = sent ? r->attempts : 0,
      .cause = cause,
      .processed = processed,
      .status = r->status,
      .reused = sent && r->reused,
      .timing = r->timing,
      .early = sent && r->early_went};
  told.timing.total_ms = so_long(r);
  r->handler.on_attempt(r->user, r, &told);
}

static void count_end(GHCLI_Request * r, GHCLI_Cause cause) {
  if (!r->begun) {
    return;
  }
  (void)GCU_MUTEX_LOCK(r->client->lock);
  GHCLI_ClientStats * s = &r->client->stats;
  if (!r->check_only) {
    s->ended++;
    s->causes[cause]++;
    s->cache[r->outcome]++;
  }
  s->content_sent += r->content_sent;
  s->content_received += r->content_received;
  s->content_told += r->check_only ? 0 : r->content_told; // nobody hears a check
  (void)GCU_MUTEX_UNLOCK(r->client->lock);
}

// Put it among those under way. What the client's `draining` is, then.
static int enlist(GHCLI_Request * r) {
  GHCLI_Client * c = r->client;
  (void)GCU_MUTEX_LOCK(c->lock);
  r->listed = 1;
  r->live_next = c->live;
  if (c->live != NULL) {
    c->live->live_prev = r;
  }
  c->live = r;
  const int draining = c->draining;
  (void)GCU_MUTEX_UNLOCK(c->lock);
  return draining;
}

// Take it off. When it was the last of a client that is being drained, that is done.
static void delist(GHCLI_Request * r) {
  if (!r->listed) {
    return;
  }
  GHCLI_Client * c = r->client;
  r->listed = 0;
  (void)GCU_MUTEX_LOCK(c->lock);
  if (r->live_prev != NULL) {
    r->live_prev->live_next = r->live_next;
  } else {
    c->live = r->live_next;
  }
  if (r->live_next != NULL) {
    r->live_next->live_prev = r->live_prev;
  }
  const int last = c->draining && c->live == NULL;
  void (*done)(void *) = last ? c->drained : NULL;
  void * user = c->drained_user;
  if (last) {
    c->drained = NULL;
  }
  (void)GCU_MUTEX_UNLOCK(c->lock);
  if (last) {
    (void)ghcli_lanes_drain(c);
    if (done != NULL) {
      done(user);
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
  give_turns(r);
  ghcli_cached_leave(r); // What was half written goes, and nothing more is asked.
  if (r->wait != NULL) {
    note(r, coming(r));
    (void)gnio_pool_cancel(r->wait);
    r->wait = NULL;
  }
  r->proxy.fields = r->proxy_fields;
  r->proxy.content = r->proxy_content;
  if (r->route.forward && r->proxy.auth == GHCLI_AUTH_NONE) {
    r->proxy.auth = r->proxy_who.answer.scheme;
  }
  GHCLI_End end = {.result = result,
      .cause = cause,
      .phase = phase,
      .processed = processed > r->worst ? processed : r->worst,
      .setting = setting,
      .code = code,
      .attempts = r->attempts,
      .auth = r->who.answer.scheme,
      .reused = r->reused,
      .redirects = r->redirects,
      .redirect_stop = r->redirect_stop,
      .dial = r->report,
      .tls = r->tls,
      .proxy = r->proxy,
      .cache = r->outcome,
      .age = r->age,
      .timing = r->timing,
      .content_sent = r->content_sent,
      .content_received = r->content_received,
      .content_told = r->content_told};
  end.timing.total_ms = r->begun ? so_long(r) : 0;
  count_end(r, cause);
  if (heard(r)) {
    r->handler.on_end(r->user, r, &end);
  }
  delist(r);
}

void ghcli_request_fail(GHCLI_Request * r, GHCLI_Result result, GHCLI_Cause cause,
    const char * setting) {
  if (r->ended) {
    return;
  }
  if (r->stream.engine == NULL) {
    if (!ghcli_cached_failed(r, cause)) {
      finish(r, result, cause, GHCLI_PROCESSED_NO, setting, 0);
    }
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
  const GHCLI_RetryPolicy * p = &r->set->retry;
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

// Have the application's content start over, if any of it was taken.
static int rewind_content(GHCLI_Request * r) {
  if (r->sent) {
    if (!r->handler.on_rewind(r->user, r)) {
      return 0;
    }
    r->sent = 0;
    r->rewinds++;
  }
  return 1;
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
  f.policy = &r->set->retry;
  const GHCLI_RetryHow how = ghcli_retry_decide(&f, &r->so_far);
  if (how == GHCLI_RETRY_STOP || (how == GHCLI_RETRY_LATER && !set_delay(r, fields))) {
    return GHCLI_RETRY_STOP;
  }
  return rewind_content(r) ? how : GHCLI_RETRY_STOP;
}

static void on_ready(void * user, GNIO_PoolWait * wait, GNIO_PoolOutcome outcome,
    GNIO_PoolPlace * place, GNIO_Result result);

// ---- Who asks -----------------------------------------------------------------------

static GHCLI_Credentials * store_of(const GHCLI_Request * r) {
  return r->given ? r->given : r->credentials;
}

static GHCLI_AuthAsk ask_of(const GHCLI_Request * r) {
  const GHCLI_EngineRequest * q = &r->ask;
  return (GHCLI_AuthAsk){.url = r->url,
      .method = q->method,
      .method_len = q->method_len,
      .target = q->target,
      .target_len = q->target_len,
      .streams = r->streams,
      .body = r->body,
      .body_len = r->body_len};
}

// Whether what is sent to where it goes now can be read on the way (RFC 10095 section 3).
// Past a proxy, this machine is the proxy's.
static int is_open(const GHCLI_Request * r) {
  const GHCLI_Url * u = r->url;
  if (u->scheme == GHCLI_SCHEME_HTTPS || (r->route.way == NULL && ghcli_link_is_here(u))) {
    return 0;
  }
  for (size_t i = 0; i < r->set->cleartext_count; i++) {
    if (ghcli_url_origin_equal(r->set->cleartext[i], u)) {
      return 0;
    }
  }
  return 1;
}

static int is_named(const GHCLI_Field * f, const char * name);

static int has_secret(const GHCLI_Request * r) {
  for (size_t i = 0; i < r->ask.field_count; i++) {
    const GHCLI_EngineField * f = &r->ask.fields[i];
    if (f->sensitive || is_named(f, "authorization")) {
      return 1;
    }
  }
  const GHCLI_AuthAsk ask = ask_of(r);
  return !r->own_answer && ghcli_credentials_would(store_of(r), &ask, r->who.space);
}

static int is_insecure(GHCLI_Request * r) {
  if (!is_open(r) || !has_secret(r)) {
    return 0;
  }
  ghcli_request_fail(r, GHCLI_ERR_REFUSED, GHCLI_CAUSE_INSECURE, NULL);
  return 1;
}

// The proxy that is sent the request, to pass it on.
static const GHCLI_ChainProxy * passer(const GHCLI_Request * r) {
  const GHCLI_ProxyChain * chain = ghcli_way_chain(r->route.way);
  return ghcli_proxy_chain_at(chain, ghcli_proxy_chain_count(chain) - 1);
}

// Who asks that. What a TRACE carries comes back (RFC 9110 section 9.3.8), so it has none.
static GHCLI_Credentials * proxy_store_of(const GHCLI_Request * r) {
  const GHCLI_EngineRequest * q = &r->ask;
  const int trace = q->method_len == 5 && memcmp(q->method, "TRACE", 5) == 0;
  return trace ? NULL : passer(r)->store;
}

static GHCLI_AuthAsk proxy_ask_of(const GHCLI_Request * r) {
  GHCLI_AuthAsk ask = ask_of(r);
  ask.url = passer(r)->url;
  ask.target = r->absolute;
  ask.target_len = r->absolute_len;
  ask.proxy = 1;
  return ask;
}

// What goes with the next attempt. 0 when that failed, which was said.
static int say_who(GHCLI_Request * r) {
  const GHCLI_Allocator * a = r->client->alloc;
  GHCLI_Result result = GHCLI_OK;
  if (!r->own_answer) {
    const GHCLI_AuthAsk ask = ask_of(r);
    result = ghcli_auth_say(&r->who, store_of(r), &ask, a);
  }
  if (result == GHCLI_OK && r->route.forward) {
    const GHCLI_AuthAsk ask = proxy_ask_of(r);
    result = ghcli_auth_say(&r->proxy_who, proxy_store_of(r), &ask, a);
  }
  if (result != GHCLI_OK) {
    ghcli_request_fail(r, result,
        result == GHCLI_ERR_OOM ? GHCLI_CAUSE_MEMORY : GHCLI_CAUSE_INTERNAL, NULL);
  }
  return result == GHCLI_OK;
}

// Have the application answer, in a store of the request's own.
static GHCLI_Result ask_application(GHCLI_Request * r, const GHCLI_Challenges * c) {
  GHCLI_Challenge list[GHCLI_CHALLENGES_MAX];
  const GHCLI_Challenged challenged = {.url = r->url,
      .challenges = list,
      .challenge_count = ghcli_challenges_tell(c, list),
      .refused = r->who.answer.scheme};
  if (r->handler.on_challenge == NULL || r->asked || challenged.challenge_count == 0) {
    return GHCLI_OK;
  }
  r->asked = 1;
  GHCLI_Credential credential;
  memset(&credential, 0, sizeof credential);
  if (!r->handler.on_challenge(r->user, r, &challenged, &credential) || !heard(r)) {
    return GHCLI_OK;
  }
  credential.origin = r->url;
  credential.realm = NULL;
  GHCLI_Credentials * given = NULL;
  GHCLI_Result result = ghcli_credentials_create(r->client->alloc, &given);
  if (result == GHCLI_OK) {
    result = ghcli_credentials_add(given, &credential);
  }
  if (result != GHCLI_OK) {
    ghcli_credentials_release(given);
    return result;
  }
  ghcli_credentials_release(r->given);
  r->given = given;
  const GHCLI_AuthAsk ask = ask_of(r);
  static const GHCLI_AuthAnswer nothing = {0};
  return ghcli_credentials_choose(given, &ask, c, &nothing, 0, &r->who.space);
}

// Whether a 401 is kept from the application: it is answered, or ends the request.
static int answer(GHCLI_Request * r, const GHCLI_EngineHead * head) {
  if (head->status != 401 || r->own_answer || r->why_cause != GHCLI_CAUSE_NONE ||
      !heard(r) || (store_of(r) == NULL && r->handler.on_challenge == NULL) ||
      (r->sent && r->handler.on_rewind == NULL)) {
    return 0;
  }
  GHCLI_Challenges c;
  GHCLI_Result result = ghcli_challenges_read(
      head->fields, "www-authenticate", r->client->alloc, &c);
  r->who.space = 0;
  if (result == GHCLI_OK) {
    const GHCLI_AuthAsk ask = ask_of(r);
    result = ghcli_auth_hear(&r->who, store_of(r), &ask, &c);
  }
  if (result == GHCLI_OK && r->who.space == 0) {
    result = ask_application(r, &c);
  }
  ghcli_challenges_free(&c);
  if (result != GHCLI_OK) {
    ghcli_request_fail(r, result,
        result == GHCLI_ERR_OOM             ? GHCLI_CAUSE_MEMORY
            : result == GHCLI_ERR_INVALID ? GHCLI_CAUSE_POLICY
                                          : GHCLI_CAUSE_INTERNAL,
        NULL);
    return 1;
  }
  if (r->who.space == 0) {
    return 0;
  }
  if (is_insecure(r)) {
    return 1;
  }
  if (!rewind_content(r)) {
    r->who.space = 0;
    return 0;
  }
  r->who.answered = 1;
  // Section 15.5.2 of RFC 9110: the server did nothing. The engine reads what is left of
  // the response if that is short, and the connection is kept.
  r->plan = GHCLI_RETRY_AGAIN;
  (void)ghcli_engine_cancel(&r->stream, ghcli_now_ms());
  return 1;
}

// A proxy that passes requests on wants to know who asks: tell it, or end with that.
static void answer_proxy(GHCLI_Request * r, const GHCLI_EngineHead * head) {
  const GHCLI_Allocator * a = r->client->alloc;
  GHCLI_Challenges c;
  GHCLI_Result result = ghcli_challenges_read(head->fields, "proxy-authenticate", a, &c);
  r->proxy_who.space = 0;
  if (result == GHCLI_OK) {
    const GHCLI_AuthAsk ask = proxy_ask_of(r);
    result = ghcli_auth_hear(&r->proxy_who, proxy_store_of(r), &ask, &c);
  }
  ghcli_challenges_free(&c);
  if (result == GHCLI_OK && r->proxy_who.space != 0 &&
      (!r->sent || r->handler.on_rewind != NULL) && rewind_content(r)) {
    r->proxy_who.answered = 1;
    r->plan = GHCLI_RETRY_AGAIN;
    (void)ghcli_engine_cancel(&r->stream, ghcli_now_ms());
    return;
  }
  r->proxy_who.space = 0;
  if (result == GHCLI_OK) {
    result = ghcli_fields_copy(a, head->fields, &r->proxy_fields);
  }
  if (result != GHCLI_OK) {
    ghcli_request_fail(r, result,
        result == GHCLI_ERR_OOM ? GHCLI_CAUSE_MEMORY : GHCLI_CAUSE_INTERNAL, NULL);
    return;
  }
  // It is told when what comes with it is there.
  r->proxy_said = 1;
  r->proxy.failed = r->proxy.count;
  r->proxy.status = head->status;
}

// Keep what a proxy says with its 407, as far as there is room.
static void take_proxy_content(GHCLI_Request * r, const uint8_t * data, size_t len) {
  GHCLI_ProxyReport * p = &r->proxy;
  const size_t room = GHCLI_PROXY_CONTENT_MAX - p->content_len;
  const size_t n = len < room ? len : room;
  if (n > 0) {
    uint8_t * all = gcu_allocator_realloc(
        r->client->alloc, r->proxy_content, p->content_len + n);
    if (all == NULL) {
      ghcli_request_fail(r, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
      return;
    }
    memcpy(all + p->content_len, data, n);
    r->proxy_content = all;
    p->content_len += n;
  }
  if (n < len) {
    p->content_cut = 1;
    ghcli_request_fail(r, GHCLI_ERR_REFUSED, GHCLI_CAUSE_PROXY_AUTH, NULL);
  } else {
    (void)ghcli_engine_consume(&r->stream, ghcli_now_ms(), len);
  }
}

// What a server says of an answer it took, and a proxy that passes requests on. 0 when
// one does not know the password.
static int learn(GHCLI_Request * r, const GHTTP_Headers * fields) {
  GHCLI_Result result = ghcli_credentials_learn(
      store_of(r), &r->who.answer, fields, "authentication-info");
  if (result == GHCLI_OK && r->route.forward) {
    result = ghcli_credentials_learn(proxy_store_of(r), &r->proxy_who.answer, fields,
        "proxy-authentication-info");
  }
  if (result != GHCLI_OK) {
    ghcli_request_fail(r, result,
        result == GHCLI_ERR_OOM ? GHCLI_CAUSE_MEMORY : GHCLI_CAUSE_PROTOCOL, NULL);
  }
  return result == GHCLI_OK;
}

// ---- Its way to a connection ----------------------------------------------------------

// Choose the proxies on the way to its place. 0 when it cannot go there, which was said.
static int set_way(GHCLI_Request * r) {
  GHCLI_Client * c = r->client;
  GHCLI_Route * route = &r->route;
  ghcli_way_release(route->way);
  gcu_allocator_free(c->alloc, r->absolute);
  route->way = NULL;
  route->forward = 0;
  r->absolute = NULL;
  memset(&r->proxy, 0, sizeof r->proxy);
  route->rule = r->ruled ? &r->rule : NULL;
  const GHCLI_Settings * set = r->set;
  const GHCLI_ProxyChain * chain = set->choose_proxy
      ? set->choose_proxy(set->choose_proxy_user, r->url)
      : set->proxy;
  if (chain == NULL) {
    return 1;
  }
  if (r->ruled && r->rule.allow != GNIO_ADDRESS_ALL &&
      (!set->proxy_past_rule || !ghcli_link_is_allowed(r->url, &r->rule))) {
    ghcli_request_fail(r, GHCLI_ERR_REFUSED, GHCLI_CAUSE_POLICY, NULL);
    return 0;
  }
  route->rule = NULL;
  const size_t count = ghcli_proxy_chain_count(chain);
  GHCLI_Result result = ghcli_way_get(r->set, chain, &route->way);
  r->proxy.count = count;
  route->forward = result == GHCLI_OK && r->tunnel == NULL &&
      r->url->scheme == GHCLI_SCHEME_HTTP && r->protocol != GHCLI_PROTOCOL_HTTP2 &&
      ghcli_proxy_chain_at(chain, count - 1)->kind != GHCLI_PROXY_SOCKS5;
  if (route->forward) {
    static const char scheme[] = "http://";
    const size_t n = sizeof scheme - 1;
    const GHCLI_EngineRequest * q = &r->ask;
    r->absolute_len = n + q->authority_len + q->target_len;
    r->absolute = gcu_allocator_malloc(c->alloc, r->absolute_len);
    if (r->absolute != NULL) {
      memcpy(r->absolute, scheme, n);
      memcpy(r->absolute + n, q->authority, q->authority_len);
      memcpy(r->absolute + n + q->authority_len, q->target, q->target_len);
    } else {
      result = GHCLI_ERR_OOM;
    }
  }
  if (result == GHCLI_ERR_UNSUPPORTED) {
    while (ghcli_proxy_chain_at(chain, r->proxy.failed++)->kind != GHCLI_PROXY_HTTPS) {
    }
    r->proxy.cause = GHCLI_CAUSE_TLS;
    ghcli_request_fail(r, result, GHCLI_CAUSE_PROXY, NULL);
  } else if (result != GHCLI_OK) {
    ghcli_request_fail(r, result,
        result == GHCLI_ERR_OOM ? GHCLI_CAUSE_MEMORY : GHCLI_CAUSE_INTERNAL, NULL);
  }
  return result == GHCLI_OK;
}

static void wait_for_turn(GHCLI_Request * r) {
  const uint64_t now = ghcli_now_ms();
  Tunnel * t = r->tunnel;
  if (t->turn_until == 0) {
    const uint64_t most = r->set->timeouts.pool_wait_ms;
    t->turn_until = most < GHCLI_NO_DEADLINE - now ? now + most : GHCLI_NO_DEADLINE;
  }
  if (now >= t->turn_until) {
    ghcli_request_fail(r, GHCLI_ERR_IO, GHCLI_CAUSE_TIMEOUT, "pool_wait_ms");
    return;
  }
  const uint64_t left = t->turn_until - now;
  r->retry_at = now + (left < TURN_RECHECK_MS ? left : TURN_RECHECK_MS);
}

// Whether it may go on to @p place now. If not it waits, or that was one too many.
static int take_turn(GHCLI_Request * r, GHCLI_Turn * turn, const char * place) {
  const int has = ghcli_turn_take(r->client, turn, place);
  if (has < 0) {
    ghcli_request_fail(r, GHCLI_ERR_LIMIT, GHCLI_CAUSE_LIMIT, "max_waiting");
  } else if (has == 0) {
    wait_for_turn(r);
  }
  return has > 0;
}

// RFC 6455 section 4.1, before anything is looked up: a place by the name it was given.
static int take_name(GHCLI_Request * r) {
  char place[GHCLI_PLACE_MAX];
  _Static_assert(sizeof place >= GCU_SOCKET_ADDRESS_STRING_MAX, "or an address");
  ghcli_link_url_place(r->url, place);
  if (place[0] == '\0') {
    (void)snprintf(place, sizeof place, "%s:%u", r->url->host, (unsigned)r->url->port);
  }
  return take_turn(r, &r->tunnel->by_name, place);
}

// And once it is known where the name led, for others have led there too. The connection
// goes back while it waits.
static int take_address(GHCLI_Request * r, GHCLI_Link * l) {
  char place[GCU_SOCKET_ADDRESS_STRING_MAX];
  GHCLI_Turn * turn = &r->tunnel->by_address;
  ghcli_link_place(l, place);
  if (place[0] == '\0' || strcmp(place, r->tunnel->by_name.place) == 0) {
    return 1;
  }
  if (turn->listed && strcmp(turn->place, place) != 0) {
    ghcli_turn_give(r->client, turn);
  }
  return take_turn(r, turn, place);
}

// Which connection a tunnel is to have. 0 when it waits for its turn, or has ended.
static int set_tunnel_route(GHCLI_Request * r, GNIO_PoolUse * use) {
  Tunnel * t = r->tunnel;
  GHCLI_Protocol * protocol = &r->route.protocol;
  t->looking = 0;
  if (*protocol == GHCLI_PROTOCOL_ANY && !t->http1 && *use == GNIO_POOL_ANY) {
    t->looking = 1;
    *use = GNIO_POOL_OPEN;
  } else if (*protocol == GHCLI_PROTOCOL_ANY) {
    *protocol = GHCLI_PROTOCOL_HTTP1;
  }
  r->route.tunnel = *protocol == GHCLI_PROTOCOL_HTTP1;
  if (!r->route.tunnel) {
    return 1;
  }
  // It may have waited because of its address, which it then has before a connection.
  if (!take_name(r) ||
      (t->by_address.listed && !take_turn(r, &t->by_address, t->by_address.place))) {
    return 0;
  }
  t->turn_until = 0;
  return 1;
}

// Wait for a connection.
static int has_field(const GHCLI_EngineRequest * q, const char * name) {
  for (size_t i = 0; i < q->field_count; i++) {
    if (is_named(&(GHCLI_Field){.name = q->fields[i].name,
                     .name_len = q->fields[i].name_len},
            name)) {
      return 1;
    }
  }
  return 0;
}

static int says_who(const GHCLI_EngineRequest * q) {
  return has_field(q, "authorization") || has_field(q, "cookie") ||
      has_field(q, "proxy-authorization");
}

// Whether what goes this time may go before the handshake is over: a safe method (RFC 9110
// section 9.2.1) without content, straight to an `https:` server.
static int may_go_early(const GHCLI_Request * r) {
  static const char * const safe[] = {"GET", "HEAD", "OPTIONS", "TRACE"};
  if (r->early == GHCLI_EARLY_NEVER || r->no_early || r->tunnel != NULL ||
      r->route.forward || r->url->scheme != GHCLI_SCHEME_HTTPS ||
      r->ask.content != GHCLI_ENGINE_CONTENT_NONE ||
      (r->early != GHCLI_EARLY_ALWAYS && says_who(&r->ask))) {
    return 0;
  }
  for (size_t i = 0; i < sizeof safe / sizeof *safe; i++) {
    if (r->ask.method_len == strlen(safe[i]) &&
        memcmp(r->ask.method, safe[i], r->ask.method_len) == 0) {
      return 1;
    }
  }
  return 0;
}

static void attempt(GHCLI_Request * r, GNIO_PoolUse use) {
  if (is_insecure(r)) {
    return;
  }
  r->retry_at = GHCLI_NO_DEADLINE;
  memset(&r->timing, 0, sizeof r->timing);
  r->status = 0;
  r->route.protocol = r->protocol != GHCLI_PROTOCOL_ANY ? r->protocol
      : r->url->scheme != GHCLI_SCHEME_HTTPS || ghcli_origins_is_old(r->client, r->url)
      ? GHCLI_PROTOCOL_HTTP1
      : GHCLI_PROTOCOL_ANY;
  if (r->tunnel != NULL && !set_tunnel_route(r, &use)) {
    return;
  }
  r->sent_early = 0;
  r->early_went = 0;
  r->route.early = may_go_early(r);
  switch (ghcli_lane_acquire(
      r->set, r->loop, &r->route, use, on_ready, r, &r->wait)) {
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
  count(r, &r->client->stats.retries);
  r->phase = GHCLI_PHASE_QUEUED;
  r->body_at = 0;
  memset(&r->report, 0, sizeof r->report);
  memset(&r->tls, 0, sizeof r->tls);
  r->proxy = (GHCLI_ProxyReport){.count = r->proxy.count};
  if (how == GHCLI_RETRY_LATER) {
    give_turns(r); // Whoever waits need not wait for this too.
    r->retry_at = ghcli_now_ms() + r->delay_ms;
    return;
  }
  if (how == GHCLI_RETRY_PLAIN) {
    r->ask.expect_continue = 0;
  }
  attempt(r, how == GHCLI_RETRY_NEW ? GNIO_POOL_NEW : GNIO_POOL_ANY);
}

// It is at a place: from the cache, or from the server.
static void arrive(GHCLI_Request * r) {
  r->plan = GHCLI_RETRY_STOP;
  r->phase = GHCLI_PHASE_QUEUED;
  r->body_at = 0;
  memset(&r->report, 0, sizeof r->report);
  memset(&r->tls, 0, sizeof r->tls);
  if (set_way(r) && !ghcli_cached_start(r)) {
    attempt(r, GNIO_POOL_ANY);
  }
}

// ---- Sending it elsewhere ---------------------------------------------------------------

// Make @p url, which becomes the request's, the place it goes to.
static GHCLI_Result set_place(GHCLI_Request * r, GHCLI_Url * url) {
  const size_t query = url->query == NULL ? 0 : 1 + url->query_len;
  size_t host = 0;
  (void)ghcli_url_write_host(url, NULL, 0, &host);
  char * text =
      gcu_allocator_malloc(r->client->alloc, host + 1 + url->path_len + query);
  if (text == NULL) {
    return GHCLI_ERR_OOM;
  }
  (void)ghcli_url_write_host(url, text, host + 1, NULL);
  char * target = text + host + 1;
  memcpy(target, url->path, url->path_len);
  if (query > 0) {
    target[url->path_len] = '?';
    memcpy(target + url->path_len + 1, url->query, url->query_len);
  }
  r->ask.scheme = url->scheme == GHCLI_SCHEME_HTTPS ? "https" : "http";
  r->ask.authority = text;
  r->ask.authority_len = host;
  r->ask.target = target;
  r->ask.target_len = url->path_len + query;
  gcu_allocator_free(r->client->alloc, r->place);
  ghcli_url_free(r->url);
  r->place = text;
  r->url = url;
  r->route.url = url;
  return GHCLI_OK;
}

// Whether a final head is kept from the application: it is a redirect to be followed, or
// one that ends the request.
static int redirect(GHCLI_Request * r, const GHCLI_EngineHead * head) {
  if (r->why_cause != GHCLI_CAUSE_NONE || !heard(r)) {
    return 0;
  }
  const GHCLI_Client * c = r->client;
  const GHCLI_EngineRequest * q = &r->ask;
  const GHCLI_RedirectFacts facts = {.status = head->status,
      .fields = head->fields,
      .url = r->url,
      .method = q->method,
      .method_len = q->method_len,
      .content = q->content != GHCLI_ENGINE_CONTENT_NONE,
      .repeatable = !r->sent || r->handler.on_rewind != NULL,
      .secure = r->set->tls != NULL,
      .followed = r->redirects,
      .hsts = c->hsts,
      .policy = &r->redirect};
  GHCLI_RedirectHow how;
  if (ghcli_redirect_decide(&facts, c->alloc, &how) != GHCLI_OK) {
    ghcli_request_fail(r, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
    return 1;
  }
  r->redirect_stop = how.stop;
  if (how.to == NULL) {
    return 0;
  }
  if (r->set->allow != NULL && !r->set->allow(r->set->allow_user, how.to)) {
    ghcli_url_free(how.to);
    ghcli_request_fail(r, GHCLI_ERR_REFUSED, GHCLI_CAUSE_POLICY, NULL);
    return 1;
  }
  if (r->handler.on_redirect != NULL) {
    const GHCLI_Redirect step = {.status = head->status,
        .fields = head->fields,
        .from = r->url,
        .to = how.to,
        .method = how.becomes_get ? "GET" : q->method,
        .other_origin = how.other_origin,
        .number = r->redirects + 1};
    if (!r->handler.on_redirect(r->user, r, &step)) {
      r->redirect_stop = GHCLI_REDIRECT_DECLINED;
    }
  }
  if (r->redirect_stop == GHCLI_REDIRECT_NONE && !how.becomes_get &&
      !rewind_content(r)) {
    r->redirect_stop = GHCLI_REDIRECT_CONTENT;
  }
  if (r->redirect_stop != GHCLI_REDIRECT_NONE) {
    ghcli_url_free(how.to);
    return 0;
  }
  // The engine reads what is left of the response if that is short, and the connection
  // is kept.
  r->next = how;
  r->worst = GHCLI_PROCESSED_YES;
  // One that the cache is writing is read to its end first.
  if (!ghcli_cached_writing(r)) {
    (void)ghcli_engine_cancel(&r->stream, ghcli_now_ms());
  }
  return 1;
}

// The response that said so is over: go there.
static void follow(GHCLI_Request * r) {
  const GHCLI_RedirectHow how = r->next;
  r->next.to = NULL;
  ghcli_cached_leave(r);
  r->outcome = GHCLI_CACHE_UNUSED;
  r->age = 0;
  if (set_place(r, how.to) != GHCLI_OK) {
    ghcli_url_free(how.to);
    ghcli_request_fail(r, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
    return;
  }
  GHCLI_EngineRequest * q = &r->ask;
  if (how.becomes_get) {
    q->method = "GET";
    q->method_len = 3;
    q->content = GHCLI_ENGINE_CONTENT_NONE;
    q->content_length = 0;
    q->expect_continue = 0;
    r->idempotent = 1;
    r->streams = 0;
    r->sent = 0;
    r->body = NULL;
    r->body_len = 0;
  }
  // They are the request's own, in `text`; what is dropped here never comes back.
  q->field_count = ghcli_redirect_keep_fields(
      &how, (GHCLI_EngineField *)(uintptr_t)q->fields, q->field_count);
  if (how.other_origin) {
    r->route.anonymous = 1;
    r->own_answer = 0;
    ghcli_credentials_release(r->given);
    ghcli_credentials_release(r->credentials);
    r->given = NULL;
    r->credentials = NULL;
  }
  ghcli_auth_answer_clear(&r->who.answer);
  ghcli_auth_answer_clear(&r->proxy_who.answer);
  memset(&r->who, 0, sizeof r->who);
  memset(&r->proxy_who, 0, sizeof r->proxy_who);
  r->asked = 0;
  r->redirects++;
  count(r, &r->client->stats.redirects);
  memset(&r->so_far, 0, sizeof r->so_far);
  arrive(r);
}

const GHCLI_Url * ghcli_request_url(const GHCLI_Request * r) {
  return r == NULL ? NULL : r->url;
}

// ---- What the engine reports ---------------------------------------------------------

static void tell_interim(void * user, const GHCLI_EngineHead * head) {
  GHCLI_Request * r = user;
  enter(r);
  if (r->timing.first_byte_ms == 0) {
    r->timing.first_byte_ms = so_long(r);
  }
  if (r->handler.on_interim != NULL && heard(r)) {
    r->handler.on_interim(r->user, r, head);
  }
  leave(r);
}

static void finish_there(GHCLI_Request * r) {
  const GHCLI_EngineEnd * e = &r->there;
  finish(r, e->result, e->cause, e->processed, e->setting, e->code);
}

// Decode and tell what the application has room for, and the end when that is all.
static void pump(GHCLI_Request * r) {
  if (r->pumping) {
    r->more = 1;
    return;
  }
  const size_t most = (size_t)r->set->limits.max_stream_buffered_bytes;
  r->pumping = 1;
  do {
    r->more = 0;
    GHCLI_DecodeStep step = GHCLI_DECODE_DATA;
    while (step == GHCLI_DECODE_DATA && r->unread < most && !r->ended) {
      const uint8_t * data = NULL;
      size_t len = 0;
      step = ghcli_decoder_take(r->decoder, most - r->unread, &data, &len);
      if (step == GHCLI_DECODE_DATA && r->handler.on_content != NULL && heard(r)) {
        r->unread += len;
        r->content_told += len;
        r->handler.on_content(r->user, r, data, len);
      }
    }
    if (r->ended) {
      break;
    }
    // Room for as much as was decoded. What that lets in comes back here.
    const size_t used = ghcli_decoder_used(r->decoder);
    if (used > 0 && ghcli_cached_replaying(r)) {
      (void)ghcli_cached_consume(r, used);
    } else if (used > 0 && r->stream.engine != NULL) {
      GHCLI_Link * l = r->link;
      ghcli_link_enter(l);
      (void)ghcli_engine_consume(&r->stream, ghcli_now_ms(), used);
      ghcli_link_leave(l);
    }
    switch (step) {
    case GHCLI_DECODE_DATA:
      break; // The application has enough.
    case GHCLI_DECODE_MORE:
      if (r->over_there && !r->more) {
        finish_there(r);
      }
      break;
    case GHCLI_DECODE_DONE:
      if (r->trailers != NULL && r->handler.on_trailers != NULL && heard(r)) {
        r->handler.on_trailers(r->user, r, r->trailers);
      }
      finish_there(r);
      break;
    case GHCLI_DECODE_CORRUPT:
      ghcli_request_fail(r, GHCLI_ERR_CORRUPT, GHCLI_CAUSE_CONTENT, NULL);
      break;
    case GHCLI_DECODE_SIZE:
      ghcli_request_fail(r, GHCLI_ERR_LIMIT, GHCLI_CAUSE_LIMIT, "max_content_bytes");
      break;
    case GHCLI_DECODE_RATIO:
      ghcli_request_fail(r, GHCLI_ERR_LIMIT, GHCLI_CAUSE_LIMIT, "max_decoded_ratio");
      break;
    case GHCLI_DECODE_MEMORY:
      ghcli_request_fail(r, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
      break;
    case GHCLI_DECODE_INTERNAL:
      ghcli_request_fail(r, GHCLI_ERR_INTERNAL, GHCLI_CAUSE_INTERNAL, NULL);
      break;
    }
  } while (r->more && !r->ended);
  r->pumping = 0;
}

// The head of the response that is the application's.
static void tell_final(GHCLI_Request * r, const GHCLI_EngineHead * head) {
  if (r->timing.first_byte_ms == 0) { // one that a cache gave
    r->timing.first_byte_ms = so_long(r);
  }
  GHCLI_Head told = *head;
  GHCLI_Coding codings[GHCLI_CODINGS_MAX];
  const int is_head =
      r->ask.method_len == 4 && memcmp(r->ask.method, "HEAD", 4) == 0;
  const size_t count = !r->decode || is_head || head->status == 204 ||
          head->status == 206 || head->status == 304
      ? 0
      : ghcli_codings_of(head->fields, codings);
  if (count > 0) {
    const GHCLI_Client * c = r->client;
    if (ghcli_decoder_create(c->alloc, c->codings, codings, count,
            r->set->limits.max_content_bytes, r->set->limits.max_decoded_ratio,
            &r->decoder) != GHCLI_OK) {
      ghcli_request_fail(r, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
      return;
    }
    told.decoded = 1;
  }
  if (r->tunnel != NULL) {
    give_turns(r); // It is open, or it failed.
    if (r->stream.tunnel) {
      r->tunnel->open = 1;
      r->total_at = GHCLI_NO_DEADLINE;
      r->streams = 1;
    }
  }
  if (r->handler.on_head != NULL && heard(r)) {
    r->handler.on_head(r->user, r, &told);
  }
  // It opened while the client was being drained.
  if (r->tunnel != NULL && r->tunnel->open && r->drain_at != GHCLI_NO_DEADLINE &&
      heard(r)) {
    r->tunnel->use.going(r->user);
  }
}

static GHCLI_CookieUse cookie_use(const GHCLI_Request * r) {
  return (GHCLI_CookieUse){.site = r->site,
      .navigation = r->navigation,
      .method = r->tunnel != NULL ? "GET" : r->ask.method}; // whatever asks for the tunnel
}

// Remember what the response of a server says for later requests, whatever becomes of this
// one: sections 5.3 of the draft on cookies and 8.1 of RFC 6797. 0 when that failed, which
// was said.
static int remember(GHCLI_Request * r, const GHTTP_Headers * fields) {
  const GHCLI_Client * c = r->client;
  GHCLI_Result result = GHCLI_OK;
  GHTTP_Field f;
  if (c->cookies != NULL) {
    const GHCLI_CookieUse use = cookie_use(r);
    for (size_t at = ghttp_headers_find(fields, "set-cookie", 0);
         at != GHTTP_HEADERS_NPOS && result != GHCLI_ERR_OOM &&
         ghttp_headers_at(fields, at, &f) == GHTTP_OK;
         at = ghttp_headers_find(fields, "set-cookie", at + 1)) {
      result = ghcli_cookies_receive(c->cookies, r->url, f.value, f.value_len, &use);
    }
  }
  if (c->hsts != NULL && result != GHCLI_ERR_OOM && r->url->scheme == GHCLI_SCHEME_HTTPS) {
    // Only the first counts.
    const size_t at = ghttp_headers_find(fields, "strict-transport-security", 0);
    if (at != GHTTP_HEADERS_NPOS && ghttp_headers_at(fields, at, &f) == GHTTP_OK) {
      result = ghcli_hsts_receive(c->hsts, r->url, f.value, f.value_len);
    }
  }
  if (result == GHCLI_ERR_OOM) {
    ghcli_request_fail(r, result, GHCLI_CAUSE_MEMORY, NULL);
    return 0;
  }
  return 1; // What was refused is no matter of this request's.
}

static void tell_head(void * user, const GHCLI_EngineHead * head) {
  GHCLI_Request * r = user;
  enter(r);
  r->status = head->status;
  if (r->timing.first_byte_ms == 0) {
    r->timing.first_byte_ms = so_long(r);
  }
  r->phase = GHCLI_PHASE_RECEIVING;
  ghcli_link_heard(r->link, head->fields);
  if (head->status == 425 && r->sent_early) {
    // Too Early (RFC 8470 section 5.2): it did nothing, and goes after a handshake.
    r->no_early = 1;
    r->plan = GHCLI_RETRY_AGAIN;
    (void)ghcli_engine_cancel(&r->stream, ghcli_now_ms());
    leave(r);
    return;
  }
  if (head->status == 407 && r->route.forward) {
    if (r->why_cause == GHCLI_CAUSE_NONE && heard(r)) {
      answer_proxy(r, head);
    }
    leave(r);
    return;
  }
  if (!remember(r, head->fields) || (head->status != 401 && !learn(r, head->fields))) {
    leave(r);
    return;
  }
  if (ghcli_cached_head(r, head)) {
    leave(r);
    return;
  }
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
  } else if (!answer(r, head) && !redirect(r, head)) {
    tell_final(r, head);
  }
  leave(r);
}

static void tell_content(void * user, const uint8_t * data, size_t len) {
  GHCLI_Request * r = user;
  enter(r);
  if (r->proxy_said) {
    take_proxy_content(r, data, len);
  } else if (r->next.to != NULL) {
    // Of a redirect that is kept: nobody is told it.
    ghcli_cached_content(r, data, len);
    if (ghcli_cached_writing(r)) {
      (void)ghcli_engine_consume(&r->stream, ghcli_now_ms(), len);
    } else {
      (void)ghcli_engine_cancel(&r->stream, ghcli_now_ms());
    }
  } else {
    // Unless a stored response is being given while the stream that led to it ends.
    r->content_received += len;
    ghcli_cached_content(r, data, len);
    ghcli_request_tell_content(r, data, len);
  }
  leave(r);
}

void ghcli_request_tell_content(GHCLI_Request * r, const uint8_t * data, size_t len) {
  if (r->decoder != NULL) {
    if (ghcli_decoder_give(r->decoder, data, len) != GHCLI_OK) {
      ghcli_request_fail(r, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
    } else {
      pump(r);
      if (ghcli_decoder_keep(r->decoder) != GHCLI_OK) {
        ghcli_request_fail(r, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
      }
    }
  } else if (r->handler.on_content != NULL && heard(r)) {
    r->content_told += len;
    r->handler.on_content(r->user, r, data, len);
  } else if (ghcli_cached_replaying(r)) {
    (void)ghcli_cached_consume(r, len);
  } else {
    (void)ghcli_engine_consume(&r->stream, ghcli_now_ms(), len);
  }
}

static void tell_trailers(void * user, const GHTTP_Headers * trailers) {
  GHCLI_Request * r = user;
  enter(r);
  if (r->proxy_said || !learn(r, trailers) || r->next.to != NULL) {
    leave(r);
    return;
  }
  if (r->decoder != NULL) {
    if (ghcli_fields_copy(r->client->alloc, trailers, &r->trailers) != GHCLI_OK) {
      ghcli_request_fail(r, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
    }
  } else if (r->handler.on_trailers != NULL && heard(r)) {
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
  r->content_sent += taken;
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
  r->early_went = r->sent_early && l != NULL && l->wrote_early;
  // The server took up another version of HTTP than what went early was written in, or
  // could not be sent it again: it goes anew, after a handshake.
  if (r->sent_early && l != NULL && l->early_lost && r->status == 0 && r->plan == GHCLI_RETRY_STOP &&
      r->why_cause == GHCLI_CAUSE_NONE) {
    r->no_early = 1;
    r->plan = GHCLI_RETRY_AGAIN;
  }
  ghcli_link_done(l);
  // Given up for what the response said, it did not fail.
  const int moved_on = r->dropped || r->plan != GHCLI_RETRY_STOP || r->next.to != NULL;
  attempt_over(r, 1,
      end->cause != GHCLI_CAUSE_CANCELED ? end->cause
          : r->why_cause != GHCLI_CAUSE_NONE ? r->why_cause
          : moved_on                     ? GHCLI_CAUSE_NONE
                                         : end->cause,
      end->processed);
  if (end->result == GHCLI_OK && r->why_cause == GHCLI_CAUSE_NONE &&
      r->plan == GHCLI_RETRY_STOP) {
    ghcli_cached_end(r);
  }
  if (r->dropped) {
    // A stored response took its place, or it is asked again without conditions.
    r->dropped = 0;
    if (r->plan != GHCLI_RETRY_STOP) {
      again(r, r->plan);
    } else {
      ghcli_cached_step(r);
    }
  } else if (end->cause == GHCLI_CAUSE_CANCELED && r->why_cause != GHCLI_CAUSE_NONE) {
    if (!ghcli_cached_failed(r, r->why_cause)) {
      finish(r, r->why, r->why_cause, end->processed, r->why_setting, 0);
    }
  } else if (r->proxy_said) {
    r->proxy.content_cut = end->result != GHCLI_OK;
    finish(r, GHCLI_ERR_REFUSED, GHCLI_CAUSE_PROXY_AUTH, end->processed, NULL, 0);
  } else if (r->next.to != NULL) {
    follow(r);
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
    if (how == GHCLI_RETRY_STOP && ghcli_request_is_tunnel(r) && heard(r)) {
      // What came may wait to be read, so the one that reads it says when it is over.
      r->over_there = 1;
      r->there = *end;
      r->worst = GHCLI_PROCESSED_YES;
      r->tunnel->use.over(r->user, end->result, end->cause, end->setting);
    } else if (how == GHCLI_RETRY_STOP && r->decoder != NULL) {
      // Some of the content may wait to be read.
      r->over_there = 1;
      r->there = *end;
      r->worst = end->processed > r->worst ? end->processed : r->worst;
      if (end->result == GHCLI_OK) {
        ghcli_decoder_end(r->decoder);
      }
      pump(r);
    } else if (how == GHCLI_RETRY_STOP) {
      if (end->result == GHCLI_OK || !ghcli_cached_failed(r, end->cause)) {
        finish(r, end->result, end->cause, end->processed, end->setting, end->code);
      }
    } else {
      r->worst = end->processed > r->worst ? end->processed : r->worst;
      again(r, how);
    }
  }
  leave(r);
}

// ---- For cached.c ----------------------------------------------------------------------

void ghcli_request_attempt(GHCLI_Request * r) {
  attempt(r, GNIO_POOL_ANY);
}

void ghcli_request_finish(GHCLI_Request * r, GHCLI_Result result, GHCLI_Cause cause,
    GHCLI_Processed processed) {
  finish(r, result, cause, processed, NULL, 0);
}

void ghcli_request_tell_head(GHCLI_Request * r, const GHCLI_EngineHead * head) {
  tell_final(r, head);
}

int ghcli_request_redirects(GHCLI_Request * r, const GHCLI_EngineHead * head) {
  const GHCLI_Processed worst = r->worst;
  if (!redirect(r, head)) {
    return 0;
  }
  r->worst = worst; // No server did anything.
  if (r->next.to != NULL) {
    follow(r); // There is no stream to end first.
  }
  return 1;
}

void ghcli_request_stored_end(GHCLI_Request * r) {
  if (r->decoder == NULL) {
    finish(r, GHCLI_OK, GHCLI_CAUSE_NONE, GHCLI_PROCESSED_NO, NULL, 0);
    return;
  }
  r->over_there = 1;
  r->there = (GHCLI_EngineEnd){.result = GHCLI_OK, .processed = GHCLI_PROCESSED_NO};
  ghcli_decoder_end(r->decoder);
  pump(r);
}

void ghcli_request_drop_attempt(GHCLI_Request * r) {
  r->dropped = 1;
  r->worst = GHCLI_PROCESSED_YES;
  (void)ghcli_engine_cancel(&r->stream, ghcli_now_ms());
}

void ghcli_request_hold(GHCLI_Request * r) {
  ref(r);
}

void ghcli_request_let_go(GHCLI_Request * r) {
  unref(r);
}

static const GHCLI_EngineHandler HANDLER = {.on_interim = tell_interim,
    .on_head = tell_head,
    .on_content = tell_content,
    .on_trailers = tell_trailers,
    .on_room = tell_room,
    .on_end = tell_end};

// ---- A tunnel's -------------------------------------------------------------------------

int ghcli_request_is_tunnel(const GHCLI_Request * r) {
  return r->tunnel != NULL && r->tunnel->open;
}

void ghcli_request_alarm(GHCLI_Request * r, uint64_t at_ms) {
  r->tunnel->alarm_at = at_ms;
}

void ghcli_request_cut_tunnel(GHCLI_Request * r) {
  if (r->stream.engine != NULL) {
    GHCLI_Link * l = r->link;
    ghcli_link_enter(l);
    (void)ghcli_engine_cancel(&r->stream, ghcli_now_ms());
    ghcli_link_leave(l);
  }
}

void ghcli_request_close_tunnel(GHCLI_Request * r, GHCLI_Result result,
    GHCLI_Cause cause, const char * setting) {
  if (r->over_there) {
    finish(r, result, cause, GHCLI_PROCESSED_YES, setting, r->there.code);
  }
}

// Whether a tunnel can be asked for on the connection it was given. If not the connection
// goes back, and it looks for another or waits.
static int may_ask(GHCLI_Request * r, GHCLI_Link * l) {
  Tunnel * t = r->tunnel;
  const int http2 = l->protocol == GHCLI_PROTOCOL_HTTP2;
  if (t->looking && !(http2 && ghcli_engine_tunnels(l->engine) == 1)) {
    t->http1 = 1;
    ghcli_link_decline(l);
    attempt(r, GNIO_POOL_ANY);
    return 0;
  }
  if (!http2 && !take_address(r, l)) {
    ghcli_link_decline(l);
    return 0;
  }
  r->ask.method = http2 ? "CONNECT" : "GET"; // which an answer to a challenge is made for
  r->ask.method_len = strlen(r->ask.method);
  return 1;
}

// Add what asks for it. 0 when that failed, which was said.
static int ask_for_tunnel(GHCLI_Request * r, const GHCLI_Link * l,
    GHCLI_EngineField * fields, GHCLI_EngineRequest * q) {
  const GHCLI_Field * own = NULL;
  size_t count = 0;
  GHCLI_Result result = r->tunnel->use.ask(
      r->user, l->protocol == GHCLI_PROTOCOL_HTTP2, &own, &count);
  if (result == GHCLI_OK && count > GHCLI_TUNNEL_FIELDS_MAX) {
    result = GHCLI_ERR_INTERNAL;
  }
  if (result != GHCLI_OK) {
    ghcli_request_fail(r, result,
        result == GHCLI_ERR_OOM ? GHCLI_CAUSE_MEMORY : GHCLI_CAUSE_INTERNAL, NULL);
    return 0;
  }
  if (count > 0) {
    memcpy(fields + q->field_count, own, count * sizeof *own);
    q->field_count += count;
  }
  q->upgrade = r->tunnel->use.protocol;
  return 1;
}

static void on_wake(GCU_Loop_Op * op, void * user) {
  (void)op;
  GHCLI_Request * r = user;
  (void)GCU_MUTEX_LOCK(r->client->lock);
  r->tunnel->woken = 0;
  (void)GCU_MUTEX_UNLOCK(r->client->lock);
  enter(r);
  if (!r->ended && r->tunnel->turn_until != 0) {
    attempt(r, GNIO_POOL_ANY);
  }
  leave(r);
  unref(r);
}

// The client's lock is held, and the request is waiting, so it has not ended.
static void wake(void * user) {
  GHCLI_Request * r = user;
  Tunnel * t = r->tunnel;
  if (!t->woken) {
    ref(r);
    t->woken = 1;
    if (gcu_loop_post(r->loop, &t->wake) != GCU_LOOP_OK) {
      t->woken = 0; // It looks by itself.
      (void)gcu_atomic_int_fetch_sub(&r->refs, 1); // never the last: its run has one
    }
  }
}

// ---- Its connection ---------------------------------------------------------------------

// The cookies that go where the request goes now, unless it has a field of its own: made anew
// for each attempt, since a response may have brought one. 0 when that failed, which was said.
static int say_cookies(GHCLI_Request * r, char ** out_value, size_t * out_len) {
  GHCLI_Client * c = r->client;
  for (size_t i = 0; c->cookies != NULL && i < r->ask.field_count; i++) {
    const GHCLI_EngineField * f = &r->ask.fields[i];
    if (ghcli_state_is_word(f->name, f->name_len, "cookie")) {
      return 1;
    }
  }
  const GHCLI_CookieUse use = cookie_use(r);
  if (c->cookies != NULL &&
      ghcli_cookies_say(c->cookies, r->url, &use, ghcli_state_now(), c->alloc, out_value,
          out_len) != GHCLI_OK) {
    ghcli_request_fail(r, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
    return 0;
  }
  return 1;
}

// Add what the application says of the trace, after the fields that @p q has. 0 when a value
// is none, and the request is to fail.
static int say_trace(
    GHCLI_Request * r, GHCLI_EngineField * fields, GHCLI_EngineRequest * q) {
  if (r->handler.on_sending == NULL || !heard(r)) {
    return 1;
  }
  GHCLI_Trace trace = {NULL, NULL};
  r->handler.on_sending(r->user, r, r->attempts + 1, &trace);
  const char * names[] = {"traceparent", "tracestate"};
  const char * values[] = {trace.parent, trace.state};
  for (size_t i = 0; i < 2; i++) {
    if (values[i] == NULL || has_field(q, names[i])) {
      continue;
    }
    const size_t name_len = strlen(names[i]);
    const size_t len = strlen(values[i]);
    if (!ghttp_field_is_sendable(names[i], name_len, values[i], len)) {
      return 0;
    }
    fields[q->field_count++] =
        (GHCLI_EngineField){names[i], name_len, values[i], len, 0};
  }
  return 1;
}

static void start_on(GHCLI_Request * r, GHCLI_Link * l) {
  ghcli_link_enter(l);
  if (r->tunnel != NULL && !may_ask(r, l)) {
    ghcli_link_leave(l);
    return;
  }
  if (!say_who(r)) {
    ghcli_link_decline(l);
    ghcli_link_leave(l);
    return;
  }
  GHCLI_EngineRequest q = r->ask;
  // fill() left room for all of them.
  GHCLI_EngineField * fields = (GHCLI_EngineField *)(uintptr_t)q.fields;
  if (r->tunnel != NULL && !ask_for_tunnel(r, l, fields, &q)) {
    ghcli_link_decline(l);
    ghcli_link_leave(l);
    return;
  }
  if (r->who.answer.value != NULL) {
    fields[q.field_count++] = (GHCLI_EngineField){
        "Authorization", 13, r->who.answer.value, r->who.answer.len, 1};
  }
  if (r->route.forward) {
    q.target = r->absolute; // RFC 9112 section 3.2.2
    q.target_len = r->absolute_len;
  }
  if (r->route.forward && r->proxy_who.answer.value != NULL) {
    fields[q.field_count++] = (GHCLI_EngineField){"Proxy-Authorization", 19,
        r->proxy_who.answer.value, r->proxy_who.answer.len, 1};
  }
  char * cookies = NULL;
  size_t cookies_len = 0;
  if (!say_cookies(r, &cookies, &cookies_len)) {
    ghcli_link_decline(l);
    ghcli_link_leave(l);
    return;
  }
  if (cookies != NULL) {
    fields[q.field_count++] = (GHCLI_EngineField){"Cookie", 6, cookies, cookies_len, 1};
  }
  if (!say_trace(r, fields, &q)) {
    if (cookies != NULL) {
      (void)gsec_wipe(cookies, cookies_len);
      gcu_allocator_free(r->client->alloc, cookies);
    }
    ghcli_link_decline(l);
    ghcli_link_leave(l);
    ghcli_request_fail(r, GHCLI_ERR_INVALID, GHCLI_CAUSE_INTERNAL, "on_sending");
    return;
  }
  r->link = l;
  r->reused = gnio_pool_place_uses(l->place) > 1;
  r->timing.queued_ms = so_long(r);
  r->timing.dial_ms = r->reused ? 0 : l->report.duration_ms;
  r->timing.tls_ms = r->reused ? 0 : l->tls_ms;
  r->phase = GHCLI_PHASE_SENDING;
  // What has been added for this time may say who is asking, though the request did not.
  if (l->writing_early && may_go_early(r) &&
      (r->early == GHCLI_EARLY_ALWAYS || (!says_who(&q) && !l->early_identified))) {
    l->early_allowed = 1;
    r->sent_early = 1;
  }
  const GHCLI_Result begun = ghcli_link_begin(l, &r->stream, &HANDLER, r, &q);
  if (cookies != NULL) {
    (void)gsec_wipe(cookies, cookies_len);
    gcu_allocator_free(r->client->alloc, cookies);
  }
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
    count(r, &r->client->stats.attempts);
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
    r->timing.queued_ms = so_long(r);
    if (l != NULL) {
      r->timing.dial_ms = l->report.duration_ms;
      r->timing.tls_ms = l->tls_ms;
    }
    attempt_over(r, 0, l != NULL ? l->cause : GHCLI_CAUSE_INTERNAL, GHCLI_PROCESSED_NO);
    if (l != NULL && l->cause != GHCLI_CAUSE_NONE) {
      r->phase = l->phase;
      ghcli_request_fail(r, l->why, l->cause, l->setting);
    } else if (result == GNIO_ERR_OOM) {
      ghcli_request_fail(r, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
    } else {
      ghcli_request_fail(r, GHCLI_ERR_INTERNAL, GHCLI_CAUSE_INTERNAL, NULL);
    }
    break;
  case GNIO_POOL_NONE:
    r->tunnel->http1 = 1;
    attempt(r, GNIO_POOL_ANY);
    break;
  case GNIO_POOL_TIMED_OUT:
    r->timing.queued_ms = so_long(r);
    attempt_over(r, 0, GHCLI_CAUSE_TIMEOUT, GHCLI_PROCESSED_NO);
    ghcli_request_fail(r, GHCLI_ERR_IO, GHCLI_CAUSE_TIMEOUT, "pool_wait_ms");
    break;
  case GNIO_POOL_DRAINING:
    ghcli_request_fail(r, GHCLI_ERR_REFUSED, GHCLI_CAUSE_DRAINING, NULL);
    break;
  default: // Its loop is being destroyed, or its client.
    ghcli_request_fail(r, GHCLI_ERR_IO, GHCLI_CAUSE_CANCELED, NULL);
    break;
  }
  leave(r);
}

// ---- The timer ----------------------------------------------------------------------------

static void arm(GHCLI_Request * r) {
  uint64_t at = r->total_at < r->retry_at ? r->total_at : r->retry_at;
  if (r->drain_at < at) {
    at = r->drain_at;
  }
  if (r->tunnel != NULL && r->tunnel->alarm_at < at) {
    at = r->tunnel->alarm_at;
  }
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
    } else if (now >= r->drain_at) {
      r->drain_at = GHCLI_NO_DEADLINE;
      ghcli_request_fail(r, GHCLI_ERR_REFUSED, GHCLI_CAUSE_DRAINING, NULL);
    } else if (now >= r->total_at) {
      ghcli_request_fail(r, GHCLI_ERR_IO, GHCLI_CAUSE_TIMEOUT, "request_ms");
    } else if (now >= r->retry_at) {
      attempt(r, GNIO_POOL_ANY);
    } else if (r->tunnel != NULL && now >= r->tunnel->alarm_at) {
      r->tunnel->alarm_at = GHCLI_NO_DEADLINE;
      if (heard(r)) {
        r->tunnel->use.alarm(r->user);
      }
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

// Go to `https:` if the host wants that. 0 when it cannot, which was said.
static int upgrade(GHCLI_Request * r) {
  GHCLI_Client * c = r->client;
  if (!ghcli_hsts_applies(c->hsts, r->url)) {
    return 1;
  }
  if (r->set->tls == NULL) {
    ghcli_request_fail(r, GHCLI_ERR_UNSUPPORTED, GHCLI_CAUSE_INSECURE, NULL);
    return 0;
  }
  GHCLI_Url * to = NULL;
  GHCLI_Result result = ghcli_hsts_upgrade(r->url, c->alloc, &to);
  if (result == GHCLI_OK && (result = set_place(r, to)) != GHCLI_OK) {
    ghcli_url_free(to);
  }
  if (result != GHCLI_OK) {
    ghcli_request_fail(r, result,
        result == GHCLI_ERR_OOM ? GHCLI_CAUSE_MEMORY : GHCLI_CAUSE_LIMIT, NULL);
    return 0;
  }
  return 1;
}

static void begin(GHCLI_Request * r) {
  GHCLI_Client * c = r->client;
  r->begun = 1;
  r->started_at = ghcli_now_ms();
  r->drain_at = GHCLI_NO_DEADLINE;
  const int draining = enlist(r);
  const uint64_t total = r->request_ms;
  const uint64_t now = ghcli_now_ms();
  r->total_at = total >= GHCLI_NO_DEADLINE - now ? GHCLI_NO_DEADLINE : now + total;
  if (!upgrade(r)) {
    return;
  }
  if (r->set->allow != NULL && !r->set->allow(r->set->allow_user, r->url)) {
    ghcli_request_fail(r, GHCLI_ERR_REFUSED, GHCLI_CAUSE_POLICY, NULL);
    return;
  }
  (void)GCU_MUTEX_LOCK(c->lock);
  if (r->check_only) {
    c->stats.cache_checks++;
  } else {
    c->stats.requests++;
  }
  ghcli_budget_request(&c->retries, now);
  (void)GCU_MUTEX_UNLOCK(c->lock);
  if (draining) {
    ghcli_request_fail(r, GHCLI_ERR_REFUSED, GHCLI_CAUSE_DRAINING, NULL);
    return;
  }
  r->phase = GHCLI_PHASE_QUEUED;
  arrive(r);
}

// ---- Between threads ---------------------------------------------------------------------------------

// The client is being drained, and the request is under way.
static void drain_now(GHCLI_Request * r) {
  if (r->stream.engine == NULL && !r->over_there && !ghcli_cached_replaying(r)) {
    // It waits for something: it has not been sent, or is not to be again.
    ghcli_request_fail(r, GHCLI_ERR_REFUSED, GHCLI_CAUSE_DRAINING, NULL);
    return;
  }
  (void)GCU_MUTEX_LOCK(r->client->lock);
  r->drain_at = r->client->drain_at;
  (void)GCU_MUTEX_UNLOCK(r->client->lock);
  if (r->tunnel != NULL && r->tunnel->open && heard(r)) {
    r->tunnel->use.going(r->user);
  }
}

static void on_post(GCU_Loop_Op * op, void * user) {
  GHCLI_Request * r = user;
  (void)GCU_MUTEX_LOCK(r->lock);
  r->posted = 0;
  const int drain = r->drain;
  r->drain = 0;
  const int canceled = r->canceled || op->result.status != GCU_LOOP_OK;
  (void)GCU_MUTEX_UNLOCK(r->lock);
  enter(r);
  if (canceled) {
    ghcli_request_fail(r, GHCLI_ERR_IO, GHCLI_CAUSE_CANCELED, NULL);
  } else if (!r->begun && !r->ended) {
    begin(r);
  } else if (drain && !r->ended) {
    drain_now(r);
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

void ghcli_request_post_drain(GHCLI_Request * r) {
  (void)GCU_MUTEX_LOCK(r->lock);
  r->drain = 1;
  (void)post(r); // A loop that takes nothing is going, and so is the request.
  (void)GCU_MUTEX_UNLOCK(r->lock);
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
      r->content_sent += *out_taken;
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
      r->content_sent += taken;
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
  if (r->decoder != NULL) {
    if (len > r->unread) {
      return GHCLI_ERR_INVALID;
    }
    enter(r);
    r->unread -= len;
    pump(r);
    ghcli_cached_step(r);
    leave(r);
    return GHCLI_OK;
  }
  if (ghcli_cached_replaying(r)) {
    enter(r);
    const int taken = ghcli_cached_consume(r, len);
    ghcli_cached_step(r);
    leave(r);
    return taken ? GHCLI_OK : GHCLI_ERR_INVALID;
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

// Whether a field has the name @p name, which is in lower case.
static int is_named(const GHCLI_Field * f, const char * name) {
  if (f->name_len != strlen(name)) {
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
  GHCLI_EngineRequest * q = &r->ask;
  // The fields come first, where the block is aligned for them.
  size_t count = o->field_count;
  const char * agent = r->set->user_agent;
  int own = agent[0] != '\0';
  int decode = !o->as_sent;
  r->own_answer = 0;
  for (size_t i = 0; i < o->field_count; i++) {
    own = own && !is_named(&o->fields[i], "user-agent");
    decode = decode && !is_named(&o->fields[i], "accept-encoding") &&
        !is_named(&o->fields[i], "range");
    r->own_answer = r->own_answer || is_named(&o->fields[i], "authorization");
  }
  r->decode = decode;
  count += (own ? 1 : 0) + (decode ? 1 : 0);
  GHCLI_EngineField * fields = (GHCLI_EngineField *)(void *)b->base;
  // And three that say who asks, what asks for a tunnel (see start_on()), two that ask
  // about a stored response (see cached.c), and two of a trace (see say_trace()).
  b->at += (count + 7 + (r->tunnel ? GHCLI_TUNNEL_FIELDS_MAX : 0)) * sizeof *fields;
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
    fields[o->field_count] = (GHCLI_EngineField){
        "User-Agent", 10, agent, strlen(agent), 0};
  }
  if (decode && fields != NULL) {
    fields[count - 1] = (GHCLI_EngineField){"Accept-Encoding", 15, GHCLI_ACCEPT_ENCODING,
        sizeof GHCLI_ACCEPT_ENCODING - 1, 0};
  }
  q->fields = fields;
  q->field_count = count;
  const char * method = o->method ? o->method : "GET";
  q->method_len = strlen(method);
  q->method = put(b, method, q->method_len + 1); // with its zero, for on_redirect
  if (o->content_kind == GHCLI_CONTENT_BYTES) {
    r->body_len = (size_t)o->content_length;
    r->body = (const uint8_t *)put(b, o->content, r->body_len);
  }
}

static int options_are_whole(const GHCLI_RequestOptions * o) {
  if (o == NULL || o->url == NULL || o->handler.on_end == NULL ||
      (o->fields == NULL && o->field_count != 0) ||
      (unsigned)o->protocol > GHCLI_PROTOCOL_HTTP2 ||
      (unsigned)o->early_data > GHCLI_EARLY_ALWAYS ||
      o->field_count >= SIZE_MAX / sizeof(GHCLI_EngineField) / 2) {
    return 0;
  }
  for (size_t i = 0; i < o->field_count; i++) {
    const GHCLI_Field * f = &o->fields[i];
    if (f->name == NULL || (f->value == NULL && f->value_len != 0) ||
        is_named(f, "proxy-authorization")) {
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
  GHCLI_Url * url = NULL;
  GHCLI_Result result =
      ghcli_redirect_with_fragment(o->url, o->url, c->alloc, &url);
  if (result == GHCLI_OK && (result = set_place(r, url)) != GHCLI_OK) {
    ghcli_url_free(url);
  }
  if (result == GHCLI_OK && o->site != NULL) {
    result = ghcli_redirect_with_fragment(o->site, o->site, c->alloc, &r->site);
  }
  if (result != GHCLI_OK) {
    return result;
  }
  r->navigation = o->navigation != 0;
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
  r->route.protocol = r->protocol;
  r->early = o->early_data;
  // A tunnel is not an exchange, and HTTP/1.1's engine refuses it too.
  const int tunnel = q->method_len == 7 && memcmp(q->method, "CONNECT", 7) == 0;
  return tunnel || !ghcli_engine_request_is_good(q) ? GHCLI_ERR_INVALID : GHCLI_OK;
}

static GHCLI_Result create(GHCLI_Client * client, const GHCLI_RequestOptions * options,
    const GHCLI_TunnelUse * use, GHCLI_Request ** out_request) {
  if (client == NULL || out_request == NULL || !options_are_whole(options)) {
    return GHCLI_ERR_INVALID;
  }
  GHCLI_Settings * set = ghcli_settings_take(client);
  if (options->url->scheme != GHCLI_SCHEME_HTTP && set->tls == NULL) {
    ghcli_settings_release(set);
    return GHCLI_ERR_UNSUPPORTED;
  }
  GHCLI_Timeouts timeouts = set->timeouts;
  if (options->request_ms != 0) {
    timeouts.request_ms = options->request_ms;
  }
  const GHCLI_RedirectPolicy * rules =
      options->redirect ? options->redirect : &set->redirect;
  if (ghcli_timeouts_validate(&timeouts, NULL) != GHCLI_OK ||
      ghcli_redirect_policy_validate(rules, NULL) != GHCLI_OK) {
    ghcli_settings_release(set);
    return GHCLI_ERR_INVALID;
  }
  GHCLI_Request * r = gcu_allocator_calloc(client->alloc, 1, sizeof *r);
  if (r == NULL) {
    ghcli_settings_release(set);
    return GHCLI_ERR_OOM;
  }
  if (GCU_MUTEX_CREATE(r->lock) != 0) {
    gcu_allocator_free(client->alloc, r);
    ghcli_settings_release(set);
    return GHCLI_ERR_OOM;
  }
  (void)gcu_atomic_size_fetch_add(&client->request_count, 1);
  r->client = client;
  r->set = set;
  gcu_atomic_int_init(&r->refs, 1);
  gcu_atomic_int_init(&r->silent, 0);
  r->handler = options->handler;
  r->user = options->user;
  r->request_ms = timeouts.request_ms;
  r->once = options->once != 0;
  r->redirect = *rules;
  r->credentials = ghcli_credentials_ref(
      options->credentials ? options->credentials : client->credentials);
  r->protocol =
      options->protocol != GHCLI_PROTOCOL_ANY ? options->protocol : set->protocol;
  r->retry_at = GHCLI_NO_DEADLINE;
  r->total_at = GHCLI_NO_DEADLINE;
  r->ruled = set->ruled || options->address_rule != NULL;
  r->rule.allow = set->ruled ? set->rule.allow : GNIO_ADDRESS_ALL;
  if (options->address_rule != NULL) {
    r->rule.allow &= options->address_rule->allow;
  }
  gcu_loop_op_init(&r->post, on_post, r);
  gcu_loop_op_init(&r->timer, on_timer, r);
  GHCLI_Result result = GHCLI_OK;
  if (use != NULL) {
    Tunnel * t = gcu_allocator_calloc(client->alloc, 1, sizeof *t);
    r->tunnel = t;
    if (t == NULL) {
      result = GHCLI_ERR_OOM;
    } else {
      t->use = *use;
      t->alarm_at = GHCLI_NO_DEADLINE;
      t->by_name.wake = t->by_address.wake = wake;
      t->by_name.user = t->by_address.user = r;
      gcu_loop_op_init(&t->wake, on_wake, r);
    }
  }
  if (result == GHCLI_OK) {
    result = prepare(r, options);
  }
  if (result != GHCLI_OK) {
    unref(r);
    return result;
  }
  *out_request = r;
  return GHCLI_OK;
}

GHCLI_Result ghcli_request_create(GHCLI_Client * client,
    const GHCLI_RequestOptions * options, GHCLI_Request ** out_request) {
  return create(client, options, NULL, out_request);
}

GHCLI_Result ghcli_request_create_tunnel(GHCLI_Client * client,
    const GHCLI_RequestOptions * options, const GHCLI_TunnelUse * use,
    GHCLI_Request ** out_request) {
  return create(client, options, use, out_request);
}

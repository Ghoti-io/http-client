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
 * What the engines of both versions share; see engine.h.
 */

#include <ghoti.io/http-client/macros.h>

#include "engine.h"

#include <ghoti.io/cutil/allocator.h>

#include <string.h>

// ---- Streams ------------------------------------------------------------------

static void link_stream(GHCLI_Engine * e, GHCLI_EngineStream * s) {
  s->next = e->streams;
  s->previous = NULL;
  if (s->next != NULL) {
    s->next->previous = s;
  }
  e->streams = s;
  e->stream_count++;
}

static void unlink_stream(GHCLI_Engine * e, GHCLI_EngineStream * s) {
  if (s->previous != NULL) {
    s->previous->next = s->next;
  } else {
    e->streams = s->next;
  }
  if (s->next != NULL) {
    s->next->previous = s->previous;
  }
  e->stream_count--;
}

// The stream's memory may be gone when a call to its handler returns, so what
// happened to it is kept here and not in it.
static void watch(GHCLI_EngineStream * s, GHCLI_EngineWatch * w) {
  w->ended = 0;
  w->outer = s->watch;
  s->watch = w;
}

static int unwatch(GHCLI_EngineStream * s, const GHCLI_EngineWatch * w) {
  if (w->ended) {
    return 0;
  }
  s->watch = w->outer;
  return 1;
}

void ghcli_engine_report_end(
    GHCLI_EngineStream * s, const GHCLI_EngineEnd * end) {
  GHCLI_Engine * e = s->engine;
  if (e == NULL) {
    return;
  }
  GHCLI_EngineEnd told = *end;
  if (told.result == GHCLI_OK && s->phase == GHCLI_ENGINE_PHASE_WAITING) {
    // A response without a head is none.
    e->internal_errors++;
    told.result = GHCLI_ERR_INTERNAL;
    told.cause = GHCLI_CAUSE_INTERNAL;
    told.processed = GHCLI_PROCESSED_MAYBE;
  }
  if (s->phase != GHCLI_ENGINE_PHASE_WAITING) {
    told.processed = GHCLI_PROCESSED_YES;
  }
  unlink_stream(e, s);
  for (GHCLI_EngineWatch * w = s->watch; w != NULL; w = w->outer) {
    w->ended = 1;
  }
  const GHCLI_EngineHandler * handler = s->handler;
  void * user = s->user;
  memset(s, 0, sizeof *s);
  handler->on_end(user, &told);
}

// A protocol's code broke the order of the reports: fail the request rather than
// pass on something its handler does not expect.
static int out_of_order(GHCLI_EngineStream * s) {
  GHCLI_Engine * e = s->engine;
  if (e == NULL) {
    return 0;
  }
  e->internal_errors++;
  (void)e->ops->cancel(e, s);
  const GHCLI_EngineEnd end = {.result = GHCLI_ERR_INTERNAL,
      .cause = GHCLI_CAUSE_INTERNAL,
      .processed = GHCLI_PROCESSED_MAYBE};
  ghcli_engine_report_end(s, &end);
  return 0;
}

int ghcli_engine_report_interim(
    GHCLI_EngineStream * s, const GHCLI_EngineHead * head) {
  if (s->phase != GHCLI_ENGINE_PHASE_WAITING) {
    return out_of_order(s);
  }
  GHCLI_EngineWatch w;
  watch(s, &w);
  s->handler->on_interim(s->user, head);
  return unwatch(s, &w);
}

int ghcli_engine_report_head(
    GHCLI_EngineStream * s, const GHCLI_EngineHead * head) {
  if (s->phase != GHCLI_ENGINE_PHASE_WAITING) {
    return out_of_order(s);
  }
  s->phase = GHCLI_ENGINE_PHASE_CONTENT;
  GHCLI_EngineWatch w;
  watch(s, &w);
  s->handler->on_head(s->user, head);
  return unwatch(s, &w);
}

int ghcli_engine_report_content(
    GHCLI_EngineStream * s, const uint8_t * data, size_t len) {
  if (s->phase != GHCLI_ENGINE_PHASE_CONTENT) {
    return out_of_order(s);
  }
  if (len == 0) {
    return 1;
  }
  s->unread += len;
  GHCLI_EngineWatch w;
  watch(s, &w);
  s->handler->on_content(s->user, data, len);
  return unwatch(s, &w);
}

int ghcli_engine_report_trailers(
    GHCLI_EngineStream * s, const GHTTP_Headers * trailers) {
  if (s->phase != GHCLI_ENGINE_PHASE_CONTENT) {
    return out_of_order(s);
  }
  s->phase = GHCLI_ENGINE_PHASE_TRAILERS;
  GHCLI_EngineWatch w;
  watch(s, &w);
  s->handler->on_trailers(s->user, trailers);
  return unwatch(s, &w);
}

int ghcli_engine_report_room(GHCLI_EngineStream * s) {
  if (s->engine == NULL) {
    return 0;
  }
  if (!s->short_taken || !s->sending) {
    return 1;
  }
  s->short_taken = 0;
  GHCLI_EngineWatch w;
  watch(s, &w);
  s->handler->on_room(s->user);
  return unwatch(s, &w);
}

void ghcli_engine_open_tunnel(GHCLI_EngineStream * s) {
  s->tunnel = 1;
  s->sending = 1;
  s->streamed = 0; // no trailers
}

void ghcli_engine_stop_sending(GHCLI_EngineStream * s) {
  s->sending = 0;
  s->short_taken = 0;
}

// ---- The connection's side -----------------------------------------------------

static int ops_are_whole(const GHCLI_EngineOps * o) {
  return o != NULL && o->start && o->stop && o->feed && o->eof && o->wants_read &&
      o->output && o->output_consume && o->tick && o->next_deadline && o->room &&
      o->begin && o->send && o->trailers && o->consume && o->cancel &&
      o->tunnels && o->reusable && o->drain && o->closing;
}

GHCLI_Result ghcli_engine_create(const GHCLI_EngineOps * ops, void * config,
    const GHCLI_Limits * limits, const GHCLI_Timeouts * timeouts,
    const GHCLI_Allocator * allocator, uint64_t now_ms,
    GHCLI_Engine ** out_engine) {
  if (out_engine == NULL || !ops_are_whole(ops) ||
      ghcli_limits_validate(limits, NULL) != GHCLI_OK ||
      ghcli_timeouts_validate(timeouts, NULL) != GHCLI_OK) {
    return GHCLI_ERR_INVALID;
  }
  if (allocator == NULL) {
    allocator = ghcli_allocator_default();
  }
  GHCLI_Engine * e = gcu_allocator_calloc(allocator, 1, sizeof *e);
  if (e == NULL) {
    return GHCLI_ERR_OOM;
  }
  e->ops = ops;
  e->config = config;
  e->allocator = allocator;
  e->limits = *limits;
  e->timeouts = *timeouts;
  e->now_ms = now_ms;
  const GHCLI_Result r = ops->start(e);
  if (r != GHCLI_OK) {
    gcu_allocator_free(allocator, e);
    return r;
  }
  *out_engine = e;
  return GHCLI_OK;
}

static void cut_stream(
    GHCLI_EngineStream * s, GHCLI_Result result, GHCLI_Cause cause) {
  GHCLI_Engine * e = s->engine;
  const GHCLI_Processed processed = e->ops->cancel(e, s);
  const GHCLI_EngineEnd end = {
      .result = result, .cause = cause, .processed = processed};
  ghcli_engine_report_end(s, &end);
}

static void cancel_stream(GHCLI_EngineStream * s) {
  cut_stream(s, GHCLI_ERR_IO, GHCLI_CAUSE_CANCELED);
}

void ghcli_engine_fail(GHCLI_Engine * e, GHCLI_Result result, GHCLI_Cause cause) {
  if (e == NULL || e->failed) {
    return;
  }
  e->failed = 1;
  e->draining = 1;
  while (e->streams != NULL) {
    cut_stream(e->streams, result, cause);
  }
}

void ghcli_engine_destroy(GHCLI_Engine * e) {
  if (e == NULL) {
    return;
  }
  if (e->busy) {
    // Freed under the call that is running, it would be used after.
    e->internal_errors++;
    return;
  }
  // A handler told of an end may not begin another request here.
  e->draining = 1;
  while (e->streams != NULL) {
    cancel_stream(e->streams);
  }
  e->ops->stop(e);
  gcu_allocator_free(e->allocator, e);
}

static int set_time(GHCLI_Engine * e, uint64_t now_ms) {
  if (now_ms < e->now_ms) {
    return 0;
  }
  e->now_ms = now_ms;
  return 1;
}

static int enter(GHCLI_Engine * e, uint64_t now_ms) {
  if (e == NULL || e->busy || !set_time(e, now_ms)) {
    return 0;
  }
  e->busy = 1;
  return 1;
}

GHCLI_Result ghcli_engine_feed(GHCLI_Engine * e, uint64_t now_ms,
    const uint8_t * data, size_t len, size_t * out_taken) {
  if (out_taken == NULL || (data == NULL && len != 0) || !enter(e, now_ms)) {
    return GHCLI_ERR_INVALID;
  }
  *out_taken = 0;
  e->ops->feed(e, data, len, out_taken);
  e->busy = 0;
  return GHCLI_OK;
}

GHCLI_Result ghcli_engine_eof(GHCLI_Engine * e, uint64_t now_ms, int clean) {
  if (!enter(e, now_ms)) {
    return GHCLI_ERR_INVALID;
  }
  e->ops->eof(e, clean != 0);
  e->busy = 0;
  return GHCLI_OK;
}

int ghcli_engine_wants_read(const GHCLI_Engine * e) {
  return e != NULL && e->ops->wants_read(e);
}

const uint8_t * ghcli_engine_output(const GHCLI_Engine * e, size_t * out_len) {
  size_t len = 0;
  const uint8_t * data = e == NULL ? NULL : e->ops->output(e, &len);
  if (out_len != NULL) {
    *out_len = len;
  }
  return data;
}

GHCLI_Result ghcli_engine_output_consume(
    GHCLI_Engine * e, uint64_t now_ms, size_t n) {
  size_t waiting = 0;
  (void)ghcli_engine_output(e, &waiting);
  if (n > waiting || !enter(e, now_ms)) {
    return GHCLI_ERR_INVALID;
  }
  e->ops->output_consume(e, n);
  e->busy = 0;
  return GHCLI_OK;
}

GHCLI_Result ghcli_engine_tick(GHCLI_Engine * e, uint64_t now_ms) {
  if (!enter(e, now_ms)) {
    return GHCLI_ERR_INVALID;
  }
  e->ops->tick(e);
  e->busy = 0;
  return GHCLI_OK;
}

uint64_t ghcli_engine_next_deadline(const GHCLI_Engine * e) {
  return e == NULL ? GHCLI_NO_DEADLINE : e->ops->next_deadline(e);
}

size_t ghcli_engine_room(const GHCLI_Engine * e) {
  return e == NULL || e->draining ? 0 : e->ops->room(e);
}

int ghcli_engine_tunnels(const GHCLI_Engine * e) {
  return e == NULL || e->draining ? 0 : e->ops->tunnels(e);
}

int ghcli_engine_reusable(const GHCLI_Engine * e) {
  return e != NULL && !e->draining && e->ops->reusable(e);
}

GHCLI_Result ghcli_engine_drain(GHCLI_Engine * e, uint64_t now_ms) {
  if (e == NULL || !set_time(e, now_ms)) {
    return GHCLI_ERR_INVALID;
  }
  if (!e->draining) {
    e->draining = 1;
    e->ops->drain(e);
  }
  return GHCLI_OK;
}

GHCLI_EngineClosing ghcli_engine_closing(const GHCLI_Engine * e) {
  return e == NULL || e->failed ? GHCLI_ENGINE_ABORT : e->ops->closing(e);
}

// ---- Requests --------------------------------------------------------------------

static int name_is(const GHCLI_EngineField * f, const char * lower) {
  for (size_t i = 0; i < f->name_len; i++) {
    const char c = f->name[i];
    if (lower[i] == '\0' ||
        (c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c) != lower[i]) {
      return 0;
    }
  }
  return lower[f->name_len] == '\0';
}

static int is_owned(const GHCLI_EngineField * f) {
  static const char * const owned[] = {"host", "content-length",
      "transfer-encoding", "connection", "keep-alive", "proxy-connection", "te",
      "upgrade", "expect"};
  for (size_t i = 0; i < sizeof owned / sizeof owned[0]; i++) {
    if (name_is(f, owned[i])) {
      return 1;
    }
  }
  return 0;
}

// RFC 9110 section 9.3.8: what a TRACE carries comes back in its response.
static int is_secret(const GHCLI_EngineField * f) {
  return f->sensitive || name_is(f, "authorization") ||
      name_is(f, "proxy-authorization") || name_is(f, "cookie");
}

static int is_visible(const char * s, size_t n) {
  if (s == NULL || n == 0) {
    return 0;
  }
  for (size_t i = 0; i < n; i++) {
    if (s[i] <= ' ' || s[i] >= 0x7F) {
      return 0;
    }
  }
  return 1;
}

int ghcli_engine_request_is_good(const GHCLI_EngineRequest * q) {
  // A method is a token, as the name of a field is.
  if (!ghttp_field_is_sendable(q->method, q->method_len, NULL, 0) ||
      q->scheme == NULL ||
      (strcmp(q->scheme, "http") != 0 && strcmp(q->scheme, "https") != 0) ||
      !is_visible(q->authority, q->authority_len) ||
      !is_visible(q->target, q->target_len) ||
      (q->fields == NULL && q->field_count != 0)) {
    return 0;
  }
  // Its name is checked where it is written.
  if (q->upgrade != NULL && q->content != GHCLI_ENGINE_CONTENT_NONE) {
    return 0;
  }
  switch (q->content) {
  case GHCLI_ENGINE_CONTENT_NONE:
    if (q->expect_continue) {
      return 0;
    }
    break;
  case GHCLI_ENGINE_CONTENT_LENGTH:
    if (q->expect_continue && q->content_length == 0) {
      return 0;
    }
    break;
  case GHCLI_ENGINE_CONTENT_STREAMED:
    break;
  default:
    return 0;
  }
  const int trace = q->method_len == 5 && memcmp(q->method, "TRACE", 5) == 0;
  if (trace && q->content != GHCLI_ENGINE_CONTENT_NONE) {
    return 0;
  }
  for (size_t i = 0; i < q->field_count; i++) {
    const GHCLI_EngineField * f = &q->fields[i];
    if (!ghttp_field_is_sendable(f->name, f->name_len, f->value, f->value_len) ||
        is_owned(f) || (trace && is_secret(f))) {
      return 0;
    }
  }
  return 1;
}

static int handler_is_whole(const GHCLI_EngineHandler * h) {
  return h != NULL && h->on_interim && h->on_head && h->on_content &&
      h->on_trailers && h->on_room && h->on_end;
}

GHCLI_Result ghcli_engine_begin(GHCLI_Engine * e, uint64_t now_ms,
    GHCLI_EngineStream * s, const GHCLI_EngineHandler * handler, void * user,
    const GHCLI_EngineRequest * request) {
  if (e == NULL || s == NULL || s->engine != NULL || request == NULL ||
      !handler_is_whole(handler) || !ghcli_engine_request_is_good(request) ||
      !set_time(e, now_ms)) {
    return GHCLI_ERR_INVALID;
  }
  if (ghcli_engine_room(e) == 0) {
    return GHCLI_ERR_LIMIT;
  }
  memset(s, 0, sizeof *s);
  const int declared = request->content == GHCLI_ENGINE_CONTENT_LENGTH;
  s->streamed = request->content == GHCLI_ENGINE_CONTENT_STREAMED;
  s->sending = s->streamed || (declared && request->content_length > 0);
  if (ghttp_sent_length_start(&s->sent, GHTTP_CONTENT_FRAMED, declared,
          request->content_length) != GHTTP_OK) {
    return GHCLI_ERR_INTERNAL;
  }
  s->engine = e;
  s->handler = handler;
  s->user = user;
  s->phase = GHCLI_ENGINE_PHASE_WAITING;
  link_stream(e, s);
  const GHCLI_Result r = e->ops->begin(e, s, request);
  if (r != GHCLI_OK) {
    unlink_stream(e, s);
    memset(s, 0, sizeof *s);
  }
  return r;
}

GHCLI_Result ghcli_engine_send(GHCLI_EngineStream * s, uint64_t now_ms,
    const uint8_t * data, size_t len, int end, size_t * out_taken) {
  if (s == NULL || s->engine == NULL || !s->sending || out_taken == NULL ||
      (data == NULL && len != 0) || !set_time(s->engine, now_ms)) {
    return GHCLI_ERR_INVALID;
  }
  *out_taken = 0;
  // Judged before any of it is sent, so that a mistake does not cut the request.
  GHTTP_SentLength after = s->sent;
  if (ghttp_sent_length_add(&after, len) != GHTTP_OK ||
      (end && ghttp_sent_length_end(&after) != GHTTP_OK)) {
    return GHCLI_ERR_INVALID;
  }
  if (len == 0 && !end) {
    return GHCLI_OK;
  }
  GHCLI_EngineWatch w;
  watch(s, &w);
  size_t taken = 0;
  GHCLI_Result r = s->engine->ops->send(s->engine, s, data, len, end != 0, &taken);
  if (!unwatch(s, &w) || r != GHCLI_OK) {
    return r;
  }
  if (ghttp_sent_length_add(&s->sent, taken) != GHTTP_OK || taken > len) {
    (void)out_of_order(s);
    return GHCLI_ERR_INTERNAL;
  }
  s->short_taken = taken < len;
  if (end && taken == len) {
    s->sending = 0;
  }
  *out_taken = taken;
  return GHCLI_OK;
}

GHCLI_Result ghcli_engine_send_trailers(GHCLI_EngineStream * s, uint64_t now_ms,
    const GHCLI_EngineField * fields, size_t field_count) {
  if (s == NULL || s->engine == NULL || !s->sending || !s->streamed ||
      (fields == NULL && field_count != 0)) {
    return GHCLI_ERR_INVALID;
  }
  for (size_t i = 0; i < field_count; i++) {
    const GHCLI_EngineField * f = &fields[i];
    if (!ghttp_field_is_sendable(f->name, f->name_len, f->value, f->value_len) ||
        !ghttp_field_may_be_trailer(f->name, f->name_len)) {
      return GHCLI_ERR_INVALID;
    }
  }
  if (!set_time(s->engine, now_ms)) {
    return GHCLI_ERR_INVALID;
  }
  GHCLI_EngineWatch w;
  watch(s, &w);
  const GHCLI_Result r =
      s->engine->ops->trailers(s->engine, s, fields, field_count);
  if (unwatch(s, &w) && r == GHCLI_OK) {
    s->sending = 0;
  }
  return r;
}

GHCLI_Result ghcli_engine_consume(
    GHCLI_EngineStream * s, uint64_t now_ms, size_t n) {
  if (s == NULL || s->engine == NULL || n > s->unread ||
      !set_time(s->engine, now_ms)) {
    return GHCLI_ERR_INVALID;
  }
  if (n > 0) {
    s->unread -= n;
    s->engine->ops->consume(s->engine, s, n);
  }
  return GHCLI_OK;
}

GHCLI_Result ghcli_engine_cancel(GHCLI_EngineStream * s, uint64_t now_ms) {
  if (s == NULL || s->engine == NULL || !set_time(s->engine, now_ms)) {
    return GHCLI_ERR_INVALID;
  }
  cancel_stream(s);
  return GHCLI_OK;
}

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
 * A WebSocket: `http`'s session (ws_session.h) on a request that became a tunnel
 * (internal.h).
 *
 * The session knows the frames, the closing handshake and the clocks. The request knows how
 * to get there and carries octets. This file asks for the switch, checks the answer, and
 * then moves octets between the two in run(), which goes round until nothing moves. It is
 * never inside itself: whatever happens meanwhile, in a callback or in a send, is noted and
 * has it go round again.
 *
 * It belongs to its request, which frees it, and has no count of its own.
 */

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/websocket.h>

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/http/request.h>
#include <ghoti.io/http/response.h>
#include <ghoti.io/http/ws_handshake.h>
#include <ghoti.io/http/ws_session.h>

#include <string.h>

#include "internal.h"

/** The most of an answer that did not open it that is kept. */
#define ANSWER_MAX ((size_t)64 << 10)
/** The longest reason of a Close (RFC 6455 section 5.5). */
#define REASON_MAX 123u

struct GHCLI_WebSocket {
  const GHCLI_Allocator * alloc;
  GHCLI_Request * request;
  GHCLI_WsHandler handler;
  void * user;
  char ** subprotocols; // each a block of its own
  size_t subprotocol_count;
  int compress;
  char * host;
  GHTTP_WsSessionConfig config;

  // The attempt under way.
  GHTTP_Request * ask;
  GHTTP_WsClientHandshake * handshake;
  GHCLI_Field fields[GHCLI_TUNNEL_FIELDS_MAX];
  int http2;

  // While it is open.
  GHTTP_WsSession * session;
  const uint8_t * in; // what the session has not used, in `held` or as it just came
  size_t in_len;
  uint8_t * held;
  int running;
  int again;
  int sending;   // in a call that sends, which looks for room instead of being told
  int paused;
  int room_owed;
  int out_ended; // this side's end was sent
  int cut;       // the tunnel was
  int in_over;   // nothing more comes or goes
  int in_told;   // which the session knows
  int closed;    // the session's last delivery was taken
  int ended;     // on_end was called
  uint64_t cut_at; // when the server has had long enough to end its side

  GHCLI_WsEnd end;
  uint8_t reason[REASON_MAX];
  GHTTP_Headers * answer_fields;
  uint8_t * answer_content;

  void * extra; // freed with it
  void (*extra_free)(void * extra);
};

static uint64_t earlier(uint64_t a, uint64_t b) {
  return a < b ? a : b;
}

static int is_heard(const GHCLI_WebSocket * ws) {
  return ghcli_request_is_heard(ws->request);
}

// Why it ended: the first reason is the one.
static void blame(GHCLI_WebSocket * ws, GHCLI_Result result, GHCLI_Cause cause,
    const char * setting) {
  if (ws->end.cause == GHCLI_CAUSE_NONE) {
    ws->end.result = result;
    ws->end.cause = cause;
    ws->end.setting = setting;
  }
}

static void no_memory(GHCLI_WebSocket * ws) {
  ghcli_request_fail(ws->request, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
}

void ghcli_ws_run_out(GHCLI_WebSocket * ws) {
  no_memory(ws);
}

void ghcli_ws_attach(GHCLI_WebSocket * ws, void * extra, void (*extra_free)(void * extra)) {
  ws->extra = extra;
  ws->extra_free = extra_free;
}

int ghcli_ws_is_closing(const GHCLI_WebSocket * ws) {
  return ws->session != NULL &&
      ghttp_ws_session_phase(ws->session) != GHTTP_WS_SESSION_OPEN;
}

static void on_report(void * ctx, GHTTP_WsSessionReport what, int detail) {
  GHCLI_WebSocket * ws = ctx;
  switch (what) {
  case GHTTP_WS_REPORT_IDLE:
    blame(ws, GHCLI_ERR_IO, GHCLI_CAUSE_TIMEOUT, "idle_ms");
    break;
  case GHTTP_WS_REPORT_SLOW_FRAME:
    blame(ws, GHCLI_ERR_IO, GHCLI_CAUSE_TIMEOUT, "read_stall_ms");
    break;
  case GHTTP_WS_REPORT_SLOW_WRITE:
    blame(ws, GHCLI_ERR_IO, GHCLI_CAUSE_TIMEOUT, "write_stall_ms");
    break;
  case GHTTP_WS_REPORT_NO_CLOSE:
    blame(ws, GHCLI_ERR_IO, GHCLI_CAUSE_TIMEOUT, "close_ms");
    break;
  case GHTTP_WS_REPORT_TOO_BIG:
    blame(ws, GHCLI_ERR_LIMIT, GHCLI_CAUSE_LIMIT,
        detail == GHTTP_WS_SIZE_FRAME           ? "max_frame_bytes"
            : detail == GHTTP_WS_SIZE_FRAGMENTS ? "max_fragments"
                                                : "max_message_bytes");
    break;
  case GHTTP_WS_REPORT_TOO_MANY:
    blame(ws, GHCLI_ERR_LIMIT, GHCLI_CAUSE_LIMIT, NULL);
    break;
  case GHTTP_WS_REPORT_PROTOCOL:
    blame(ws, GHCLI_ERR_CORRUPT, GHCLI_CAUSE_PROTOCOL, NULL);
    break;
  case GHTTP_WS_REPORT_OUT_OF_MEMORY:
    blame(ws, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
    break;
  case GHTTP_WS_REPORT_INTERNAL:
    blame(ws, GHCLI_ERR_INTERNAL, GHCLI_CAUSE_INTERNAL, NULL);
    break;
  case GHTTP_WS_REPORT_PEER_ENDED:
    blame(ws, GHCLI_ERR_IO, GHCLI_CAUSE_CUT, NULL);
    break;
  case GHTTP_WS_REPORT_PING:
  case GHTTP_WS_REPORT_STOPPED: // Nothing here stops one with a time of its own.
    break;
  }
}

// ---- Moving octets -------------------------------------------------------------------

static void feed(GHCLI_WebSocket * ws) {
  GHTTP_WsSession * s = ws->session;
  while (ghttp_ws_session_pending(s) || (ws->in_len > 0 && ghttp_ws_session_wants_read(s))) {
    size_t used = 0;
    (void)ghttp_ws_session_feed(s, ghcli_now_ms(), ws->in, ws->in_len, &used);
    ws->in += used;
    ws->in_len -= used;
    if (used > 0 && !ws->in_over) {
      (void)ghcli_request_consume(ws->request, used);
    }
    if (used == 0) {
      break; // What it had in hand is done.
    }
  }
  if (ghttp_ws_session_phase(s) > GHTTP_WS_SESSION_CLOSING && ws->in_len > 0) {
    // RFC 6455 section 1.4: what follows a Close says nothing.
    const size_t rest = ws->in_len;
    ws->in_len = 0;
    if (!ws->in_over) {
      (void)ghcli_request_consume(ws->request, rest);
    }
  }
  if (ws->in_over && !ws->in_told && ws->in_len == 0 &&
      (ghttp_ws_session_wants_read(s) ||
          ghttp_ws_session_phase(s) > GHTTP_WS_SESSION_CLOSING)) {
    ws->in_told = 1;
    ghttp_ws_session_input_ended(s, ghcli_now_ms());
  }
}

// Tell the application one thing. Nonzero when there was one.
static int tell(GHCLI_WebSocket * ws) {
  GHTTP_WsDelivery d;
  if (ws->paused || !is_heard(ws) ||
      !ghttp_ws_session_take(ws->session, ghcli_now_ms(), &d)) {
    return 0;
  }
  if (d.type == GHTTP_WS_DELIVERY_CLOSE) {
    ws->closed = 1;
    ws->end.code = d.code;
    ws->end.reason_len = d.len < REASON_MAX ? d.len : REASON_MAX;
    if (d.len > 0) {
      memcpy(ws->reason, d.data, ws->end.reason_len);
    }
    if (d.clean) {
      ws->end.result = GHCLI_OK;
      ws->end.cause = GHCLI_CAUSE_NONE;
      ws->end.setting = NULL;
    } else {
      blame(ws, GHCLI_ERR_IO, GHCLI_CAUSE_CUT, NULL);
    }
  } else if (ws->handler.on_message != NULL) {
    const GHCLI_WsMessage m = {
        .binary = d.binary, .data = d.data, .len = d.len, .more = d.more};
    ws->handler.on_message(ws->user, ws, &m);
  }
  return 1;
}

static void write_out(GHCLI_WebSocket * ws) {
  GHTTP_WsSession * s = ws->session;
  while (!ws->in_over && !ws->out_ended && !ws->cut) {
    size_t len = 0;
    const uint8_t * out = ghttp_ws_session_output(s, &len);
    size_t taken = 0;
    if (len == 0 ||
        ghcli_request_send(ws->request, out, len, 0, &taken) != GHCLI_OK ||
        taken == 0) {
      return; // on_room comes, or the end.
    }
    (void)ghttp_ws_session_output_consume(s, ghcli_now_ms(), taken);
  }
}

// End the transport as the session is ending.
static void end_out(GHCLI_WebSocket * ws) {
  const GHTTP_WsSessionPhase phase = ghttp_ws_session_phase(ws->session);
  if (ws->in_over || ws->cut) {
    return;
  }
  if (phase == GHTTP_WS_SESSION_ABORTED ||
      (ws->out_ended && ghcli_now_ms() >= ws->cut_at)) {
    ws->cut = 1;
    ghcli_request_cut_tunnel(ws->request);
  } else if (phase == GHTTP_WS_SESSION_DONE && !ws->out_ended &&
      ghttp_ws_session_output_size(ws->session) == 0) {
    ws->out_ended = 1;
    ws->cut_at = ghcli_now_ms() + ws->config.close_ms;
    size_t taken = 0;
    (void)ghcli_request_send(ws->request, NULL, 0, 1, &taken);
  }
}

static void run(GHCLI_WebSocket * ws) {
  if (ws->running) {
    ws->again = 1;
    return;
  }
  ws->running = 1;
  do {
    ws->again = 0;
    feed(ws);
    ws->again = tell(ws) || ws->again;
    write_out(ws);
    end_out(ws);
    // Once nothing can be sent any more it is told too: it may have paused until it had
    // sent, and hears of the end only when it goes on.
    if (ws->room_owed && !ws->sending && is_heard(ws) &&
        (ws->in_over || ghttp_ws_session_room(ws->session))) {
      ws->room_owed = 0;
      if (ws->handler.on_room != NULL) {
        ws->handler.on_room(ws->user, ws);
        ws->again = 1;
      }
    }
  } while (ws->again && is_heard(ws));
  ws->running = 0;
  if (ws->closed && ws->in_over) {
    ghcli_request_close_tunnel(
        ws->request, ws->end.result, ws->end.cause, ws->end.setting);
  } else {
    ghcli_request_alarm(ws->request,
        earlier(ghttp_ws_session_next_deadline(ws->session),
            ws->out_ended && !ws->in_over ? ws->cut_at : UINT64_MAX));
  }
}

// ---- What the request tells ------------------------------------------------------------

static void forget_ask(GHCLI_WebSocket * ws) {
  ghttp_ws_client_handshake_destroy(ws->handshake);
  ghttp_request_destroy(ws->ask);
  ws->handshake = NULL;
  ws->ask = NULL;
}

static GHCLI_Result result_of(GHTTP_Result r) {
  return r == GHTTP_OK          ? GHCLI_OK
      : r == GHTTP_ERR_OOM      ? GHCLI_ERR_OOM
      : r == GHTTP_ERR_LIMIT    ? GHCLI_ERR_LIMIT
      : r == GHTTP_ERR_IO       ? GHCLI_ERR_IO
      : r == GHTTP_ERR_INVALID ? GHCLI_ERR_INVALID
                               : GHCLI_ERR_INTERNAL;
}

// Whether a field's name begins with @p start, which is in small letters.
static int starts(const char * name, size_t len, const char * start) {
  size_t i = 0;
  for (; start[i] != '\0'; i++) {
    if (i == len) {
      return 0;
    }
    const char c = name[i];
    if ((c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c) != start[i]) {
      return 0;
    }
  }
  return 1;
}

static int is_named(const GHTTP_Field * f, const char * name) {
  return f->name_len == strlen(name) && starts(f->name, f->name_len, name);
}

// Make a request and what its answer must say. `Host`, `Connection` and `Upgrade` are the
// engine's to write.
static GHCLI_Result ask(void * user, int http2, const GHCLI_Field ** out_fields,
    size_t * out_count) {
  GHCLI_WebSocket * ws = user;
  forget_ask(ws);
  ws->http2 = http2;
  GHTTP_WsClientOptions o;
  ghttp_ws_client_options_default(&o);
  o.host = ws->host;
  o.subprotocols = (const char * const *)ws->subprotocols;
  o.subprotocol_count = ws->subprotocol_count;
  o.enable_deflate = ws->compress;
  // The server may ask for a smaller window than the largest (RFC 7692 section 7.1.2.2).
  o.deflate.offer_client_max_window_bits = 1;
  GHTTP_Result r = ghttp_request_create(ws->alloc, &ws->ask);
  if (r == GHTTP_OK) {
    r = http2 ? ghttp_ws_client_handshake_create_h2(ws->alloc, &o, ws->ask, &ws->handshake)
              : ghttp_ws_client_handshake_create(ws->alloc, &o, ws->ask, &ws->handshake);
  }
  if (r != GHTTP_OK) {
    return result_of(r);
  }
  const GHTTP_Headers * all = ghttp_request_headers_const(ws->ask);
  size_t count = 0;
  for (size_t i = 0; i < ghttp_headers_count(all); i++) {
    GHTTP_Field f;
    if (ghttp_headers_at(all, i, &f) != GHTTP_OK || is_named(&f, "host") ||
        is_named(&f, "connection") || is_named(&f, "upgrade")) {
      continue;
    }
    if (count == GHCLI_TUNNEL_FIELDS_MAX) {
      return GHCLI_ERR_INTERNAL;
    }
    ws->fields[count++] = (GHCLI_Field){f.name, f.name_len, f.value, f.value_len, 0};
  }
  *out_fields = ws->fields;
  *out_count = count;
  return GHCLI_OK;
}

// An answer that opens nothing is kept, for the end.
static int keep_answer(GHCLI_WebSocket * ws, const GHCLI_Head * head, const char * why) {
  ws->end.refusal = why;
  ws->end.status = head->status;
  if (ghcli_fields_copy(ws->alloc, head->fields, &ws->answer_fields) != GHCLI_OK) {
    no_memory(ws);
    return 0;
  }
  return 1;
}

static GHTTP_Result check(
    GHCLI_WebSocket * ws, const GHCLI_Head * head, GHTTP_WsClientResult * out) {
  GHTTP_Response * m = NULL;
  GHTTP_Result r = ghttp_response_create(ws->alloc, &m);
  if (r == GHTTP_OK) {
    r = ghttp_response_set_status(m, head->status, NULL);
  }
  for (size_t i = 0; r == GHTTP_OK && i < ghttp_headers_count(head->fields); i++) {
    GHTTP_Field f;
    r = ghttp_headers_at(head->fields, i, &f);
    if (r == GHTTP_OK) {
      r = ghttp_headers_add(ghttp_response_headers(m), f.name, f.value);
    }
  }
  if (r == GHTTP_OK) {
    r = ws->http2 ? ghttp_ws_client_handshake_finish_h2(ws->handshake, m, out)
                  : ghttp_ws_client_handshake_finish(ws->handshake, m, out);
  }
  ghttp_response_destroy(m);
  return r;
}

static void on_head(void * user, GHCLI_Request * request, const GHCLI_Head * head) {
  GHCLI_WebSocket * ws = user;
  if (!ghcli_request_is_tunnel(request)) {
    (void)keep_answer(ws, head, "the server did not switch to a WebSocket");
    return;
  }
  GHTTP_WsClientResult result;
  memset(&result, 0, sizeof result);
  result.size = sizeof result;
  GHTTP_Result r = check(ws, head, &result);
  if (r == GHTTP_OK && !result.accepted) {
    if (keep_answer(ws, head, result.reason)) {
      ghcli_request_fail(request, GHCLI_ERR_CORRUPT, GHCLI_CAUSE_PROTOCOL, NULL);
    }
    return;
  }
  if (r == GHTTP_OK) {
    ws->config.negotiated = &result.negotiated;
    ws->config.owns_transport = !ws->http2;
    r = ghttp_ws_session_create(&ws->config, ghcli_now_ms(), &ws->session);
    ws->config.negotiated = NULL;
  }
  forget_ask(ws);
  if (r != GHTTP_OK) {
    ghcli_request_fail(request, result_of(r),
        r == GHTTP_ERR_OOM ? GHCLI_CAUSE_MEMORY : GHCLI_CAUSE_INTERNAL, NULL);
    return;
  }
  ws->end.opened = 1;
  if (ws->paused) {
    ghttp_ws_session_hold(ws->session);
  }
  if (ws->handler.on_open != NULL) {
    const GHCLI_WsOpened opened = {.head = head,
        .subprotocol = result.negotiated.subprotocol,
        .compressed = result.negotiated.deflate};
    ws->handler.on_open(ws->user, ws, &opened);
  }
  run(ws);
}

static void take_answer(
    GHCLI_WebSocket * ws, GHCLI_Request * request, const uint8_t * data, size_t len) {
  const size_t room = ANSWER_MAX - ws->end.content_len;
  const size_t n = len < room ? len : room;
  if (n > 0) {
    uint8_t * all = gcu_allocator_realloc(
        ws->alloc, ws->answer_content, ws->end.content_len + n);
    if (all == NULL) {
      no_memory(ws);
      return;
    }
    memcpy(all + ws->end.content_len, data, n);
    ws->answer_content = all;
    ws->end.content_len += n;
  }
  if (n < len) {
    ws->end.content_cut = 1;
    ghcli_request_fail(request, GHCLI_ERR_REFUSED, GHCLI_CAUSE_REFUSED, NULL);
  } else {
    (void)ghcli_request_consume(request, len);
  }
}

static void on_content(
    void * user, GHCLI_Request * request, const uint8_t * data, size_t len) {
  GHCLI_WebSocket * ws = user;
  if (ws->session == NULL) {
    take_answer(ws, request, data, len);
    return;
  }
  const int direct = ws->in_len == 0 && !ws->running;
  if (direct) {
    ws->in = data;
    ws->in_len = len;
    run(ws);
    data = ws->in;
    len = ws->in_len;
    ws->in_len = 0;
  }
  if (len > 0) {
    // Bounded by max_stream_buffered_bytes, for it was not consumed.
    uint8_t * all = gcu_allocator_malloc(ws->alloc, ws->in_len + len);
    if (all == NULL) {
      no_memory(ws);
      return;
    }
    if (ws->in_len > 0) {
      memcpy(all, ws->in, ws->in_len);
    }
    memcpy(all + ws->in_len, data, len);
    gcu_allocator_free(ws->alloc, ws->held);
    ws->held = all;
    ws->in = all;
    ws->in_len += len;
  }
  if (!direct) {
    run(ws);
  }
}

static void on_room(void * user, GHCLI_Request * request) {
  (void)request;
  GHCLI_WebSocket * ws = user;
  if (ws->session != NULL) {
    run(ws);
  }
}

static int on_challenge(void * user, GHCLI_Request * request,
    const GHCLI_Challenged * challenged, GHCLI_Credential * out) {
  (void)request;
  GHCLI_WebSocket * ws = user;
  return ws->handler.on_challenge(ws->user, ws, challenged, out);
}

static void over(
    void * user, GHCLI_Result result, GHCLI_Cause cause, const char * setting) {
  GHCLI_WebSocket * ws = user;
  if (result != GHCLI_OK && !ws->cut && !ghttp_ws_session_ended(ws->session)) {
    blame(ws, result, cause, setting);
  }
  ws->in_over = 1;
  run(ws);
}

static void alarm(void * user) {
  GHCLI_WebSocket * ws = user;
  if (ws->session != NULL) {
    ghttp_ws_session_tick(ws->session, ghcli_now_ms());
    run(ws);
  }
}

// The client is being drained (RFC 6455 section 7.4.1: 1001, going away).
static void going(void * user) {
  (void)ghcli_ws_close(user, 1001, NULL, 0);
}

static void on_end(void * user, GHCLI_Request * request, const GHCLI_End * end) {
  (void)request;
  GHCLI_WebSocket * ws = user;
  GHCLI_WsEnd * e = &ws->end;
  if (!ws->closed) {
    // It was canceled, or never open.
    e->result = end->result;
    e->cause = end->cause;
    e->setting = end->setting;
    if (e->opened) {
      e->code = GHTTP_WS_CLOSE_ABNORMAL;
    } else if (end->result == GHCLI_OK) {
      e->result = GHCLI_ERR_REFUSED;
      e->cause = GHCLI_CAUSE_REFUSED;
    } else if (e->status != 0 && e->content_len > 0) {
      e->content_cut = 1;
    }
  }
  e->reason = e->reason_len > 0 ? ws->reason : NULL;
  e->fields = ws->answer_fields;
  e->content = ws->answer_content;
  e->request = end;
  ws->ended = 1;
  ws->handler.on_end(ws->user, ws, e);
}

// ---- Making one ----------------------------------------------------------------------------

static void ws_free(void * extra) {
  GHCLI_WebSocket * ws = extra;
  const GHCLI_Allocator * a = ws->alloc;
  forget_ask(ws);
  ghttp_ws_session_destroy(ws->session);
  for (size_t i = 0; i < ws->subprotocol_count; i++) {
    gcu_allocator_free(a, ws->subprotocols[i]);
  }
  gcu_allocator_free(a, ws->subprotocols);
  gcu_allocator_free(a, ws->host);
  gcu_allocator_free(a, ws->held);
  gcu_allocator_free(a, ws->answer_content);
  if (ws->extra_free != NULL) {
    ws->extra_free(ws->extra);
  }
  ghttp_headers_destroy(ws->answer_fields);
  gcu_allocator_free(a, ws);
}

void ghcli_ws_options_default(GHCLI_WsOptions * o) {
  if (o == NULL) {
    return;
  }
  memset(o, 0, sizeof *o);
  o->compress_min_bytes = GHTTP_WS_SESSION_DEFAULT_COMPRESS_MIN;
  o->max_message_bytes = GHTTP_WS_SESSION_DEFAULT_MESSAGE_BYTES;
  o->max_frame_bytes = GHTTP_WS_SESSION_DEFAULT_MESSAGE_BYTES;
  o->max_fragments = GHTTP_WS_DEFAULT_MAX_FRAGMENTS;
  o->max_output_bytes = GHTTP_WS_SESSION_DEFAULT_OUTPUT_BYTES;
  o->ping_ms = GHTTP_WS_SESSION_DEFAULT_PING_MS;
  o->idle_ms = GHTTP_WS_SESSION_DEFAULT_IDLE_MS;
  o->close_ms = GHTTP_WS_SESSION_DEFAULT_CLOSE_MS;
}

static int options_are_whole(const GHCLI_WsOptions * o) {
  if (o == NULL || o->url == NULL || o->url->fragment != NULL ||
      o->handler.on_end == NULL || (o->subprotocols == NULL && o->subprotocol_count > 0) ||
      (o->fields == NULL && o->field_count > 0) ||
      o->subprotocol_count > SIZE_MAX / sizeof(char *)) {
    return 0;
  }
  for (size_t i = 0; i < o->subprotocol_count; i++) {
    if (o->subprotocols[i] == NULL) {
      return 0;
    }
  }
  for (size_t i = 0; i < o->field_count; i++) {
    if (o->fields[i].name == NULL ||
        starts(o->fields[i].name, o->fields[i].name_len, "sec-websocket-")) {
      return 0;
    }
  }
  return 1;
}

static uint32_t to_u32(uint64_t ms) {
  return ms < UINT32_MAX ? (uint32_t)ms : UINT32_MAX;
}

static void configure(
    GHCLI_WebSocket * ws, const GHCLI_Settings * set, const GHCLI_WsOptions * o) {
  GHTTP_WsSessionConfig * c = &ws->config;
  ghttp_ws_session_config_default(c);
  c->role = GHTTP_WS_CLIENT;
  c->allocator = ws->alloc;
  c->limits.max_message_bytes = o->max_message_bytes;
  c->limits.max_frame_payload = o->max_frame_bytes;
  c->limits.max_fragments = o->max_fragments;
  c->part_bytes = o->part_bytes;
  c->compress_min_bytes = o->compress_min_bytes;
  c->output_max_bytes = o->max_output_bytes;
  c->ping_ms = o->ping_ms;
  c->idle_ms = o->idle_ms;
  c->close_ms = o->close_ms;
  // As for a response: the longest silence inside a frame, and no floor of speed.
  c->frame_pace.stall_ms = to_u32(set->timeouts.read_stall_ms);
  c->frame_pace.min_bytes_per_second = 0;
  c->write_pace.stall_ms = to_u32(set->timeouts.write_stall_ms);
  c->write_pace.min_bytes_per_second = 0;
  c->report = on_report;
  c->report_ctx = ws;
}

static char * copy_text(const GHCLI_Allocator * a, const char * text) {
  const size_t size = strlen(text) + 1;
  char * to = gcu_allocator_malloc(a, size);
  if (to != NULL) {
    memcpy(to, text, size);
  }
  return to;
}

// Copy what it is made of, and try it: a handshake and a session that cannot be made now
// could not be made later.
static GHCLI_Result fill(GHCLI_WebSocket * ws, const GHCLI_WsOptions * o) {
  const GHCLI_Allocator * a = ws->alloc;
  size_t host = 0;
  (void)ghcli_url_write_host(o->url, NULL, 0, &host);
  ws->host = gcu_allocator_malloc(a, host + 1);
  if (ws->host == NULL) {
    return GHCLI_ERR_OOM;
  }
  (void)ghcli_url_write_host(o->url, ws->host, host + 1, NULL);
  if (o->subprotocol_count > 0) {
    ws->subprotocols =
        gcu_allocator_calloc(a, o->subprotocol_count, sizeof *ws->subprotocols);
    if (ws->subprotocols == NULL) {
      return GHCLI_ERR_OOM;
    }
  }
  for (size_t i = 0; i < o->subprotocol_count; i++) {
    ws->subprotocols[i] = copy_text(a, o->subprotocols[i]);
    if (ws->subprotocols[i] == NULL) {
      return GHCLI_ERR_OOM;
    }
    ws->subprotocol_count++;
  }
  const GHCLI_Field * fields = NULL;
  size_t count = 0;
  const GHCLI_Result asked = ask(ws, 1, &fields, &count);
  forget_ask(ws);
  if (asked != GHCLI_OK) {
    return asked;
  }
  GHTTP_WsSession * s = NULL;
  const GHTTP_Result r = ghttp_ws_session_create(&ws->config, 0, &s);
  ghttp_ws_session_destroy(s);
  return result_of(r);
}

GHCLI_Result ghcli_ws_open(GHCLI_Client * client, GCU_Loop * loop,
    const GHCLI_WsOptions * options, GHCLI_WebSocket ** out_ws) {
  static const GHCLI_TunnelUse use = {
      .protocol = "websocket", .ask = ask, .over = over,
      .alarm = alarm,
      .going = going};
  static const GHCLI_RedirectPolicy none = {0};
  if (client == NULL || loop == NULL || out_ws == NULL || !options_are_whole(options)) {
    return GHCLI_ERR_INVALID;
  }
  GHCLI_WebSocket * ws = gcu_allocator_calloc(client->alloc, 1, sizeof *ws);
  if (ws == NULL) {
    return GHCLI_ERR_OOM;
  }
  ws->alloc = client->alloc;
  ws->handler = options->handler;
  ws->user = options->user;
  ws->compress = options->compress != 0;
  GHCLI_Settings * set = ghcli_settings_take(client);
  configure(ws, set, options);
  ghcli_settings_release(set);
  GHCLI_Result result = fill(ws, options);
  if (result == GHCLI_OK) {
    const GHCLI_RequestOptions o = {.url = options->url,
        .fields = options->fields,
        .field_count = options->field_count,
        .address_rule = options->address_rule,
        .redirect = &none,
        .as_sent = 1,
        .credentials = options->credentials,
        .site = options->site,
        .protocol = options->protocol,
        .request_ms = options->open_ms,
        .handler = {.on_head = on_head,
            .on_content = on_content,
            .on_room = on_room,
            .on_challenge = options->handler.on_challenge ? on_challenge : NULL,
            .on_end = on_end},
        .user = ws};
    result = ghcli_request_create_tunnel(client, &o, &use, &ws->request);
  }
  if (result != GHCLI_OK) {
    ws_free(ws);
    return result;
  }
  GHCLI_Request * request = ws->request;
  ghcli_request_attach(request, ws, ws_free);
  result = ghcli_request_start(request, loop);
  if (result != GHCLI_OK) {
    ghcli_request_release(request);
    return result;
  }
  *out_ws = ws;
  return GHCLI_OK;
}

// ---- What the application does -----------------------------------------------------------------

static int is_open(const GHCLI_WebSocket * ws) {
  return ws != NULL && ws->session != NULL && !ws->in_over;
}

// After a frame that could not be made: the message has a hole, and the compressor may be
// ahead of the server's.
static void end_if_broken(GHCLI_WebSocket * ws, GHTTP_Result r) {
  if (r == GHTTP_ERR_OOM) {
    no_memory(ws);
  } else if (r != GHTTP_OK && r != GHTTP_ERR_INVALID && r != GHTTP_ERR_LIMIT) {
    ghcli_request_fail(ws->request, result_of(r), GHCLI_CAUSE_INTERNAL, NULL);
  }
}

GHCLI_Result ghcli_ws_send(GHCLI_WebSocket * ws, int binary, const void * data, size_t len,
    int end, size_t * out_taken) {
  if (!is_open(ws) || out_taken == NULL || (data == NULL && len > 0)) {
    return GHCLI_ERR_INVALID;
  }
  *out_taken = 0;
  GHTTP_WsSession * s = ws->session;
  if (len == 0 && end && !ghttp_ws_session_room(s) &&
      ghttp_ws_session_phase(s) == GHTTP_WS_SESSION_OPEN) {
    ws->room_owed = 1;
    return GHCLI_ERR_REFUSED;
  }
  ghcli_request_enter(ws->request);
  const uint8_t * at = data;
  size_t left = len;
  GHTTP_Result r = GHTTP_OK;
  ws->sending++;
  do {
    size_t taken = 0;
    r = ghttp_ws_session_send(s, ghcli_now_ms(), binary, at, left, end, &taken);
    if (taken > 0) {
      at += taken;
      left -= taken;
    }
    run(ws); // Which may make room.
  } while (r == GHTTP_OK && left > 0 && ghttp_ws_session_room(s));
  ws->sending--;
  if (r == GHTTP_OK && left > 0) {
    ws->room_owed = 1;
  }
  *out_taken = len - left;
  end_if_broken(ws, r);
  ghcli_request_leave(ws->request);
  // What was taken of it before is not taken back.
  return r == GHTTP_ERR_INVALID && left < len ? GHCLI_OK : result_of(r);
}

size_t ghcli_ws_unsent(const GHCLI_WebSocket * ws) {
  return ws == NULL ? 0 : ghttp_ws_session_output_size(ws->session);
}

GHCLI_Result ghcli_ws_ping(GHCLI_WebSocket * ws, const void * data, size_t len) {
  if (!is_open(ws)) {
    return GHCLI_ERR_INVALID;
  }
  ghcli_request_enter(ws->request);
  const GHTTP_Result r =
      ghttp_ws_session_ping(ws->session, ghcli_now_ms(), data, len);
  if (r == GHTTP_ERR_LIMIT) {
    ws->room_owed = 1;
  }
  ws->sending++;
  run(ws);
  ws->sending--;
  end_if_broken(ws, r);
  ghcli_request_leave(ws->request);
  return r == GHTTP_ERR_LIMIT ? GHCLI_ERR_REFUSED : result_of(r);
}

GHCLI_Result ghcli_ws_close(
    GHCLI_WebSocket * ws, uint16_t code, const char * reason, size_t reason_len) {
  if (!is_open(ws) || (reason == NULL && reason_len > 0)) {
    return GHCLI_ERR_INVALID;
  }
  ghcli_request_enter(ws->request);
  const GHTTP_Result r = ghttp_ws_session_close(
      ws->session, ghcli_now_ms(), code, (const uint8_t *)reason, reason_len);
  run(ws);
  end_if_broken(ws, r);
  ghcli_request_leave(ws->request);
  return result_of(r);
}

void ghcli_ws_pause(GHCLI_WebSocket * ws) {
  if (ws != NULL) {
    ws->paused = 1;
    // What is sent meanwhile goes ahead of what the server's next frame brings about: a
    // Close would end a message in the middle.
    ghttp_ws_session_hold(ws->session);
  }
}

void ghcli_ws_resume(GHCLI_WebSocket * ws) {
  if (ws == NULL || !ws->paused) {
    return;
  }
  ws->paused = 0;
  if (ws->session != NULL && !ws->ended) {
    ghcli_request_enter(ws->request);
    ghttp_ws_session_release(ws->session, ghcli_now_ms());
    run(ws);
    ghcli_request_leave(ws->request);
  }
}

GHCLI_Result ghcli_ws_cancel(GHCLI_WebSocket * ws) {
  return ws == NULL ? GHCLI_ERR_INVALID : ghcli_request_cancel(ws->request);
}

void ghcli_ws_release(GHCLI_WebSocket * ws) {
  if (ws != NULL) {
    ghcli_request_release(ws->request);
  }
}

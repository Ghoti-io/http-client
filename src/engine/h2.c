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
 * The HTTP/2 engine; see h2.h, and documentation/design.md, "HTTP/2".
 *
 * `http`'s connection has the frames, the compression, the windows and the limits on
 * what a server may send. This file has the requests: what is waiting to be sent of
 * each, whose turn it is, how far each is, and what is timed.
 */

#include <ghoti.io/http-client/macros.h>

#include "h2.h"
#include "message.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/http/buffer.h>
#include <ghoti.io/http/h2conn.h>
#include <ghoti.io/http/request.h>
#include <ghoti.io/http/response.h>

#include <string.h>

/** One request. */
typedef struct Exchange {
  GHCLI_EngineStream * stream;
  struct Exchange * next;
  struct Exchange * previous;
  GHTTP_Request * ask; // Until it is sent, else NULL.
  int https;
  GHTTP_Result refused; // Why it cannot be sent.
  uint32_t id;         // Once it is.
  uint64_t begun_at;   // How many octets the connection had been given before it.

  GHTTP_Buffer * content; // Waiting for its turn and for the windows, from content_at.
  size_t content_at;
  GHTTP_Headers * trailers;
  int held;       // The content waits for a 100.
  int end_wanted; // There is no more of it than `content`.
  int over;       // Its end is in the output.
  uint64_t over_at; // How many octets the connection has been given then.
  int sent;       // And they have been written.
  int stopped;    // The rest of the content is not sent.

  int upgrade;    // Another protocol was asked for,
  int tunnel;     // and the server has switched to it,
  int half;       // and has ended its side of that.
  uint64_t asked_ms;

  uint64_t interims;
  int answered; // Some of a response arrived.
  int head_done;

  uint64_t moved_ms; // Content was sent, or began to wait.
  uint64_t held_ms;  // The wait for a 100 began.
  uint64_t sent_ms;
  uint64_t read_ms;
} Exchange;

typedef struct H2 {
  GHTTP_H2Conn * conn;
  Exchange * first; // In the order of their turns.
  Exchange * last;
  size_t count;
  size_t unsent; // Of them, those with an `ask`.
  GHCLI_EngineClosing dead;
  GHTTP_Result broken; // What went wrong where nothing could be told.
  int going_away; // The server takes no more.
  int settled;    // Its settings have come.
  int checking;   // A PING was sent to see whether the server is there.
  uint64_t given; // Octets of the output that were written.
  uint64_t wrote_ms; // Output was written, or began to wait.
  uint64_t heard_ms; // Octets arrived.
  uint64_t checked_ms;
  uint64_t freed_ms; // A stream last ended.
} H2;

static H2 * of(const GHCLI_Engine * e) {
  return e->state;
}

// ---- Exchanges --------------------------------------------------------------------

static void link_last(H2 * h, Exchange * x) {
  x->previous = h->last;
  x->next = NULL;
  if (h->last != NULL) {
    h->last->next = x;
  } else {
    h->first = x;
  }
  h->last = x;
}

static void unlink_it(H2 * h, Exchange * x) {
  if (x->previous != NULL) {
    x->previous->next = x->next;
  } else {
    h->first = x->next;
  }
  if (x->next != NULL) {
    x->next->previous = x->previous;
  } else {
    h->last = x->previous;
  }
}

static void forget(GHCLI_Engine * e, Exchange * x) {
  H2 * h = of(e);
  unlink_it(h, x);
  h->count--;
  h->unsent -= x->ask != NULL;
  if (x->ask == NULL) {
    h->freed_ms = e->now_ms;
  }
  x->stream->state = NULL;
  ghttp_request_destroy(x->ask);
  ghttp_buffer_destroy(x->content);
  ghttp_headers_destroy(x->trailers);
  gcu_allocator_free(e->allocator, x);
}

static Exchange * find(const H2 * h, uint32_t id) {
  Exchange * x = h->first;
  while (x != NULL && (x->ask != NULL || x->id != id)) {
    x = x->next;
  }
  return x;
}

static size_t waiting(const Exchange * x) {
  return ghttp_buffer_size(x->content) - x->content_at;
}

static GHCLI_Processed processed(const H2 * h, const Exchange * x) {
  return x->answered                                  ? GHCLI_PROCESSED_YES
      : x->ask != NULL || h->given <= x->begun_at ? GHCLI_PROCESSED_NO
                                                      : GHCLI_PROCESSED_MAYBE;
}

static void end(GHCLI_Engine * e, Exchange * x, const GHCLI_EngineEnd * how) {
  GHCLI_EngineStream * const s = x->stream;
  forget(e, x);
  ghcli_engine_report_end(s, how);
}

// The stream fails, and the connection goes on.
static void fail(GHCLI_Engine * e, Exchange * x, GHCLI_Result r, GHCLI_Cause cause,
    const char * setting) {
  H2 * h = of(e);
  const GHCLI_EngineEnd how = {
      .result = r, .cause = cause, .processed = processed(h, x), .setting = setting};
  if (x->ask == NULL) {
    (void)ghttp_h2_conn_reset_stream(h->conn, x->id, GHTTP_H2_CANCEL);
  }
  end(e, x, &how);
}

// The connection is over, and every request with it. A report may begin none: there is no
// room on an engine that is closing.
static void fail_all(GHCLI_Engine * e, GHCLI_EngineClosing closing, GHCLI_Result r,
    GHCLI_Cause cause, const char * setting, uint32_t code) {
  H2 * h = of(e);
  h->dead = closing;
  while (h->first != NULL) {
    const GHCLI_EngineEnd how = {.result = r,
        .cause = cause,
        .processed = processed(h, h->first),
        .setting = setting,
        .code = code};
    end(e, h->first, &how);
  }
}

// The connection's own error. Its GOAWAY is in the output.
static void fail_http(GHCLI_Engine * e, GHTTP_Result r) {
  fail_all(e, GHCLI_ENGINE_CLOSE, ghcli_engine_result(r),
      r == GHTTP_ERR_OOM         ? GHCLI_CAUSE_MEMORY
          : r == GHTTP_ERR_INVALID ? GHCLI_CAUSE_INTERNAL
                                   : GHCLI_CAUSE_PROTOCOL,
      NULL, 0);
}

// ---- Sending -------------------------------------------------------------------------

static void note_output(GHCLI_Engine * e, size_t before) {
  if (before == 0) {
    of(e)->wrote_ms = e->now_ms;
  }
}

// The end of the content is in the output.
static void content_over(H2 * h, Exchange * x) {
  x->over = 1;
  x->over_at = h->given + ghttp_h2_conn_output_size(h->conn);
}

// Give the connection a request that waited, or that did not have to.
static GHTTP_Result send_ask(GHCLI_Engine * e, Exchange * x) {
  H2 * h = of(e);
  const size_t before = ghttp_h2_conn_output_size(h->conn);
  const int all = !x->upgrade && !x->stream->sending && !x->held && x->trailers == NULL &&
      !x->end_wanted && waiting(x) == 0;
  uint32_t id = 0;
  const GHTTP_Result r = ghttp_h2_conn_send_request(
      h->conn, x->ask, x->https ? "https" : "http", all, &id);
  if (r != GHTTP_OK) {
    return r;
  }
  note_output(e, before);
  ghttp_request_destroy(x->ask);
  x->ask = NULL;
  h->unsent--;
  x->id = id;
  x->begun_at = h->given + before;
  x->held_ms = x->moved_ms = x->read_ms = e->now_ms;
  if (all) {
    content_over(h, x);
  } else if (x->upgrade) {
    x->over_at = h->given + ghttp_h2_conn_output_size(h->conn); // of the head
  }
  return GHTTP_OK;
}

static int is_ready(const H2 * h, const Exchange * x) {
  if (x->ask != NULL) {
    return !h->checking &&
        (x->upgrade ? ghttp_h2_conn_can_send_extended_connect(h->conn)
                    : ghttp_h2_conn_can_open_stream(h->conn));
  }
  if (x->over || x->stopped || x->held) {
    return 0;
  }
  return waiting(x) > 0 ? ghttp_h2_conn_send_window(h->conn, x->id) > 0
                        : x->end_wanted;
}

// One frame of content, or its end.
static GHTTP_Result send_some(GHCLI_Engine * e, Exchange * x) {
  H2 * h = of(e);
  const size_t before = ghttp_h2_conn_output_size(h->conn);
  size_t n = waiting(x);
  GHTTP_Result r = GHTTP_OK;
  if (n > 0 || x->trailers == NULL) {
    const uint8_t * from =
        n == 0 ? NULL : (const uint8_t *)ghttp_buffer_data(x->content) + x->content_at;
    n = n < GHCLI_H2_TURN ? n : GHCLI_H2_TURN;
    const int last = x->end_wanted && x->trailers == NULL && n == waiting(x);
    size_t taken = 0;
    r = ghttp_h2_conn_send_data(h->conn, x->id, from, n, last, &taken);
    if (r != GHTTP_OK) {
      return r;
    }
    x->content_at += taken;
    x->moved_ms = e->now_ms;
    if (waiting(x) == 0) {
      ghttp_buffer_clear(x->content);
      x->content_at = 0;
    }
    if (last && taken == n) {
      content_over(h, x);
    }
  }
  if (!x->over && x->trailers != NULL && x->end_wanted && waiting(x) == 0) {
    r = ghttp_h2_conn_send_trailers(h->conn, x->id, x->trailers);
    if (r == GHTTP_OK) {
      content_over(h, x);
    }
  }
  note_output(e, before);
  return r;
}

// Fill the output, a frame of each request that has something in turn. What cannot be
// sent for a reason of its own is told by after(), not from here: this runs inside calls
// that make no reports.
static void pump(GHCLI_Engine * e) {
  H2 * h = of(e);
  Exchange * x = h->first;
  while (h->dead == GHCLI_ENGINE_OPEN && h->broken == GHTTP_OK && x != NULL &&
      ghttp_h2_conn_output_size(h->conn) < GHCLI_H2_OUTPUT_MAX) {
    if (x->refused != GHTTP_OK || !is_ready(h, x)) {
      x = x->next;
      continue;
    }
    const int asking = x->ask != NULL;
    const GHTTP_Result r = asking ? send_ask(e, x) : send_some(e, x);
    if (r != GHTTP_OK && (r == GHTTP_ERR_OOM || !asking)) {
      h->broken = r;
    } else if (r != GHTTP_OK) {
      x->refused = r;
    } else {
      // To the end of the line, and from the front of it again.
      unlink_it(h, x);
      link_last(h, x);
    }
    x = h->first;
  }
}

// ---- What is told after a call --------------------------------------------------------

// The content need not wait any longer.
static void release(GHCLI_Engine * e, Exchange * x) {
  x->held = 0;
  x->moved_ms = e->now_ms;
}

static int wants_content(const Exchange * x) {
  return x->stream->short_taken && !x->held && !x->stopped &&
      waiting(x) <= GHCLI_H2_CONTENT_MAX / 2;
}

static int h2_tunnels(const GHCLI_Engine * e) {
  const H2 * h = of(e);
  GHTTP_H2Settings peer;
  ghttp_h2_conn_peer_settings(h->conn, &peer);
  return !h->settled ? -1 : peer.enable_connect_protocol == 1;
}

static void complete(GHCLI_Engine * e, Exchange * x);

// Send what can be sent, tell what came of it, and close when nothing is left. Each
// report may change everything, so each look begins at the front.
static void after(GHCLI_Engine * e) {
  H2 * h = of(e);
  for (int again = 1; again && h->dead == GHCLI_ENGINE_OPEN;) {
    again = 0;
    pump(e);
    if (h->broken != GHTTP_OK) {
      fail_http(e, h->broken);
      return;
    }
    for (Exchange * x = h->first; x != NULL && !again; x = x->next) {
      if (x->ask != NULL && x->upgrade && h->settled && h2_tunnels(e) == 0) {
        const GHCLI_EngineEnd how = {.result = GHCLI_ERR_UNSUPPORTED,
            .cause = GHCLI_CAUSE_PROTOCOL,
            .processed = GHCLI_PROCESSED_NO};
        end(e, x, &how);
        again = 1;
      } else if (x->half && x->over) {
        complete(e, x);
        again = 1;
      } else if (x->refused != GHTTP_OK) {
        // The codec's one limit of a request itself is what the server said it takes.
        const int large = x->refused == GHTTP_ERR_LIMIT;
        const GHCLI_EngineEnd how = {.result = ghcli_engine_result(x->refused),
            .cause = large ? GHCLI_CAUSE_LIMIT : GHCLI_CAUSE_INTERNAL,
            .processed = GHCLI_PROCESSED_NO,
            .setting = large ? GHCLI_H2_HEAD_LIMIT : NULL};
        end(e, x, &how);
        again = 1;
      } else if (wants_content(x)) {
        (void)ghcli_engine_report_room(x->stream);
        again = 1;
      }
      if (again) {
        break;
      }
    }
  }
  if (h->dead == GHCLI_ENGINE_OPEN && h->first == NULL &&
      (e->draining || h->going_away)) {
    (void)ghttp_h2_conn_shutdown(h->conn, GHTTP_H2_NO_ERROR, NULL, 0);
    h->dead = GHCLI_ENGINE_CLOSE;
  }
}

// ---- Requests -------------------------------------------------------------------------------

static GHCLI_Result h2_begin(GHCLI_Engine * e, GHCLI_EngineStream * s,
    const GHCLI_EngineRequest * q) {
  H2 * h = of(e);
  if (ghcli_engine_method_is(q, "CONNECT") != (q->upgrade != NULL)) {
    return GHCLI_ERR_UNSUPPORTED; // A proxy's tunnel is not made here.
  }
  if (q->upgrade != NULL && h2_tunnels(e) == 0) {
    return GHCLI_ERR_UNSUPPORTED; // after() says it of those that waited to know.
  }
  Exchange * x = gcu_allocator_calloc(e->allocator, 1, sizeof *x);
  if (x == NULL) {
    return GHCLI_ERR_OOM;
  }
  x->stream = s;
  x->https = strcmp(q->scheme, "https") == 0;
  x->held = q->expect_continue;
  x->upgrade = q->upgrade != NULL;
  x->asked_ms = e->now_ms;
  GHTTP_Result r = ghttp_request_create(e->allocator, &x->ask);
  if (r == GHTTP_OK) {
    r = ghcli_engine_fill(e->allocator, x->ask, q, 0, q->expect_continue);
  }
  if (r == GHTTP_OK) {
    r = ghttp_buffer_create(e->allocator, &x->content);
  }
  if (r == GHTTP_OK && h->count == 0 &&
      e->now_ms - h->heard_ms >= GHCLI_H2_CHECK_AFTER_MS) {
    // RFC 9113 section 8.7: is anyone there? What was never sent may be sent elsewhere,
    // whatever it is, so the request waits for the answer.
    static const uint8_t mark[8] = {0};
    const size_t before = ghttp_h2_conn_output_size(h->conn);
    r = ghttp_h2_conn_ping(h->conn, mark);
    if (r == GHTTP_OK) {
      note_output(e, before);
      h->checking = 1;
      h->checked_ms = e->now_ms;
    }
  }
  s->state = x;
  link_last(h, x);
  h->count++;
  h->unsent++;
  if (r == GHTTP_OK && is_ready(h, x)) {
    r = send_ask(e, x);
  }
  if (r != GHTTP_OK) {
    forget(e, x);
  }
  return ghcli_engine_result(r);
}

static GHCLI_Result h2_send(GHCLI_Engine * e, GHCLI_EngineStream * s,
    const uint8_t * data, size_t len, int last, size_t * out_taken) {
  Exchange * x = s->state;
  const size_t there = waiting(x);
  const size_t room = there < GHCLI_H2_CONTENT_MAX ? GHCLI_H2_CONTENT_MAX - there : 0;
  const size_t n = x->held ? 0 : len < room ? len : room;
  if (n > 0) {
    if (there == 0) {
      x->moved_ms = e->now_ms;
    }
    const GHTTP_Result r = ghttp_buffer_append(x->content, data, n);
    if (r != GHTTP_OK) {
      fail(e, x, ghcli_engine_result(r), GHCLI_CAUSE_MEMORY, NULL);
      return ghcli_engine_result(r);
    }
  }
  *out_taken = n;
  if (last && n == len) {
    x->end_wanted = 1;
  }
  pump(e);
  return GHCLI_OK;
}

static GHCLI_Result h2_trailers(GHCLI_Engine * e, GHCLI_EngineStream * s,
    const GHCLI_EngineField * fields, size_t field_count) {
  Exchange * x = s->state;
  GHTTP_Result r = GHTTP_OK;
  if (field_count > 0) {
    r = ghttp_headers_create(e->allocator, &x->trailers);
  }
  for (size_t i = 0; r == GHTTP_OK && i < field_count; i++) {
    r = ghcli_engine_add_field(e->allocator, x->trailers, &fields[i]);
  }
  if (r != GHTTP_OK) {
    fail(e, x, ghcli_engine_result(r), GHCLI_CAUSE_MEMORY, NULL);
    return ghcli_engine_result(r);
  }
  x->end_wanted = 1;
  pump(e);
  return GHCLI_OK;
}

static void h2_consume(GHCLI_Engine * e, GHCLI_EngineStream * s, size_t n) {
  H2 * h = of(e);
  Exchange * x = s->state;
  const size_t before = ghttp_h2_conn_output_size(h->conn);
  const GHTTP_Result r = ghttp_h2_conn_consume_stream(h->conn, x->id, n);
  if (r != GHTTP_OK) {
    h->broken = r;
  }
  note_output(e, before);
  if (s->unread + n >= e->limits.max_stream_buffered_bytes) {
    x->read_ms = e->now_ms; // The server was made to wait; its time starts again.
  }
}

static GHCLI_Processed h2_cancel(GHCLI_Engine * e, GHCLI_EngineStream * s) {
  H2 * h = of(e);
  Exchange * x = s->state;
  GHCLI_Processed what = processed(h, x);
  if (x->ask == NULL && !e->failed) {
    const size_t before = ghttp_h2_conn_output_size(h->conn);
    (void)ghttp_h2_conn_reset_stream(h->conn, x->id, GHTTP_H2_CANCEL);
    note_output(e, before);
    if (what == GHCLI_PROCESSED_NO) {
      what = GHCLI_PROCESSED_MAYBE; // Its head is in the output, and will be sent.
    }
  }
  forget(e, x);
  return what;
}

// ---- What the server sends ---------------------------------------------------------------------

// The response is complete, and with it the exchange, whatever of the request is left.
static void complete(GHCLI_Engine * e, Exchange * x) {
  H2 * h = of(e);
  if (!x->over) {
    (void)ghttp_h2_conn_reset_stream(h->conn, x->id, GHTTP_H2_CANCEL);
  }
  const GHCLI_EngineEnd how = {.processed = GHCLI_PROCESSED_YES};
  end(e, x, &how);
}

// The server's side is over. Of a tunnel, what this side has sent and ended still goes.
static void all_came(GHCLI_Engine * e, Exchange * x) {
  if (x->tunnel && x->end_wanted && !x->over) {
    x->half = 1;
  } else {
    complete(e, x);
  }
}

static void take_head(GHCLI_Engine * e, Exchange * x, const GHTTP_H2Event * ev) {
  const GHTTP_Response * const m = ghttp_h2_conn_response(of(e)->conn);
  GHCLI_EngineHead head = {.major = 2,
      .status = ghttp_response_status(m),
      .fields = ghttp_response_headers_const(m)};
  x->answered = 1;
  x->read_ms = e->now_ms;
  if (ev->interim) {
    if (++x->interims > e->limits.max_interim_responses) {
      fail(e, x, GHCLI_ERR_LIMIT, GHCLI_CAUSE_LIMIT, "max_interim_responses");
    } else if (ghcli_engine_report_interim(x->stream, &head) && head.status == 100) {
      release(e, x);
    }
    return;
  }
  x->head_done = 1;
  if (ev->tunnel) {
    x->tunnel = 1;
    x->sent = 0;
    ghcli_engine_open_tunnel(x->stream);
  } else if (x->upgrade) {
    x->end_wanted = 1; // It said no, and there is nothing to send.
  }
  // As in HTTP/1.1: it refuses the content, or was to say whether to send it.
  if (!x->over && !x->upgrade && (x->held || head.status >= 300)) {
    x->stopped = 1;
    x->held = 0;
    ghcli_engine_stop_sending(x->stream);
    head.content_stopped = 1;
  }
  if (ghcli_engine_report_head(x->stream, &head) && ev->end_stream) {
    all_came(e, x);
  }
}

static void take_content(GHCLI_Engine * e, Exchange * x, const GHTTP_H2Event * ev) {
  x->read_ms = e->now_ms;
  if (ev->data_len > 0 &&
      !ghcli_engine_report_content(x->stream, ev->data, ev->data_len)) {
    return;
  }
  if (ev->end_stream) {
    all_came(e, x);
  }
}

// The server ended the stream, or the codec did for what the server sent on it.
static void take_reset(GHCLI_Engine * e, Exchange * x, const GHTTP_H2Event * ev) {
  GHCLI_EngineEnd how = {.result = GHCLI_ERR_IO,
      .cause = GHCLI_CAUSE_REFUSED,
      .processed = processed(of(e), x),
      .code = ev->error_code};
  if (ev->type == GHTTP_H2_EVENT_STREAM_ERROR) {
    how.result = GHCLI_ERR_CORRUPT;
    how.cause = GHCLI_CAUSE_PROTOCOL;
    if (ev->error_code == GHTTP_H2_ENHANCE_YOUR_CALM) {
      how.result = GHCLI_ERR_LIMIT;
      how.cause = GHCLI_CAUSE_LIMIT;
      how.setting = x->head_done ? "max_content_bytes" : "max_response_head_bytes";
    }
    how.processed = GHCLI_PROCESSED_YES; // It answered, if badly.
  } else if (!x->answered && (ev->type == GHTTP_H2_EVENT_STREAM_UNPROCESSED ||
                                 ev->error_code == GHTTP_H2_REFUSED_STREAM ||
                                 ev->error_code == GHTTP_H2_HTTP_1_1_REQUIRED)) {
    // RFC 9113 section 8.7. The last one's request was not taken either: it is asked for
    // in another protocol. A server that answered cannot say so.
    how.processed = GHCLI_PROCESSED_NO;
  }
  end(e, x, &how);
}

// What has not been sent will not be: its place is another connection.
static void turn_away(GHCLI_Engine * e, uint32_t code) {
  H2 * h = of(e);
  h->going_away = 1;
  for (Exchange * x = h->first; x != NULL;) {
    if (x->ask == NULL) {
      x = x->next;
      continue;
    }
    const GHCLI_EngineEnd how = {.result = GHCLI_ERR_IO,
        .cause = GHCLI_CAUSE_REFUSED,
        .processed = GHCLI_PROCESSED_NO,
        .code = code};
    end(e, x, &how);
    x = h->first;
  }
}

static void take_event(GHCLI_Engine * e, const GHTTP_H2Event * ev) {
  H2 * h = of(e);
  if (ev->type == GHTTP_H2_EVENT_GOAWAY) {
    turn_away(e, ev->error_code);
    return;
  }
  if (ev->type == GHTTP_H2_EVENT_SETTINGS) {
    h->settled = 1;
    return;
  }
  if (ev->type == GHTTP_H2_EVENT_PING_ACK) {
    h->checking = 0;
    return;
  }
  if (ev->type == GHTTP_H2_EVENT_DATA && ev->data_len > 0 &&
      ghttp_h2_conn_stream_is_active(h->conn, ev->stream_id)) {
    // The connection's credit goes back at once and the stream's when the application
    // has read, so a response that nobody reads holds up no other.
    const GHTTP_Result r =
        ghttp_h2_conn_consume_connection(h->conn, ev->stream_id, ev->data_len);
    if (r != GHTTP_OK) {
      h->broken = r;
      return;
    }
  }
  Exchange * const x = ev->stream_id == 0 ? NULL : find(h, ev->stream_id);
  if (x == NULL) {
    return; // Canceled, or the connection's.
  }
  switch (ev->type) {
  case GHTTP_H2_EVENT_HEADERS:
    take_head(e, x, ev);
    break;
  case GHTTP_H2_EVENT_DATA:
    take_content(e, x, ev);
    break;
  case GHTTP_H2_EVENT_TRAILERS: {
    const GHTTP_Headers * const fields = ghttp_h2_conn_trailers(h->conn);
    if (ghttp_headers_count(fields) == 0 ||
        ghcli_engine_report_trailers(x->stream, fields)) {
      complete(e, x);
    }
    break;
  }
  case GHTTP_H2_EVENT_STREAM_RESET:
  case GHTTP_H2_EVENT_STREAM_ERROR:
  case GHTTP_H2_EVENT_STREAM_UNPROCESSED:
    take_reset(e, x, ev);
    break;
  default:
    break;
  }
}

static void h2_feed(
    GHCLI_Engine * e, const uint8_t * data, size_t len, size_t * out_taken) {
  H2 * h = of(e);
  size_t off = 0;
  if (len > 0) {
    h->heard_ms = e->now_ms;
  }
  const size_t before = ghttp_h2_conn_output_size(h->conn);
  while (h->dead == GHCLI_ENGINE_OPEN && h->broken == GHTTP_OK) {
    size_t used = 0;
    GHTTP_H2Event ev;
    const GHTTP_Result r =
        ghttp_h2_conn_feed(h->conn, off < len ? data + off : NULL, len - off, &used, &ev);
    if (r != GHTTP_OK) {
      fail_http(e, r);
      break;
    }
    off += used;
    if (ev.type == GHTTP_H2_EVENT_NEED_MORE) {
      break;
    }
    take_event(e, &ev);
  }
  if (ghttp_h2_conn_output_size(h->conn) > 0) {
    note_output(e, before);
  }
  after(e);
  // What a dead connection still brings goes nowhere.
  *out_taken = h->dead == GHCLI_ENGINE_OPEN ? off : len;
}

static void h2_eof(GHCLI_Engine * e, int clean) {
  (void)clean; // Every response says where it ends.
  if (of(e)->dead == GHCLI_ENGINE_OPEN) {
    fail_all(e, GHCLI_ENGINE_CLOSE, GHCLI_ERR_IO, GHCLI_CAUSE_CUT, NULL, 0);
  }
}

// A server that makes this end answer without taking the answers has to wait.
static int h2_wants_read(const GHCLI_Engine * e) {
  const H2 * h = of(e);
  return h->dead == GHCLI_ENGINE_OPEN &&
      ghttp_h2_conn_output_size(h->conn) < 4 * GHCLI_H2_OUTPUT_MAX;
}

static const uint8_t * h2_output(const GHCLI_Engine * e, size_t * out_len) {
  return ghttp_h2_conn_output(of(e)->conn, out_len);
}

static void h2_output_consume(GHCLI_Engine * e, size_t n) {
  H2 * h = of(e);
  if (n == 0) {
    return;
  }
  ghttp_h2_conn_output_consume(h->conn, n);
  h->given += n;
  h->wrote_ms = e->now_ms;
  for (Exchange * x = h->first; x != NULL; x = x->next) {
    if ((x->over || (x->upgrade && x->ask == NULL && !x->head_done)) && !x->sent &&
        h->given >= x->over_at) {
      x->sent = 1;
      x->sent_ms = e->now_ms;
    }
  }
  after(e);
}

// ---- Time ----------------------------------------------------------------------------------------

static uint64_t later(uint64_t at, uint64_t ms) {
  return ms > UINT64_MAX - at ? UINT64_MAX : at + ms;
}

// As in HTTP/1.1, the one thing that is waited for, until when, and its setting.
static uint64_t waiting_until(
    const GHCLI_Engine * e, const Exchange * x, const char ** out_setting) {
  *out_setting = NULL;
  if (x->ask != NULL) {
    // For the PING, or for a place among the streams: a slow response ahead has a time.
    // But a server that never sends its settings has none.
    if (x->upgrade && !of(e)->settled) {
      *out_setting = "response_head_ms";
      return later(x->asked_ms, e->timeouts.response_head_ms);
    }
    // With no stream open and no PING out, there is none ahead to have a time:
    // the server allows no stream (RFC 9113 section 6.5.2 lets it, for a
    // while), and the wait for one has its own.
    const H2 * h = of(e);
    if (h->unsent == h->count && !h->checking) {
      *out_setting = "response_head_ms";
      return later(x->asked_ms > h->freed_ms ? x->asked_ms : h->freed_ms,
          e->timeouts.response_head_ms);
    }
    return GHCLI_NO_DEADLINE;
  }
  if (x->held) {
    *out_setting = "expect_ms";
    return later(x->held_ms, e->timeouts.expect_ms);
  }
  if (!x->stopped && waiting(x) > 0) {
    *out_setting = "write_stall_ms";
    return later(x->moved_ms, e->timeouts.write_stall_ms);
  }
  if (!x->sent && !x->stopped) {
    return GHCLI_NO_DEADLINE;
  }
  if (!x->head_done) {
    *out_setting = "response_head_ms";
    return later(x->sent_ms, e->timeouts.response_head_ms);
  }
  if (x->stream->unread >= e->limits.max_stream_buffered_bytes) {
    return GHCLI_NO_DEADLINE;
  }
  *out_setting = "read_stall_ms";
  return later(x->sent && x->sent_ms > x->read_ms ? x->sent_ms : x->read_ms,
      e->timeouts.read_stall_ms);
}

// What the whole connection waits for.
static uint64_t connection_until(const GHCLI_Engine * e) {
  const H2 * h = of(e);
  const uint64_t check = h->checking ? later(h->checked_ms, GHCLI_H2_CHECK_MS)
                                     : GHCLI_NO_DEADLINE;
  const uint64_t stall = ghttp_h2_conn_output_size(h->conn) > 0
      ? later(h->wrote_ms, e->timeouts.write_stall_ms)
      : GHCLI_NO_DEADLINE;
  return check < stall ? check : stall;
}

static uint64_t h2_next_deadline(const GHCLI_Engine * e) {
  const H2 * h = of(e);
  if (h->dead != GHCLI_ENGINE_OPEN) {
    return GHCLI_NO_DEADLINE;
  }
  uint64_t at = connection_until(e);
  for (const Exchange * x = h->first; x != NULL; x = x->next) {
    const char * setting = NULL;
    const uint64_t its = waiting_until(e, x, &setting);
    at = its < at ? its : at;
  }
  return at;
}

static void h2_tick(GHCLI_Engine * e) {
  H2 * h = of(e);
  ghttp_h2_conn_tick(h->conn, e->now_ms);
  if (h->dead != GHCLI_ENGINE_OPEN) {
    return;
  }
  if (e->now_ms >= connection_until(e)) {
    if (h->checking) {
      fail_all(e, GHCLI_ENGINE_ABORT, GHCLI_ERR_IO, GHCLI_CAUSE_CUT, NULL, 0);
    } else {
      fail_all(e, GHCLI_ENGINE_ABORT, GHCLI_ERR_IO, GHCLI_CAUSE_TIMEOUT,
          "write_stall_ms", 0);
    }
    return;
  }
  for (Exchange * x = h->first; x != NULL;) {
    const char * setting = NULL;
    if (e->now_ms < waiting_until(e, x, &setting)) {
      x = x->next;
      continue;
    }
    if (x->held) {
      release(e, x); // RFC 9110 section 10.1.1: not for ever.
    } else {
      fail(e, x, GHCLI_ERR_IO, GHCLI_CAUSE_TIMEOUT, setting);
    }
    x = h->first;
  }
  after(e);
}

// ---- The rest ----------------------------------------------------------------------------------------

static size_t h2_room(const GHCLI_Engine * e) {
  const H2 * h = of(e);
  if (h->dead != GHCLI_ENGINE_OPEN || h->going_away || h->broken != GHTTP_OK) {
    return 0;
  }
  GHTTP_H2Settings peer;
  ghttp_h2_conn_peer_settings(h->conn, &peer);
  const size_t most = peer.max_concurrent_streams < GHCLI_H2_STREAMS_MAX
      ? peer.max_concurrent_streams
      : GHCLI_H2_STREAMS_MAX;
  // Without a stream in use, one that cannot be opened now never will be.
  if (h->count >= most || (h->count == 0 && !ghttp_h2_conn_can_open_stream(h->conn))) {
    return 0;
  }
  return most - h->count;
}

static int h2_reusable(const GHCLI_Engine * e) {
  const H2 * h = of(e);
  return h->dead == GHCLI_ENGINE_OPEN && !h->going_away;
}

static void h2_drain(GHCLI_Engine * e) {
  after(e);
}

static GHCLI_EngineClosing h2_closing(const GHCLI_Engine * e) {
  return of(e)->dead;
}

static void h2_stop(GHCLI_Engine * e) {
  H2 * h = of(e);
  ghttp_h2_conn_destroy(h->conn);
  gcu_allocator_free(e->allocator, h);
  e->state = NULL;
}

static GHCLI_Result h2_start(GHCLI_Engine * e) {
  H2 * h = gcu_allocator_calloc(e->allocator, 1, sizeof *h);
  if (h == NULL) {
    return GHCLI_ERR_OOM;
  }
  e->state = h;
  h->heard_ms = h->wrote_ms = e->now_ms;
  GHTTP_H2Limits l;
  ghttp_h2_limits_default(&l);
  // The settings' checks keep these within their types.
  const uint64_t window = e->limits.max_stream_buffered_bytes;
  l.initial_window_size = (uint32_t)window;
  l.connection_window = window > GHCLI_H2_CONNECTION_WINDOW
      ? (uint32_t)window
      : GHCLI_H2_CONNECTION_WINDOW;
  l.max_header_list_bytes = (size_t)e->limits.max_response_head_bytes;
  l.max_header_block_bytes = l.max_header_list_bytes;
  l.max_header_count = (size_t)e->limits.max_response_fields;
  l.max_field_bytes = l.max_header_list_bytes;
  l.max_body_bytes = e->limits.max_content_bytes;
  l.max_streams = GHCLI_H2_STREAMS_MAX;
  l.manual_flow_control = 1;
  const GHTTP_Result r =
      ghttp_h2_conn_create(e->allocator, GHTTP_H2_CLIENT, &l, &h->conn);
  if (r != GHTTP_OK) {
    h2_stop(e);
  }
  return ghcli_engine_result(r);
}

const GHCLI_EngineOps * ghcli_engine_h2_ops(void) {
  static const GHCLI_EngineOps ops = {
      .start = h2_start,
      .stop = h2_stop,
      .feed = h2_feed,
      .eof = h2_eof,
      .wants_read = h2_wants_read,
      .output = h2_output,
      .output_consume = h2_output_consume,
      .tick = h2_tick,
      .next_deadline = h2_next_deadline,
      .room = h2_room,
      .begin = h2_begin,
      .send = h2_send,
      .trailers = h2_trailers,
      .consume = h2_consume,
      .cancel = h2_cancel,
      .tunnels = h2_tunnels,
      .reusable = h2_reusable,
      .drain = h2_drain,
      .closing = h2_closing,
  };
  return &ops;
}

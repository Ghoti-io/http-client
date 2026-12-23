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
 * The HTTP/1.1 engine; see h1.h, and documentation/design.md, "HTTP/1.1".
 *
 * The two halves of an exchange go on at the same time. `send` is how far the
 * request is; `head_done` and the parser say how far the response is. The exchange
 * ends with the response. After it, the connection carries another request only if
 * everything about this one was complete.
 */

#include <ghoti.io/http-client/macros.h>

#include "h1.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/http/buffer.h>
#include <ghoti.io/http/parser.h>
#include <ghoti.io/http/request.h>
#include <ghoti.io/http/response.h>
#include <ghoti.io/http/writer.h>

#include <string.h>

typedef enum Send {
  SEND_DONE = 0, // All of the request is in the output, or there is none.
  SEND_HOLD,     // The content waits for a 100.
  SEND_OPEN      // The content is being taken.
} Send;

typedef struct H1 {
  GHTTP_Parser * parser;
  GHTTP_Buffer * front; // Being sent, from front_off.
  size_t front_off;
  GHTTP_Buffer * back; // Written after it.
  GHCLI_EngineClosing dead;
  int peer_is_1_0; // The last response was HTTP/1.0.

  // The exchange.
  GHCLI_EngineStream * stream; // NULL between requests, and while discarding.
  int discarding;              // The rest of a canceled response.
  Send send;
  int chunked;
  int end_wanted;           // The content ended while held.
  GHTTP_Headers * trailers; // For then.
  int touched;              // Some of the request was written to the connection.
  int sent;                 // All of it was.
  int stopped;              // The rest of the content is not sent.
  int answered;             // Some of a response arrived.
  int interim;              // The message being read is a 1xx.
  uint64_t interims;
  int head_done;
  int keep;          // The response lets the connection live.
  int counted;       // The content has a length, or there is none.
  uint64_t left;     // Of it, for a counted one.

  // When things happened last.
  uint64_t wrote_ms;  // Output was taken, or began to wait.
  uint64_t sent_ms;   // The request was all written.
  uint64_t held_ms;   // The head was written, and the wait for a 100 began.
  uint64_t read_ms;   // Octets arrived, or could be taken again.
  uint64_t cancel_ms;
} H1;

static H1 * of(const GHCLI_Engine * e) {
  return e->state;
}

static GHCLI_Result result_of(GHTTP_Result r) {
  switch (r) {
  case GHTTP_OK:
    return GHCLI_OK;
  case GHTTP_ERR_OOM:
    return GHCLI_ERR_OOM;
  case GHTTP_ERR_INVALID:
    return GHCLI_ERR_INVALID;
  case GHTTP_ERR_LIMIT:
    return GHCLI_ERR_LIMIT;
  case GHTTP_ERR_UNSUPPORTED:
    return GHCLI_ERR_UNSUPPORTED;
  case GHTTP_ERR_CORRUPT:
    return GHCLI_ERR_CORRUPT;
  default:
    return GHCLI_ERR_INTERNAL;
  }
}

// ---- Output ---------------------------------------------------------------------

static size_t pending(const H1 * h) {
  return ghttp_buffer_size(h->front) - h->front_off + ghttp_buffer_size(h->back);
}

// After something was put into the back buffer.
static void wrote(GHCLI_Engine * e, H1 * h, size_t before) {
  if (h->front_off == ghttp_buffer_size(h->front)) {
    GHTTP_Buffer * const empty = h->front;
    ghttp_buffer_clear(empty);
    h->front = h->back;
    h->back = empty;
    h->front_off = 0;
  }
  if (before == 0) {
    h->wrote_ms = e->now_ms;
  }
}

static void drop_output(H1 * h) {
  ghttp_buffer_clear(h->front);
  ghttp_buffer_clear(h->back);
  h->front_off = 0;
}

// ---- The end of an exchange ------------------------------------------------------

static void forget(H1 * h) {
  ghttp_headers_destroy(h->trailers);
  h->trailers = NULL;
  h->stream = NULL;
  h->discarding = 0;
  h->send = SEND_DONE;
  h->chunked = h->end_wanted = 0;
  h->touched = h->sent = h->stopped = 0;
  h->answered = h->interim = h->head_done = 0;
  h->interims = 0;
  h->counted = 0;
  h->left = 0;
}

static void shut(H1 * h, GHCLI_EngineClosing how) {
  drop_output(h);
  forget(h);
  h->dead = how;
}

static GHCLI_Processed processed(const H1 * h) {
  return h->answered ? GHCLI_PROCESSED_YES
      : h->touched   ? GHCLI_PROCESSED_MAYBE
                     : GHCLI_PROCESSED_NO;
}

static void fail(
    H1 * h, GHCLI_Result r, GHCLI_EngineCause cause, const char * setting) {
  GHCLI_EngineStream * const s = h->stream;
  const GHCLI_EngineEnd end = {
      .result = r, .cause = cause, .processed = processed(h), .setting = setting};
  shut(h, GHCLI_ENGINE_ABORT);
  if (s != NULL) {
    ghcli_engine_report_end(s, &end);
  }
}

static void fail_http(H1 * h, GHTTP_Result r) {
  const char * setting = NULL;
  GHCLI_EngineCause cause = GHCLI_ENGINE_CAUSE_PROTOCOL;
  if (r == GHTTP_ERR_OOM) {
    cause = GHCLI_ENGINE_CAUSE_MEMORY;
  } else if (r == GHTTP_ERR_LIMIT) {
    cause = GHCLI_ENGINE_CAUSE_LIMIT;
    switch (ghttp_parser_limit_cap(h->parser)) {
    case GHTTP_LIMIT_MAX_BODY_BYTES:
    case GHTTP_LIMIT_MAX_CHUNK_SIZE:
      setting = "max_content_bytes";
      break;
    case GHTTP_LIMIT_MAX_HEADER_COUNT:
    case GHTTP_LIMIT_MAX_TRAILER_COUNT:
      setting = "max_response_fields";
      break;
    default:
      setting = "max_response_head_bytes";
      break;
    }
  } else if (r != GHTTP_ERR_CORRUPT && r != GHTTP_ERR_UNSUPPORTED) {
    cause = GHCLI_ENGINE_CAUSE_INTERNAL;
  }
  fail(h, result_of(r), cause, setting);
}

// The response is complete. @p rest: octets follow it that nothing asked for.
static void complete(GHCLI_Engine * e, H1 * h, int rest) {
  GHCLI_EngineStream * const s = h->stream;
  if (h->keep && h->sent && !h->stopped && !rest && !e->draining) {
    forget(h);
  } else {
    shut(h, GHCLI_ENGINE_CLOSE);
  }
  if (s != NULL) {
    const GHCLI_EngineEnd end = {.processed = GHCLI_PROCESSED_YES};
    ghcli_engine_report_end(s, &end);
  }
}

// ---- The request -------------------------------------------------------------------

// The strings of an engine's request have lengths, and the codec's end with a zero.
static GHTTP_Result with_text(const GHCLI_Allocator * a, const char * text,
    size_t len, GHTTP_Request * q,
    GHTTP_Result (*set)(GHTTP_Request *, const char *)) {
  char * copy = gcu_allocator_calloc(a, len + 1, 1);
  if (copy == NULL) {
    return GHTTP_ERR_OOM;
  }
  memcpy(copy, text, len);
  const GHTTP_Result r = set(q, copy);
  gcu_allocator_free(a, copy);
  return r;
}

static GHTTP_Result add_field(const GHCLI_Allocator * a, GHTTP_Headers * to,
    const char * name, size_t name_len, const char * value, size_t value_len) {
  if (value_len > SIZE_MAX - 2 || name_len > SIZE_MAX - 2 - value_len) {
    return GHTTP_ERR_OOM;
  }
  char * copy = gcu_allocator_calloc(a, name_len + value_len + 2, 1);
  if (copy == NULL) {
    return GHTTP_ERR_OOM;
  }
  memcpy(copy, name, name_len);
  if (value_len != 0) {
    memcpy(copy + name_len + 1, value, value_len);
  }
  const GHTTP_Result r = ghttp_headers_add(to, copy, copy + name_len + 1);
  gcu_allocator_free(a, copy);
  return r;
}

static int method_is(const GHCLI_EngineRequest * q, const char * name) {
  return q->method_len == strlen(name) &&
      memcmp(q->method, name, q->method_len) == 0;
}

static GHTTP_Result fill_request(const GHCLI_Allocator * a, GHTTP_Request * to,
    const GHCLI_EngineRequest * q, int expect) {
  GHTTP_Headers * const fields = ghttp_request_headers(to);
  GHTTP_Result r =
      with_text(a, q->method, q->method_len, to, ghttp_request_set_method);
  if (r == GHTTP_OK) {
    r = with_text(a, q->target, q->target_len, to, ghttp_request_set_target);
  }
  // First, as RFC 9110 section 7.2 asks.
  if (r == GHTTP_OK) {
    r = add_field(a, fields, "Host", 4, q->authority, q->authority_len);
  }
  for (size_t i = 0; r == GHTTP_OK && i < q->field_count; i++) {
    const GHCLI_EngineField * f = &q->fields[i];
    r = add_field(a, fields, f->name, f->name_len, f->value, f->value_len);
  }
  if (r != GHTTP_OK) {
    return r;
  }
  if (q->content == GHCLI_ENGINE_CONTENT_STREAMED) {
    r = ghttp_headers_add(fields, "Transfer-Encoding", "chunked");
  } else if (q->content == GHCLI_ENGINE_CONTENT_LENGTH || method_is(q, "POST") ||
      method_is(q, "PUT") || method_is(q, "PATCH")) {
    // RFC 9110 section 8.6: also a zero, where the method expects content.
    char digits[21];
    size_t at = sizeof digits - 1;
    uint64_t n =
        q->content == GHCLI_ENGINE_CONTENT_LENGTH ? q->content_length : 0;
    digits[at] = '\0';
    do {
      digits[--at] = (char)('0' + (int)(n % 10));
      n /= 10;
    } while (n != 0);
    r = ghttp_headers_add(fields, "Content-Length", digits + at);
  }
  if (r == GHTTP_OK && expect) {
    r = ghttp_headers_add(fields, "Expect", "100-continue");
  }
  return r;
}

static GHCLI_Result h1_begin(GHCLI_Engine * e, GHCLI_EngineStream * s,
    const GHCLI_EngineRequest * q) {
  H1 * h = of(e);
  if (method_is(q, "CONNECT")) {
    return GHCLI_ERR_UNSUPPORTED; // A tunnel is not an exchange.
  }
  // RFC 9112 section 6.1: no chunks to a server that may not know them.
  if (q->content == GHCLI_ENGINE_CONTENT_STREAMED && h->peer_is_1_0) {
    return GHCLI_ERR_UNSUPPORTED;
  }
  const int expect = q->expect_continue && !h->peer_is_1_0;
  GHTTP_Request * out = NULL;
  GHTTP_Result r = ghttp_request_create(e->allocator, &out);
  if (r == GHTTP_OK) {
    r = fill_request(e->allocator, out, q, expect);
  }
  if (r == GHTTP_OK) {
    r = ghttp_parser_expect_response_to(h->parser, ghttp_request_method(out));
  }
  const size_t before = pending(h);
  if (r == GHTTP_OK) {
    r = ghttp_write_request_head(h->back, out);
  }
  ghttp_request_destroy(out);
  if (r != GHTTP_OK) {
    return result_of(r);
  }
  forget(h);
  wrote(e, h, before);
  h->stream = s;
  h->chunked = q->content == GHCLI_ENGINE_CONTENT_STREAMED;
  h->send = !s->sending ? SEND_DONE : expect ? SEND_HOLD : SEND_OPEN;
  return GHCLI_OK;
}

// The content is over: what marks its end, if anything does.
static GHTTP_Result finish_content(GHCLI_Engine * e, H1 * h) {
  if (h->chunked) {
    const size_t before = pending(h);
    const GHTTP_Result r = ghttp_write_chunked_end(h->back, h->trailers);
    if (r != GHTTP_OK) {
      return r;
    }
    wrote(e, h, before);
  }
  h->send = SEND_DONE;
  if (pending(h) == 0) {
    h->sent = 1;
    h->sent_ms = e->now_ms;
  }
  return GHTTP_OK;
}

// The content need not wait any longer. Nonzero while the exchange goes on.
static int release(GHCLI_Engine * e, H1 * h) {
  if (h->stream == NULL || h->send != SEND_HOLD) {
    return h->stream != NULL;
  }
  h->send = SEND_OPEN;
  if (h->end_wanted) {
    const GHTTP_Result r = finish_content(e, h);
    if (r != GHTTP_OK) {
      fail_http(h, r);
      return 0;
    }
    return 1;
  }
  return ghcli_engine_report_room(h->stream);
}

static GHCLI_Result h1_send(GHCLI_Engine * e, GHCLI_EngineStream * s,
    const uint8_t * data, size_t len, int end, size_t * out_taken) {
  (void)s;
  H1 * h = of(e);
  if (h->send == SEND_HOLD) {
    h->end_wanted = end && len == 0;
    return GHCLI_OK;
  }
  const size_t waiting = pending(h);
  const size_t room =
      waiting < GHCLI_H1_OUTPUT_MAX ? GHCLI_H1_OUTPUT_MAX - waiting : 0;
  const size_t n = len < room ? len : room;
  GHTTP_Result r = GHTTP_OK;
  if (n > 0) {
    r = h->chunked ? ghttp_write_chunk(h->back, data, n)
                   : ghttp_buffer_append(h->back, data, n);
    if (r == GHTTP_OK) {
      wrote(e, h, waiting);
    }
  }
  if (r == GHTTP_OK && end && n == len) {
    r = finish_content(e, h);
  }
  if (r != GHTTP_OK) {
    fail_http(h, r);
    return result_of(r);
  }
  *out_taken = n;
  return GHCLI_OK;
}

static GHCLI_Result h1_trailers(GHCLI_Engine * e, GHCLI_EngineStream * s,
    const GHCLI_EngineField * fields, size_t field_count) {
  (void)s;
  H1 * h = of(e);
  GHTTP_Result r = GHTTP_OK;
  if (field_count > 0) {
    r = ghttp_headers_create(e->allocator, &h->trailers);
  }
  for (size_t i = 0; r == GHTTP_OK && i < field_count; i++) {
    r = add_field(e->allocator, h->trailers, fields[i].name, fields[i].name_len,
        fields[i].value, fields[i].value_len);
  }
  if (r == GHTTP_OK) {
    if (h->send == SEND_HOLD) {
      h->end_wanted = 1;
    } else {
      r = finish_content(e, h);
    }
  }
  if (r != GHTTP_OK) {
    fail_http(h, r);
  }
  return result_of(r);
}

// ---- The response ------------------------------------------------------------------

// The next element of a comma-separated list. Zero when there is none.
static int next_element(
    const GHTTP_Field * f, size_t * at, const char ** out, size_t * out_len) {
  while (*at < f->value_len) {
    size_t from = *at;
    size_t to = from;
    while (to < f->value_len && f->value[to] != ',') {
      to++;
    }
    *at = to < f->value_len ? to + 1 : to;
    while (from < to && (f->value[from] == ' ' || f->value[from] == '\t')) {
      from++;
    }
    while (to > from && (f->value[to - 1] == ' ' || f->value[to - 1] == '\t')) {
      to--;
    }
    if (to > from) {
      *out = f->value + from;
      *out_len = to - from;
      return 1;
    }
  }
  return 0;
}

static int same_token(const char * s, size_t n, const char * lower) {
  for (size_t i = 0; i < n; i++) {
    const char c = s[i];
    if (lower[i] == '\0' ||
        (c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c) != lower[i]) {
      return 0;
    }
  }
  return lower[n] == '\0';
}

// How many elements of the fields called @p name are @p lower, and how many are not.
static void count_elements(const GHTTP_Headers * fields, const char * name,
    const char * lower, size_t * out_same, size_t * out_other) {
  *out_same = *out_other = 0;
  const size_t count = ghttp_headers_count(fields);
  for (size_t i = ghttp_headers_find(fields, name, 0); i < count;
      i = ghttp_headers_find(fields, name, i + 1)) {
    GHTTP_Field f;
    if (ghttp_headers_at(fields, i, &f) != GHTTP_OK) {
      return;
    }
    size_t at = 0;
    const char * element = NULL;
    size_t len = 0;
    while (next_element(&f, &at, &element, &len)) {
      if (same_token(element, len, lower)) {
        ++*out_same;
      } else {
        ++*out_other;
      }
    }
  }
}

// RFC 9112 section 9.3.
static int persists(const GHTTP_Headers * fields, int minor) {
  size_t yes = 0;
  size_t no = 0;
  size_t other = 0;
  count_elements(fields, "Connection", "close", &no, &other);
  count_elements(fields, "Connection", "keep-alive", &yes, &other);
  return no == 0 && (minor >= 1 || yes > 0);
}

// The parser has checked that it is a number, and the same one if it is repeated.
static uint64_t declared_length(const GHTTP_Headers * fields) {
  GHTTP_Field f;
  if (ghttp_headers_at(fields, ghttp_headers_find(fields, "Content-Length", 0),
          &f) != GHTTP_OK) {
    return 0;
  }
  uint64_t n = 0;
  for (size_t i = 0;
      i < f.value_len && f.value[i] >= '0' && f.value[i] <= '9'; i++) {
    n = n * 10 + (uint64_t)(f.value[i] - '0');
  }
  return n;
}

static void take_head(GHCLI_Engine * e, H1 * h) {
  const GHTTP_Response * const m = ghttp_parser_response(h->parser);
  const GHTTP_Headers * const fields = ghttp_response_headers_const(m);
  GHCLI_EngineHead head = {.major = 1,
      .minor = (unsigned)ghttp_response_version(m),
      .status = ghttp_response_status(m),
      .reason = ghttp_response_reason(m),
      .fields = fields};
  head.reason_len = head.reason == NULL ? 0 : strlen(head.reason);
  if (head.status < 200) {
    if (++h->interims > e->limits.max_interim_responses) {
      fail(h, GHCLI_ERR_LIMIT, GHCLI_ENGINE_CAUSE_LIMIT, "max_interim_responses");
      return;
    }
    if (head.status == 101) {
      // Nothing asked for another protocol (RFC 9110 section 15.2.2).
      fail(h, GHCLI_ERR_CORRUPT, GHCLI_ENGINE_CAUSE_PROTOCOL, NULL);
      return;
    }
    h->interim = 1;
    if (h->stream != NULL && ghcli_engine_report_interim(h->stream, &head) &&
        head.status == 100) {
      (void)release(e, h);
    }
    return;
  }

  const GHTTP_Framing framing = ghttp_parser_framing(h->parser);
  if (framing == GHTTP_FRAMING_CHUNKED) {
    // No other coding was offered in a TE field, so none may be used (RFC 9112
    // section 7), and passing it on would present coded octets as the content.
    size_t chunked = 0;
    size_t other = 0;
    count_elements(fields, "Transfer-Encoding", "chunked", &chunked, &other);
    if (other > 0) {
      fail(h, GHCLI_ERR_UNSUPPORTED, GHCLI_ENGINE_CAUSE_PROTOCOL, NULL);
      return;
    }
  }
  h->head_done = 1;
  h->peer_is_1_0 = head.minor == 0;
  h->keep =
      persists(fields, (int)head.minor) && framing != GHTTP_FRAMING_CLOSE;
  h->counted = framing == GHTTP_FRAMING_NONE || framing == GHTTP_FRAMING_LENGTH;
  h->left = framing == GHTTP_FRAMING_LENGTH ? declared_length(fields) : 0;
  // An answer before the content was sent. If it refuses the content, or the
  // connection closes, the rest has no reader (RFC 9112 section 9.5); while a 100
  // was waited for, none may follow (RFC 9110 section 10.1.1). Otherwise a server
  // may answer while it reads, and stopping would cut the content short.
  if (h->stream != NULL && !h->sent &&
      (h->send == SEND_HOLD || head.status >= 300 || !h->keep)) {
    h->stopped = 1;
    h->send = SEND_DONE;
    drop_output(h);
    ghcli_engine_stop_sending(h->stream);
    head.content_stopped = 1;
  }
  if (h->stream != NULL) {
    (void)ghcli_engine_report_head(h->stream, &head);
  }
}

static void take_content(H1 * h) {
  const void * data = NULL;
  size_t len = 0;
  ghttp_parser_body(h->parser, &data, &len);
  if (h->counted) {
    h->left -= len;
  }
  if (h->stream != NULL) {
    (void)ghcli_engine_report_content(h->stream, data, len);
  }
}

static void take_end(GHCLI_Engine * e, H1 * h, int rest) {
  if (h->interim) {
    h->interim = 0;
    return;
  }
  const GHTTP_Headers * const trailers = ghttp_parser_trailers(h->parser);
  if (h->stream != NULL && trailers != NULL && ghttp_headers_count(trailers) > 0 &&
      !ghcli_engine_report_trailers(h->stream, trailers)) {
    return; // Canceled, which has dealt with the connection.
  }
  complete(e, h, rest);
}

// How much more content the stream may be given.
static uint64_t allowance(const GHCLI_Engine * e, const H1 * h) {
  if (h->stream == NULL) {
    return UINT64_MAX;
  }
  const uint64_t most = e->limits.max_stream_buffered_bytes;
  return h->stream->unread < most ? most - h->stream->unread : 0;
}

static int is_idle(const H1 * h) {
  return h->stream == NULL && !h->discarding;
}

static void h1_feed(
    GHCLI_Engine * e, const uint8_t * data, size_t len, size_t * out_taken) {
  H1 * h = of(e);
  size_t off = 0;
  if (len > 0) {
    h->read_ms = e->now_ms;
  }
  while (h->dead == GHCLI_ENGINE_OPEN) {
    if (is_idle(h)) {
      if (off < len) {
        // It answers no request, and would be read as the answer to the next.
        shut(h, GHCLI_ENGINE_ABORT);
      }
      break;
    }
    if (!h->touched && !h->discarding) {
      if (off < len) {
        // The same, though a request has begun: the server has not seen it.
        fail(h, GHCLI_ERR_CORRUPT, GHCLI_ENGINE_CAUSE_PROTOCOL, NULL);
      }
      break;
    }
    size_t most = len - off;
    if (h->head_done && allowance(e, h) < most) {
      most = (size_t)allowance(e, h);
    }
    size_t used = 0;
    GHTTP_Event event = GHTTP_EVENT_NEED_MORE;
    const GHTTP_Result r = ghttp_parser_feed(
        h->parser, off < len ? data + off : NULL, most, &used, &event);
    if (r != GHTTP_OK) {
      h->answered |= most > 0;
      fail_http(h, r);
      break;
    }
    off += used;
    h->answered |= used > 0;
    if (event == GHTTP_EVENT_HEAD) {
      take_head(e, h);
    } else if (event == GHTTP_EVENT_BODY) {
      take_content(h);
    } else if (event == GHTTP_EVENT_END) {
      take_end(e, h, off < len);
    } else if (used == 0 || off == len) {
      break;
    }
  }
  // What a dead connection still brings goes nowhere.
  *out_taken = h->dead == GHCLI_ENGINE_OPEN ? off : len;
}

static void h1_eof(GHCLI_Engine * e, int clean) {
  H1 * h = of(e);
  if (h->dead != GHCLI_ENGINE_OPEN) {
    return;
  }
  if (h->stream == NULL) {
    shut(h, GHCLI_ENGINE_CLOSE);
    return;
  }
  GHTTP_Event event = GHTTP_EVENT_NEED_MORE;
  const GHTTP_Result r = ghttp_parser_finish(h->parser, &event);
  if (r == GHTTP_ERR_OOM) {
    fail_http(h, r);
  } else if (r == GHTTP_OK && event == GHTTP_EVENT_END && h->head_done && clean) {
    take_end(e, h, 0);
  } else {
    // RFC 9112 section 8. Without TLS's close_notify the end may be anyone's
    // (section 9.8).
    fail(h, GHCLI_ERR_IO, GHCLI_ENGINE_CAUSE_CUT, NULL);
  }
}

static int h1_wants_read(const GHCLI_Engine * e) {
  const H1 * h = of(e);
  return h->dead == GHCLI_ENGINE_OPEN && (!h->head_done || allowance(e, h) > 0);
}

static const uint8_t * h1_output(const GHCLI_Engine * e, size_t * out_len) {
  const H1 * h = of(e);
  *out_len = ghttp_buffer_size(h->front) - h->front_off;
  if (*out_len == 0) {
    return NULL;
  }
  return (const uint8_t *)ghttp_buffer_data(h->front) + h->front_off;
}

static void h1_output_consume(GHCLI_Engine * e, size_t n) {
  H1 * h = of(e);
  if (n == 0) {
    return;
  }
  h->front_off += n;
  h->touched = 1;
  h->wrote_ms = e->now_ms;
  wrote(e, h, 1);
  if (pending(h) == 0) {
    if (h->send == SEND_HOLD) {
      h->held_ms = e->now_ms;
    } else if (h->send == SEND_DONE) {
      h->sent = 1;
      h->sent_ms = e->now_ms;
    }
  }
  if (h->stream != NULL && h->send == SEND_OPEN &&
      pending(h) <= GHCLI_H1_OUTPUT_MAX / 2) {
    (void)ghcli_engine_report_room(h->stream);
  }
}

// ---- Time --------------------------------------------------------------------------

static uint64_t later(uint64_t at, uint64_t ms) {
  return ms > UINT64_MAX - at ? UINT64_MAX : at + ms;
}

// The one thing that is waited for now, until when, and the setting it is for. At
// most one: what the application has not done yet is timed by nothing here.
static uint64_t waiting_until(
    const GHCLI_Engine * e, const H1 * h, const char ** out_setting) {
  *out_setting = NULL;
  if (h->dead != GHCLI_ENGINE_OPEN || is_idle(h)) {
    return GHCLI_NO_DEADLINE;
  }
  if (h->discarding) {
    return later(h->cancel_ms, GHCLI_H1_DISCARD_MS);
  }
  if (pending(h) > 0) {
    *out_setting = "write_stall_ms";
    return later(h->wrote_ms, e->timeouts.write_stall_ms);
  }
  if (h->send == SEND_HOLD) {
    *out_setting = "expect_ms";
    return later(h->held_ms, e->timeouts.expect_ms);
  }
  if (!h->sent && !h->stopped) {
    return GHCLI_NO_DEADLINE;
  }
  if (!h->head_done) {
    *out_setting = "response_head_ms";
    return later(h->sent_ms, e->timeouts.response_head_ms);
  }
  if (allowance(e, h) == 0) {
    return GHCLI_NO_DEADLINE;
  }
  *out_setting = "read_stall_ms";
  return later(h->sent && h->sent_ms > h->read_ms ? h->sent_ms : h->read_ms,
      e->timeouts.read_stall_ms);
}

static uint64_t h1_next_deadline(const GHCLI_Engine * e) {
  const char * setting = NULL;
  return waiting_until(e, of(e), &setting);
}

static void h1_tick(GHCLI_Engine * e) {
  H1 * h = of(e);
  const char * setting = NULL;
  if (e->now_ms < waiting_until(e, h, &setting)) {
    return;
  }
  if (h->discarding) {
    shut(h, GHCLI_ENGINE_ABORT);
  } else if (h->send == SEND_HOLD && pending(h) == 0) {
    // RFC 9110 section 10.1.1: a client does not wait for ever for a 100.
    (void)release(e, h);
  } else {
    fail(h, GHCLI_ERR_IO, GHCLI_ENGINE_CAUSE_TIMEOUT, setting);
  }
}

// ---- The rest ------------------------------------------------------------------------

static void h1_consume(GHCLI_Engine * e, GHCLI_EngineStream * s, size_t n) {
  if (s->unread + n >= e->limits.max_stream_buffered_bytes) {
    // The server was made to wait; its time starts again.
    of(e)->read_ms = e->now_ms;
  }
}

static GHCLI_Processed h1_cancel(GHCLI_Engine * e, GHCLI_EngineStream * s) {
  (void)s;
  H1 * h = of(e);
  const GHCLI_Processed what = processed(h);
  if (!h->touched) {
    drop_output(h);
    forget(h);
  } else if (h->head_done && h->keep && h->sent && h->counted &&
      h->left <= GHCLI_H1_DISCARD_MAX) {
    h->stream = NULL;
    h->discarding = 1;
    h->cancel_ms = e->now_ms;
  } else {
    shut(h, GHCLI_ENGINE_ABORT);
  }
  return what;
}

static size_t h1_room(const GHCLI_Engine * e) {
  const H1 * h = of(e);
  return h->dead == GHCLI_ENGINE_OPEN && is_idle(h) ? 1 : 0;
}

static int h1_reusable(const GHCLI_Engine * e) {
  const H1 * h = of(e);
  return h->dead == GHCLI_ENGINE_OPEN && !h->stopped &&
      (!h->head_done || h->keep);
}

static void h1_drain(GHCLI_Engine * e) {
  H1 * h = of(e);
  if (h->dead == GHCLI_ENGINE_OPEN && h->stream == NULL) {
    shut(h, GHCLI_ENGINE_CLOSE);
  }
}

static GHCLI_EngineClosing h1_closing(const GHCLI_Engine * e) {
  return of(e)->dead;
}

static void h1_stop(GHCLI_Engine * e) {
  H1 * h = of(e);
  ghttp_parser_destroy(h->parser);
  ghttp_buffer_destroy(h->front);
  ghttp_buffer_destroy(h->back);
  ghttp_headers_destroy(h->trailers);
  gcu_allocator_free(e->allocator, h);
  e->state = NULL;
}

static GHCLI_Result h1_start(GHCLI_Engine * e) {
  H1 * h = gcu_allocator_calloc(e->allocator, 1, sizeof *h);
  if (h == NULL) {
    return GHCLI_ERR_OOM;
  }
  e->state = h;
  // The settings' checks keep the first two far within a size_t.
  const GHTTP_Limits limits = {
      .max_head_bytes = (size_t)e->limits.max_response_head_bytes,
      .max_line_length = (size_t)e->limits.max_response_head_bytes,
      .max_header_count = (size_t)e->limits.max_response_fields,
      .max_trailer_bytes = (size_t)e->limits.max_response_head_bytes,
      .max_trailer_count = (size_t)e->limits.max_response_fields,
      .max_body_bytes = e->limits.max_content_bytes,
      .max_chunk_size = e->limits.max_content_bytes,
  };
  GHTTP_Result r = ghttp_parser_create(
      GHTTP_PARSE_RESPONSE, &limits, e->allocator, &h->parser);
  if (r == GHTTP_OK) {
    r = ghttp_buffer_create(e->allocator, &h->front);
  }
  if (r == GHTTP_OK) {
    r = ghttp_buffer_create(e->allocator, &h->back);
  }
  if (r != GHTTP_OK) {
    h1_stop(e);
  }
  return result_of(r);
}

const GHCLI_EngineOps * ghcli_engine_h1_ops(void) {
  static const GHCLI_EngineOps ops = {
      .start = h1_start,
      .stop = h1_stop,
      .feed = h1_feed,
      .eof = h1_eof,
      .wants_read = h1_wants_read,
      .output = h1_output,
      .output_consume = h1_output_consume,
      .tick = h1_tick,
      .next_deadline = h1_next_deadline,
      .room = h1_room,
      .begin = h1_begin,
      .send = h1_send,
      .trailers = h1_trailers,
      .consume = h1_consume,
      .cancel = h1_cancel,
      .reusable = h1_reusable,
      .drain = h1_drain,
      .closing = h1_closing,
  };
  return &ops;
}

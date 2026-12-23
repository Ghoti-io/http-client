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
 * A tunnel asked for with CONNECT (connect.h).
 *
 * Only a 2xx opens it, and what follows its head is the tunnel's. Of any other response
 * the content is read, so that a 407 can be answered on the same connection, and kept for
 * the report.
 */

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/http/buffer.h>
#include <ghoti.io/http/parser.h>
#include <ghoti.io/http/request.h>
#include <ghoti.io/http/response.h>
#include <ghoti.io/http/writer.h>
#include <ghoti.io/security/secret.h>

#include <stdio.h>
#include <string.h>

#include "../auth/auth.h"
#include "../client/internal.h"
#include "../engine/message.h"
#include "connect.h"

/** How many 1xx a proxy may send. */
#define INTERIMS_MAX 8

struct GHCLI_Connect {
  GHCLI_ConnectAsk ask; // its `host` is not kept
  char * target;
  GHTTP_Parser * parser;
  GHTTP_Buffer * out;
  GHCLI_AuthTalk talk;
  int interims;
  int interim; // the message being read is one
  int keep;    // the connection can take another request after this response
  int closes;  // its content ends with the connection
  GHCLI_ConnectReport report;
};

static GNIO_HopStep failed(GHTTP_Result r) {
  return r == GHTTP_ERR_OOM ? GNIO_HOP_OOM : GNIO_HOP_BROKEN;
}

static void forget_response(GHCLI_Connect * c) {
  ghttp_headers_destroy(c->report.fields);
  gcu_allocator_free(c->ask.allocator, c->report.content);
  memset(&c->report, 0, sizeof c->report);
}

static GHCLI_AuthAsk ask_of(const GHCLI_Connect * c) {
  return (GHCLI_AuthAsk){.url = c->ask.proxy,
      .method = "CONNECT",
      .method_len = 7,
      .target = c->target,
      .target_len = strlen(c->target),
      .proxy = 1};
}

// ---- The request ----------------------------------------------------------------------------

static GHTTP_Result write_head(GHCLI_Connect * c, GHTTP_Request * q) {
  const GHCLI_Allocator * a = c->ask.allocator;
  GHTTP_Headers * fields = ghttp_request_headers(q);
  GHTTP_Result r = ghttp_request_set_method(q, "CONNECT");
  if (r == GHTTP_OK) {
    r = ghttp_request_set_target(q, c->target);
  }
  if (r == GHTTP_OK) {
    r = ghttp_headers_add(fields, "Host", c->target);
  }
  if (r == GHTTP_OK && c->talk.answer.value != NULL) {
    const GHCLI_EngineField who = {
        "Proxy-Authorization", 19, c->talk.answer.value, c->talk.answer.len, 1};
    r = ghcli_engine_add_field(a, fields, &who);
  }
  if (r == GHTTP_OK && c->ask.user_agent[0] != '\0') {
    r = ghttp_headers_add(fields, "User-Agent", c->ask.user_agent);
  }
  if (r == GHTTP_OK) {
    r = ghttp_parser_expect_response_to(c->parser, "CONNECT");
  }
  return r == GHTTP_OK ? ghttp_write_request_head(c->out, q) : r;
}

static GHCLI_Result say(GHCLI_Connect * c) {
  const GHCLI_AuthAsk ask = ask_of(c);
  const GHCLI_Result said =
      ghcli_auth_say(&c->talk, c->ask.store, &ask, c->ask.allocator);
  if (said != GHCLI_OK) {
    return said;
  }
  c->report.auth = c->talk.answer.scheme;
  GHTTP_Request * q = NULL;
  GHTTP_Result r = ghttp_request_create(c->ask.allocator, &q);
  if (r == GHTTP_OK) {
    r = write_head(c, q);
  }
  ghttp_request_destroy(q);
  return ghcli_engine_result(r);
}

GHCLI_Result ghcli_connect_create(const GHCLI_ConnectAsk * ask, GHCLI_Connect ** out) {
  const GHCLI_Allocator * a = ask->allocator;
  GHCLI_Connect * c = gcu_allocator_calloc(a, 1, sizeof *c);
  if (c == NULL) {
    return GHCLI_ERR_OOM;
  }
  c->ask = *ask;
  c->ask.host = NULL;
  const size_t size = strlen(ask->host) + sizeof "[]:65535";
  c->target = gcu_allocator_malloc(a, size);
  GHTTP_Limits limits;
  ghttp_limits_default(&limits);
  limits.max_line_length = limits.max_head_bytes;
  limits.max_body_bytes = UINT64_MAX; // what is kept is counted here
  limits.max_chunk_size = UINT64_MAX;
  GHCLI_Result r = GHCLI_ERR_OOM;
  if (c->target != NULL && ghttp_buffer_create(a, &c->out) == GHTTP_OK &&
      ghttp_parser_create(GHTTP_PARSE_RESPONSE, &limits, a, &c->parser) == GHTTP_OK) {
    const int v6 = strchr(ask->host, ':') != NULL;
    (void)snprintf(c->target, size, v6 ? "[%s]:%u" : "%s:%u", ask->host,
        (unsigned)ask->port);
    r = say(c);
  }
  if (r != GHCLI_OK) {
    ghcli_connect_destroy(c);
    return r;
  }
  *out = c;
  return GHCLI_OK;
}

void ghcli_connect_destroy(GHCLI_Connect * c) {
  if (c == NULL) {
    return;
  }
  const GHCLI_Allocator * a = c->ask.allocator;
  forget_response(c);
  ghcli_auth_answer_clear(&c->talk.answer);
  ghttp_buffer_destroy(c->out);
  ghttp_parser_destroy(c->parser);
  gcu_allocator_free(a, c->target);
  gcu_allocator_free(a, c);
}

const uint8_t * ghcli_connect_output(const GHCLI_Connect * c, size_t * out_len) {
  *out_len = ghttp_buffer_size(c->out);
  return ghttp_buffer_data(c->out);
}

void ghcli_connect_sent(GHCLI_Connect * c) {
  ghttp_buffer_clear(c->out);
}

GHCLI_ConnectReport * ghcli_connect_report(GHCLI_Connect * c) {
  return &c->report;
}

// ---- The response -----------------------------------------------------------------------------

// It is over, and no other is to come.
static GNIO_HopStep refused(const GHCLI_Connect * c) {
  return c->report.status == 407 ? GNIO_HOP_AUTH : GNIO_HOP_REFUSED;
}

static GNIO_HopStep hear(GHCLI_Connect * c, const GHTTP_Headers * fields) {
  GHCLI_Challenges challenges;
  const GHCLI_AuthAsk ask = ask_of(c);
  GHCLI_Result r = ghcli_challenges_read(
      fields, "proxy-authenticate", c->ask.allocator, &challenges);
  if (r == GHCLI_OK) {
    r = ghcli_auth_hear(&c->talk, c->ask.store, &ask, &challenges);
  }
  ghcli_challenges_free(&challenges);
  if (r != GHCLI_OK) {
    return r == GHCLI_ERR_OOM ? GNIO_HOP_OOM : GNIO_HOP_BROKEN;
  }
  c->report.again = c->talk.space != 0;
  // Nothing more is to be had from a connection that ends with this.
  return c->report.again && !c->keep ? GNIO_HOP_AUTH : GNIO_HOP_MORE;
}

static GNIO_HopStep take_head(GHCLI_Connect * c) {
  const GHTTP_Response * m = ghttp_parser_response(c->parser);
  const GHTTP_Headers * fields = ghttp_response_headers_const(m);
  const int status = ghttp_response_status(m);
  if (status < 200) {
    c->interim = 1;
    // Nothing asked for another protocol (RFC 9110 section 15.2.2).
    return status == 101 || ++c->interims > INTERIMS_MAX ? GNIO_HOP_BROKEN
                                                         : GNIO_HOP_MORE;
  }
  if (status < 300) {
    const GHCLI_Result r = ghcli_credentials_learn(
        c->ask.store, &c->talk.answer, fields, "proxy-authentication-info");
    return r == GHCLI_OK      ? GNIO_HOP_OPEN
        : r == GHCLI_ERR_OOM ? GNIO_HOP_OOM
                             : GNIO_HOP_BROKEN;
  }
  if (ghcli_fields_copy(c->ask.allocator, fields, &c->report.fields) != GHCLI_OK) {
    return GNIO_HOP_OOM;
  }
  c->report.status = status;
  c->closes = ghttp_parser_framing(c->parser) == GHTTP_FRAMING_CLOSE;
  c->keep =
      !c->closes && ghcli_engine_persists(fields, ghttp_response_version(m));
  return status == 407 ? hear(c, fields) : GNIO_HOP_MORE;
}

static GNIO_HopStep take_content(GHCLI_Connect * c) {
  GHCLI_ConnectReport * r = &c->report;
  const void * data = NULL;
  size_t len = 0;
  ghttp_parser_body(c->parser, &data, &len);
  const size_t room = GHCLI_PROXY_CONTENT_MAX - r->content_len;
  const size_t n = len < room ? len : room;
  if (n > 0) {
    uint8_t * all = gcu_allocator_realloc(
        c->ask.allocator, r->content, r->content_len + n);
    if (all == NULL) {
      return GNIO_HOP_OOM;
    }
    memcpy(all + r->content_len, data, n);
    r->content = all;
    r->content_len += n;
  }
  r->content_cut = n < len;
  return r->content_cut ? refused(c) : GNIO_HOP_MORE;
}

// The response is whole. @p rest: something follows it that nothing asked for.
static GNIO_HopStep take_end(GHCLI_Connect * c, int rest) {
  if (c->interim) {
    c->interim = 0;
    return GNIO_HOP_MORE;
  }
  if (!c->report.again || rest) {
    return refused(c);
  }
  c->talk.answered = 1;
  forget_response(c);
  const GHCLI_Result r = say(c);
  return r == GHCLI_OK      ? GNIO_HOP_MORE
      : r == GHCLI_ERR_OOM ? GNIO_HOP_OOM
                           : GNIO_HOP_BROKEN;
}

static GNIO_HopStep take_eof(GHCLI_Connect * c) {
  if (c->report.status == 0) {
    return GNIO_HOP_BROKEN;
  }
  c->report.content_cut = !c->closes;
  return refused(c);
}

GNIO_HopStep ghcli_connect_feed(
    GHCLI_Connect * c, const uint8_t * data, size_t len, size_t * out_used) {
  *out_used = 0;
  if (len == 0) {
    return take_eof(c);
  }
  size_t off = 0;
  for (;;) {
    size_t used = 0;
    GHTTP_Event event = GHTTP_EVENT_NEED_MORE;
    const GHTTP_Result r = ghttp_parser_feed(
        c->parser, off < len ? data + off : NULL, len - off, &used, &event);
    if (r != GHTTP_OK) {
      // What was said before it stands.
      c->report.content_cut = c->report.status != 0;
      return r == GHTTP_ERR_OOM || c->report.status == 0 ? failed(r) : refused(c);
    }
    off += used;
    GNIO_HopStep step = GNIO_HOP_MORE;
    if (event == GHTTP_EVENT_HEAD) {
      step = take_head(c);
    } else if (event == GHTTP_EVENT_BODY) {
      step = take_content(c);
    } else if (event == GHTTP_EVENT_END) {
      step = take_end(c, off < len);
    } else if (used == 0 || off == len) {
      return GNIO_HOP_MORE;
    }
    if (step != GNIO_HOP_MORE) {
      *out_used = off;
      return step;
    }
  }
}

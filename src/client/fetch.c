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
 * ghcli_fetch(): a request whose response is collected (fetch.h). What it collects lives
 * with the request, so releasing the request frees it whenever that is.
 */

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/fetch.h>

#include <ghoti.io/cutil/allocator.h>

#include <string.h>

#include "internal.h"

typedef struct Fetch {
  const GHCLI_Allocator * alloc;
  GHCLI_FetchedFn done;
  void * user;
  int own; // the request is released here, not by the application
  size_t max;
  size_t capacity;
  size_t len;
  uint8_t * content;
  int status;
  int decoded;
  GHTTP_Headers * fields;
  GHTTP_Headers * trailers;
} Fetch;

GHCLI_Result ghcli_fields_copy(const GHCLI_Allocator * allocator,
    const GHTTP_Headers * from, GHTTP_Headers ** out_to) {
  GHTTP_Headers * to = NULL;
  if (ghttp_headers_create(allocator, &to) != GHTTP_OK) {
    return GHCLI_ERR_OOM;
  }
  const size_t count = ghttp_headers_count(from);
  for (size_t i = 0; i < count; i++) {
    GHTTP_Field f;
    if (ghttp_headers_at(from, i, &f) != GHTTP_OK ||
        ghttp_headers_add(to, f.name, f.value) != GHTTP_OK) {
      ghttp_headers_destroy(to);
      return GHCLI_ERR_OOM;
    }
  }
  *out_to = to;
  return GHCLI_OK;
}

static void fetch_free(void * extra) {
  Fetch * f = extra;
  gcu_allocator_free(f->alloc, f->content);
  ghttp_headers_destroy(f->fields);
  ghttp_headers_destroy(f->trailers);
  gcu_allocator_free(f->alloc, f);
}

static void no_memory(GHCLI_Request * request) {
  ghcli_request_fail(request, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
}

static void on_head(void * user, GHCLI_Request * request, const GHCLI_Head * head) {
  Fetch * f = user;
  if (ghcli_fields_copy(f->alloc, head->fields, &f->fields) != GHCLI_OK) {
    no_memory(request);
    return;
  }
  f->status = head->status;
  f->decoded = head->decoded;
}

static void on_trailers(
    void * user, GHCLI_Request * request, const GHTTP_Headers * trailers) {
  Fetch * f = user;
  if (ghcli_fields_copy(f->alloc, trailers, &f->trailers) != GHCLI_OK) {
    no_memory(request);
  }
}

static void on_content(
    void * user, GHCLI_Request * request, const uint8_t * data, size_t len) {
  Fetch * f = user;
  if (len > f->max - f->len) {
    ghcli_request_fail(request, GHCLI_ERR_LIMIT, GHCLI_CAUSE_LIMIT, "max_bytes");
    return;
  }
  if (len > f->capacity - f->len) {
    size_t capacity = f->capacity > f->max / 2 ? f->max : f->capacity * 2;
    if (capacity < f->len + len) {
      capacity = f->len + len;
    }
    uint8_t * grown = gcu_allocator_realloc(f->alloc, f->content, capacity);
    if (grown == NULL) {
      no_memory(request);
      return;
    }
    f->content = grown;
    f->capacity = capacity;
  }
  memcpy(f->content + f->len, data, len);
  f->len += len;
  (void)ghcli_request_consume(request, len);
}

static void on_end(void * user, GHCLI_Request * request, const GHCLI_End * end) {
  Fetch * f = user;
  const GHCLI_Fetched got = {.end = *end,
      .url = ghcli_request_url(request),
      .status = f->status,
      .decoded = f->decoded,
      .fields = f->fields,
      .trailers = f->trailers,
      .content = f->content ? f->content : (const uint8_t *)"",
      .content_len = f->len};
  const int own = f->own;
  // `done` may release a request of its own, and what was collected stays until this
  // callback of the request's has returned.
  f->done(f->user, &got);
  if (own) {
    ghcli_request_release(request);
  }
}

GHCLI_Result ghcli_fetch(GHCLI_Client * client, GCU_Loop * loop,
    const GHCLI_RequestOptions * options, size_t max_bytes, GHCLI_FetchedFn done,
    void * user, GHCLI_Request ** out_request) {
  if (client == NULL || loop == NULL || options == NULL || max_bytes == 0 ||
      done == NULL || options->content_kind == GHCLI_CONTENT_LENGTH ||
      options->content_kind == GHCLI_CONTENT_STREAMED) {
    return GHCLI_ERR_INVALID;
  }
  Fetch * f = gcu_allocator_calloc(client->alloc, 1, sizeof *f);
  if (f == NULL) {
    return GHCLI_ERR_OOM;
  }
  f->alloc = client->alloc;
  f->done = done;
  f->user = user;
  f->max = max_bytes;
  f->own = out_request == NULL;
  GHCLI_RequestOptions o = *options;
  memset(&o.handler, 0, sizeof o.handler);
  o.handler.on_head = on_head;
  o.handler.on_content = on_content;
  o.handler.on_trailers = on_trailers;
  o.handler.on_end = on_end;
  o.user = f;
  GHCLI_Request * request = NULL;
  GHCLI_Result result = ghcli_request_create(client, &o, &request);
  if (result != GHCLI_OK) {
    fetch_free(f);
    return result;
  }
  ghcli_request_attach(request, f, fetch_free);
  result = ghcli_request_start(request, loop);
  if (result != GHCLI_OK) {
    ghcli_request_release(request);
    return result;
  }
  if (out_request != NULL) {
    *out_request = request;
  }
  return GHCLI_OK;
}

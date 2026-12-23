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
 * An engine's request as the codec's, and the codec's results as this library's
 * (message.h).
 */

#include <ghoti.io/http-client/macros.h>

#include "message.h"

#include <ghoti.io/cutil/allocator.h>

#include <string.h>

GHCLI_Result ghcli_engine_result(GHTTP_Result r) {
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

GHTTP_Result ghcli_engine_add_field(const GHCLI_Allocator * a, GHTTP_Headers * to,
    const GHCLI_EngineField * f) {
  if (f->value_len > SIZE_MAX - 2 || f->name_len > SIZE_MAX - 2 - f->value_len) {
    return GHTTP_ERR_OOM;
  }
  char * copy = gcu_allocator_calloc(a, f->name_len + f->value_len + 2, 1);
  if (copy == NULL) {
    return GHTTP_ERR_OOM;
  }
  memcpy(copy, f->name, f->name_len);
  if (f->value_len != 0) {
    memcpy(copy + f->name_len + 1, f->value, f->value_len);
  }
  GHTTP_Result r = ghttp_headers_add(to, copy, copy + f->name_len + 1);
  if (r == GHTTP_OK && f->sensitive) {
    r = ghttp_headers_mark_sensitive(to, ghttp_headers_count(to) - 1);
  }
  gcu_allocator_free(a, copy);
  return r;
}

int ghcli_engine_method_is(const GHCLI_EngineRequest * q, const char * name) {
  return q->method_len == strlen(name) &&
      memcmp(q->method, name, q->method_len) == 0;
}

GHTTP_Result ghcli_engine_fill(const GHCLI_Allocator * a, GHTTP_Request * to,
    const GHCLI_EngineRequest * q, int chunked, int expect) {
  GHTTP_Headers * const fields = ghttp_request_headers(to);
  GHTTP_Result r =
      with_text(a, q->method, q->method_len, to, ghttp_request_set_method);
  if (r == GHTTP_OK) {
    r = with_text(a, q->target, q->target_len, to, ghttp_request_set_target);
  }
  // First, as RFC 9110 section 7.2 asks.
  if (r == GHTTP_OK) {
    const GHCLI_EngineField host = {"Host", 4, q->authority, q->authority_len, 0};
    r = ghcli_engine_add_field(a, fields, &host);
  }
  for (size_t i = 0; r == GHTTP_OK && i < q->field_count; i++) {
    r = ghcli_engine_add_field(a, fields, &q->fields[i]);
  }
  if (r != GHTTP_OK) {
    return r;
  }
  if (q->content == GHCLI_ENGINE_CONTENT_STREAMED) {
    if (chunked) {
      r = ghttp_headers_add(fields, "Transfer-Encoding", "chunked");
    }
  } else if (q->content == GHCLI_ENGINE_CONTENT_LENGTH || ghcli_engine_method_is(q, "POST") ||
      ghcli_engine_method_is(q, "PUT") || ghcli_engine_method_is(q, "PATCH")) {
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
  if (r == GHTTP_OK && q->upgrade != NULL && chunked) {
    r = ghttp_headers_add(fields, "Connection", "Upgrade");
    if (r == GHTTP_OK) {
      r = ghttp_headers_add(fields, "Upgrade", q->upgrade);
    }
  } else if (r == GHTTP_OK && q->upgrade != NULL) {
    r = ghttp_request_set_protocol(to, q->upgrade);
  }
  return r;
}

// ---- What a response says of its connection -----------------------------------------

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

void ghcli_engine_count_elements(const GHTTP_Headers * fields, const char * name,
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

int ghcli_engine_persists(const GHTTP_Headers * fields, int minor) {
  size_t yes = 0;
  size_t no = 0;
  size_t other = 0;
  ghcli_engine_count_elements(fields, "Connection", "close", &no, &other);
  ghcli_engine_count_elements(fields, "Connection", "keep-alive", &yes, &other);
  return no == 0 && (minor >= 1 || yes > 0);
}

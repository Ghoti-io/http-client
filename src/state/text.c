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
 * The text that stores are saved as: a title, then lines of parts with tabs between.
 */

#include <ghoti.io/http-client/macros.h>

#include "state.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/net/clock.h>
#include <ghoti.io/security/secret.h>

#include <string.h>

int64_t ghcli_state_now(void) {
  return gnio_clock_unix_s(gnio_clock_system());
}

// ---- Writing --------------------------------------------------------------------------

void ghcli_state_free(GHCLI_StateText * t) {
  if (t->data != NULL) {
    (void)gsec_wipe(t->data, t->room);
    gcu_allocator_free(t->allocator, t->data);
  }
  t->data = NULL;
  t->len = t->room = 0;
}

void ghcli_state_add(GHCLI_StateText * t, const char * data, size_t len) {
  if (t->failed || len == 0) {
    return;
  }
  if (len > t->room - t->len) {
    size_t room = t->room < 256 ? 256 : t->room;
    while (room - t->len < len) {
      if (room > SIZE_MAX / 2) {
        t->failed = 1;
        return;
      }
      room *= 2;
    }
    char * all = gcu_allocator_malloc(t->allocator, room);
    if (all == NULL) {
      t->failed = 1;
      return;
    }
    const size_t had = t->len;
    if (had > 0) {
      memcpy(all, t->data, had);
    }
    ghcli_state_free(t);
    t->data = all;
    t->len = had;
    t->room = room;
  }
  memcpy(t->data + t->len, data, len);
  t->len += len;
}

void ghcli_state_add_escaped(GHCLI_StateText * t, const char * data, size_t len) {
  size_t from = 0;
  for (size_t i = 0; i < len; i++) {
    if (data[i] == '%' || data[i] == '\t') {
      ghcli_state_add(t, data + from, i - from);
      ghcli_state_add(t, data[i] == '%' ? "%25" : "%09", 3);
      from = i + 1;
    }
  }
  ghcli_state_add(t, data + from, len - from);
}

void ghcli_state_add_number(GHCLI_StateText * t, uint64_t n) {
  char digits[20];
  size_t at = sizeof digits;
  do {
    digits[--at] = (char)('0' + n % 10);
    n /= 10;
  } while (n > 0);
  ghcli_state_add(t, digits + at, sizeof digits - at);
}

GHCLI_Result ghcli_state_save(GHCLI_StateText * t, GHCLI_SaveFn save, void * user) {
  const GHCLI_Result r = t->failed       ? GHCLI_ERR_OOM
      : save(user, t->data, t->len) ? GHCLI_OK
                                         : GHCLI_ERR_IO;
  ghcli_state_free(t);
  return r;
}

// ---- Reading --------------------------------------------------------------------------

int ghcli_state_next(GHCLI_StateReader * r) {
  const char * from = r->line_end == NULL ? r->at : r->line_end + 1;
  if (from == r->end) {
    return 0;
  }
  r->line++;
  const char * to = memchr(from, '\n', (size_t)(r->end - from));
  if (to == NULL) {
    return 0;
  }
  r->at = from;
  r->line_end = to;
  return 1;
}

int ghcli_state_is_whole(const GHCLI_StateReader * r) {
  return r->line_end != NULL && r->line_end + 1 == r->end;
}

GHCLI_Result ghcli_state_open(
    GHCLI_StateReader * r, const char * text, size_t len, const char * title) {
  *r = (GHCLI_StateReader){.at = text, .end = text + len, .line = len == 0};
  const size_t n = strlen(title);
  if (len == 0 || !ghcli_state_next(r)) {
    return GHCLI_ERR_INVALID;
  }
  const size_t line = (size_t)(r->line_end - r->at);
  if (line < n + 2 || memcmp(r->at, title, n) != 0 || r->at[n] != ' ' ||
      r->at[n + 1] == '0') {
    return GHCLI_ERR_INVALID;
  }
  for (size_t i = n + 1; i < line; i++) {
    if (r->at[i] < '0' || r->at[i] > '9') {
      return GHCLI_ERR_INVALID;
    }
  }
  return line == n + 2 && r->at[n + 1] == '1' ? GHCLI_OK : GHCLI_ERR_UNSUPPORTED;
}

int ghcli_state_part(GHCLI_StateReader * r, const char ** out, size_t * out_len) {
  if (r->at > r->line_end) {
    return 0;
  }
  const size_t left = (size_t)(r->line_end - r->at);
  const char * tab = left == 0 ? NULL : memchr(r->at, '\t', left);
  *out = r->at;
  *out_len = tab == NULL ? left : (size_t)(tab - r->at);
  r->at += *out_len + 1; // At most one past the line's end, which is a line feed.
  return 1;
}

int ghcli_state_number(GHCLI_StateReader * r, uint64_t most, uint64_t * out) {
  const char * text;
  size_t len;
  if (!ghcli_state_part(r, &text, &len) || len == 0 || len > 19) {
    return 0;
  }
  uint64_t n = 0;
  for (size_t i = 0; i < len; i++) {
    if (text[i] < '0' || text[i] > '9') {
      return 0;
    }
    n = n * 10 + (uint64_t)(text[i] - '0'); // 19 digits fit
  }
  *out = n;
  return n <= most;
}

size_t ghcli_state_unescape(const char * text, size_t len, char * to) {
  size_t n = 0;
  for (size_t i = 0; i < len; i++, n++) {
    char c = text[i];
    if (c == '%') {
      if (len - i < 3 ||
          (memcmp(text + i, "%25", 3) != 0 && memcmp(text + i, "%09", 3) != 0)) {
        return GHCLI_SUFFIXES_NONE;
      }
      c = text[i + 1] == '2' ? '%' : '\t';
      i += 2;
    }
    if (to != NULL) {
      to[n] = c;
    }
  }
  return n;
}

// ---- Words ----------------------------------------------------------------------------

int ghcli_state_is_host(const char * host, size_t len) {
  if (len == 0 || len > 254) {
    return 0;
  }
  for (size_t i = 0; i < len; i++) {
    const char c = host[i];
    if (!(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-' && c != '_' &&
        c != '.' && c != ':') {
      return 0;
    }
  }
  return 1;
}

int ghcli_state_is_word(const char * text, size_t len, const char * word) {
  if (len != strlen(word)) {
    return 0;
  }
  for (size_t i = 0; i < len; i++) {
    const char c = text[i];
    if ((c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c) != word[i]) {
      return 0;
    }
  }
  return 1;
}

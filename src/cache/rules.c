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
 * What a private cache may do with a response (cache.h).
 */

#include <ghoti.io/http-client/macros.h>

#include "cache.h"

#include <ghoti.io/chron/chron.h>

#include <string.h>

#include "../state/state.h"

/** A heuristic lifetime is no longer than this. */
#define GUESS_MAX_S INT64_C(86400)

typedef struct Text {
  const char * at;
  size_t len;
} Text;

static int is_space(char c) {
  return c == ' ' || c == '\t';
}

static int is_word(Text t, const char * word) {
  return ghcli_state_is_word(t.at, t.len, word);
}

static Text trimmed(Text t) {
  while (t.len > 0 && is_space(t.at[0])) {
    t.at++;
    t.len--;
  }
  while (t.len > 0 && is_space(t.at[t.len - 1])) {
    t.len--;
  }
  return t;
}

// The next member of a list, which may be empty. A comma in quotes ends none, and quotes
// that do not end go on to the end.
static int next_member(Text * rest, Text * out) {
  if (rest->at == NULL) {
    return 0;
  }
  size_t i = 0;
  for (int quoted = 0; i < rest->len && (quoted || rest->at[i] != ','); i++) {
    if (rest->at[i] == '"') {
      quoted = !quoted;
    } else if (quoted && rest->at[i] == '\\' && i + 1 < rest->len) {
      i++;
    }
  }
  *out = trimmed((Text){rest->at, i});
  *rest = i < rest->len ? (Text){rest->at + i + 1, rest->len - i - 1} : (Text){NULL, 0};
  return 1;
}

/** The members of a field that is a list, over all its lines. */
typedef struct Members {
  const GHTTP_Headers * fields;
  const char * name;
  size_t at; // the line to read next
  Text rest;
} Members;

static Members members_of(const GHTTP_Headers * fields, const char * name) {
  return (Members){.fields = fields, .name = name};
}

static int next_of(Members * m, Text * out) {
  while (!next_member(&m->rest, out)) {
    const size_t at = ghttp_headers_find(m->fields, m->name, m->at);
    GHTTP_Field f;
    if (at == GHTTP_HEADERS_NPOS || ghttp_headers_at(m->fields, at, &f) != GHTTP_OK) {
      return 0;
    }
    m->at = at + 1;
    m->rest = (Text){f.value, f.value_len};
  }
  return 1;
}

static int first_of(const GHTTP_Headers * fields, const char * name, Text * out) {
  GHTTP_Field f;
  const size_t at = ghttp_headers_find(fields, name, 0);
  if (at == GHTTP_HEADERS_NPOS || ghttp_headers_at(fields, at, &f) != GHTTP_OK) {
    return 0;
  }
  *out = trimmed((Text){f.value, f.value_len});
  return 1;
}

// ---- Numbers and dates --------------------------------------------------------------------

static int read_seconds(Text t, int64_t * out) {
  int64_t n = 0;
  for (size_t i = 0; i < t.len; i++) {
    if (t.at[i] < '0' || t.at[i] > '9') {
      return 0;
    }
    n = n * 10 + (t.at[i] - '0');
    n = n > GHCLI_CACHE_SECONDS_MAX ? GHCLI_CACHE_SECONDS_MAX : n;
  }
  *out = n;
  return t.len > 0;
}

// A date in any case of letters (section 4.2), which is how chron reads one. 0 when it is
// none.
static int read_date(Text t, int64_t now_s, int64_t * out) {
  GCHRON_FixedClock clock;
  GCHRON_OffsetDateTime date;
  GCHRON_Instant at;
  if (gchron_clock_fixed((GCHRON_Instant){.sec = now_s}, &clock) != GCHRON_OK ||
      gchron_parse_http_date(t.at, t.len, &clock.clock, NULL, &date, NULL, NULL) !=
          GCHRON_OK ||
      gchron_offset_to_instant(&date, &at) != GCHRON_OK) {
    return 0;
  }
  *out = at.sec;
  return 1;
}

// ---- Cache-Control --------------------------------------------------------------------------

// What a directive says after its name, without the quotes. 0 when that is not as section
// 5.2 has it: there may be no space about the `=`.
static int argument_of(Text t, size_t name_len, Text * out) {
  *out = (Text){NULL, 0};
  if (name_len == t.len) {
    return 1;
  }
  if (t.at[name_len] != '=') {
    return 0;
  }
  Text a = {t.at + name_len + 1, t.len - name_len - 1};
  if (a.len > 1 && a.at[0] == '"' && a.at[a.len - 1] == '"') {
    a = (Text){a.at + 1, a.len - 2};
  }
  *out = a;
  return 1;
}

static void take_directive(Text t, GHCLI_CacheSays * out) {
  static const struct {
    const char * name;
    unsigned bit;
  } known[] = {{"no-store", GHCLI_CACHE_NO_STORE}, {"no-cache", GHCLI_CACHE_NO_CACHE},
      {"public", GHCLI_CACHE_PUBLIC}, {"private", GHCLI_CACHE_PRIVATE},
      {"must-revalidate", GHCLI_CACHE_MUST_REVALIDATE},
      {"must-understand", GHCLI_CACHE_MUST_UNDERSTAND},
      {"immutable", GHCLI_CACHE_IMMUTABLE},
      {"only-if-cached", GHCLI_CACHE_ONLY_IF_CACHED}, {"max-age", GHCLI_CACHE_MAX_AGE},
      {"max-stale", GHCLI_CACHE_MAX_STALE}, {"min-fresh", GHCLI_CACHE_MIN_FRESH},
      {"stale-while-revalidate", GHCLI_CACHE_WHILE_REVALIDATE},
      {"stale-if-error", GHCLI_CACHE_IF_ERROR}};
  size_t len = 0;
  while (len < t.len && t.at[len] != '=' && !is_space(t.at[len])) {
    len++;
  }
  unsigned bit = 0;
  for (size_t i = 0; i < sizeof known / sizeof *known && bit == 0; i++) {
    bit = is_word((Text){t.at, len}, known[i].name) ? known[i].bit : 0;
  }
  if (bit == 0 || (out->has & bit) != 0) {
    return;
  }
  out->has |= bit;
  Text argument;
  int64_t n = 0;
  const int good = argument_of(t, len, &argument);
  const int number = good && read_seconds(argument, &n);
  switch (bit) {
  case GHCLI_CACHE_MAX_AGE:
    out->max_age = number ? n : 0;
    break;
  case GHCLI_CACHE_MAX_STALE:
    out->max_stale = number ? n : good && argument.at == NULL ? GHCLI_CACHE_SECONDS_MAX : 0;
    break;
  case GHCLI_CACHE_MIN_FRESH:
    out->min_fresh = number ? n : 0;
    break;
  case GHCLI_CACHE_WHILE_REVALIDATE:
    out->while_revalidate = number ? n : 0;
    break;
  case GHCLI_CACHE_IF_ERROR:
    out->if_error = number ? n : 0;
    break;
  default:
    break;
  }
}

void ghcli_cache_says(const GHTTP_Headers * fields, GHCLI_CacheSays * out) {
  *out = (GHCLI_CacheSays){0};
  Members m = members_of(fields, "Cache-Control");
  for (Text t; next_of(&m, &t);) {
    take_directive(t, out);
  }
}

void ghcli_cache_asks(const GHTTP_Headers * fields, GHCLI_CacheSays * out) {
  ghcli_cache_says(fields, out);
  if (ghttp_headers_find(fields, "Cache-Control", 0) == GHTTP_HEADERS_NPOS) {
    Members m = members_of(fields, "Pragma");
    for (Text t; next_of(&m, &t);) {
      out->has |= is_word(t, "no-cache") ? GHCLI_CACHE_NO_CACHE : 0u;
    }
  }
}

// ---- Freshness -------------------------------------------------------------------------------

// RFC 9110 section 15.1, but for 206, which is not kept.
static int is_heuristic(int status) {
  static const short all[] = {200, 203, 204, 300, 301, 308, 404, 405, 410, 414, 501};
  for (size_t i = 0; i < sizeof all / sizeof *all; i++) {
    if (all[i] == status) {
      return 1;
    }
  }
  return 0;
}

static int64_t within(int64_t n, int64_t most) {
  return n < 0 ? 0 : n > most ? most : n;
}

void ghcli_cache_life(int status, const GHTTP_Headers * fields,
    const GHCLI_CacheSays * says, int64_t asked_at, int64_t got_at,
    GHCLI_CacheLife * out) {
  Text t;
  int64_t date = got_at;
  if (!first_of(fields, "Date", &t) || !read_date(t, got_at, &date)) {
    date = got_at;
  }
  *out = (GHCLI_CacheLife){.at = got_at};

  int64_t at = 0;
  if ((says->has & GHCLI_CACHE_MAX_AGE) != 0) {
    out->lifetime = says->max_age;
  } else if (first_of(fields, "Expires", &t)) {
    // What is no date is one in the past (section 5.3).
    out->lifetime =
        read_date(t, got_at, &at) ? within(at - date, GHCLI_CACHE_SECONDS_MAX) : 0;
  } else if (is_heuristic(status) || (says->has & GHCLI_CACHE_PUBLIC) != 0) {
    out->heuristic = 1;
    if (first_of(fields, "Last-Modified", &t) && read_date(t, got_at, &at)) {
      out->lifetime = within((date - at) / 10, GUESS_MAX_S);
    }
  }

  // Of a list, the first counts, and what is no number is not there (section 5.1).
  int64_t age = 0;
  Members m = members_of(fields, "Age");
  if (!next_of(&m, &t) || !read_seconds(t, &age)) {
    age = 0;
  }
  const int64_t apparent = within(got_at - date, GHCLI_CACHE_SECONDS_MAX);
  age += within(got_at - asked_at, GHCLI_CACHE_SECONDS_MAX);
  out->age = within(age > apparent ? age : apparent, GHCLI_CACHE_SECONDS_MAX);
}

int64_t ghcli_cache_age(const GHCLI_CacheLife * life, int64_t now_s) {
  return now_s < life->at ? GHCLI_CACHE_SECONDS_MAX
                          : within(life->age + within(now_s - life->at,
                                                   GHCLI_CACHE_SECONDS_MAX),
                                GHCLI_CACHE_SECONDS_MAX);
}

// ---- Keeping and using ---------------------------------------------------------------------------

// The final status codes whose rules for caches are followed here: those of RFC 9110 but for
// 206 and 304.
static int is_understood(int status) {
  return (status >= 200 && status <= 205) || (status >= 300 && status <= 303) ||
      status == 305 || status == 307 || status == 308 ||
      (status >= 400 && status <= 417) || status == 421 || status == 422 ||
      status == 426 || (status >= 500 && status <= 505);
}

int ghcli_cache_may_store(int status, const GHTTP_Headers * fields,
    const GHCLI_CacheSays * asked, const GHCLI_CacheSays * says,
    const GHCLI_CacheLife * life) {
  if (status < 200 || status == 206 || status == 304 ||
      (asked->has & GHCLI_CACHE_NO_STORE) != 0) {
    return 0;
  }
  if ((says->has & GHCLI_CACHE_MUST_UNDERSTAND) != 0) {
    if (!is_understood(status)) { // else `no-store` is for others (section 5.2.2.3)
      return 0;
    }
  } else if ((says->has & GHCLI_CACHE_NO_STORE) != 0) {
    return 0;
  }
  const unsigned allows = GHCLI_CACHE_PUBLIC | GHCLI_CACHE_PRIVATE | GHCLI_CACHE_MAX_AGE;
  if ((says->has & allows) == 0 && !is_heuristic(status) &&
      ghttp_headers_find(fields, "Expires", 0) == GHTTP_HEADERS_NPOS) {
    return 0;
  }
  return !ghcli_cache_varies_always(fields) &&
      (life->lifetime > life->age || says->while_revalidate > 0 || says->if_error > 0 ||
          ghcli_cache_can_check(fields));
}

GHCLI_CacheUse ghcli_cache_use(const GHCLI_CacheSays * asked,
    const GHCLI_CacheSays * says, const GHCLI_CacheLife * life, int64_t now_s) {
  const int64_t age = ghcli_cache_age(life, now_s);
  const int64_t left = life->lifetime - age;
  if (((asked->has | says->has) & GHCLI_CACHE_NO_CACHE) != 0) {
    return GHCLI_CACHE_USE_CHECK;
  }
  if (left > 0 && left >= asked->min_fresh) {
    // One that does not change while it is fresh is not asked about then (RFC 8246).
    return (asked->has & GHCLI_CACHE_MAX_AGE) == 0 || age <= asked->max_age ||
            (says->has & GHCLI_CACHE_IMMUTABLE) != 0
        ? GHCLI_CACHE_USE_FRESH
        : GHCLI_CACHE_USE_CHECK;
  }
  if (left > 0 || (says->has & GHCLI_CACHE_MUST_REVALIDATE) != 0 ||
      (asked->has & GHCLI_CACHE_MIN_FRESH) != 0 ||
      ((asked->has & GHCLI_CACHE_MAX_AGE) != 0 && age > asked->max_age)) {
    return GHCLI_CACHE_USE_CHECK;
  }
  if ((asked->has & GHCLI_CACHE_MAX_STALE) != 0 && -left <= asked->max_stale) {
    return GHCLI_CACHE_USE_STALE;
  }
  // One that asks for an age does not want what is stale (section 5.2.1.1).
  return (says->has & GHCLI_CACHE_WHILE_REVALIDATE) != 0 &&
          (asked->has & GHCLI_CACHE_MAX_AGE) == 0 && -left <= says->while_revalidate
      ? GHCLI_CACHE_USE_BEHIND
      : GHCLI_CACHE_USE_CHECK;
}

int ghcli_cache_covers_error(const GHCLI_CacheSays * asked,
    const GHCLI_CacheSays * says, const GHCLI_CacheLife * life, int64_t now_s) {
  if ((says->has & (GHCLI_CACHE_NO_CACHE | GHCLI_CACHE_MUST_REVALIDATE)) != 0) {
    return 0;
  }
  const int64_t stale = ghcli_cache_age(life, now_s) - life->lifetime;
  if ((asked->has & GHCLI_CACHE_IF_ERROR) != 0 && stale <= asked->if_error) {
    return 1;
  }
  return (asked->has & GHCLI_CACHE_NO_CACHE) == 0 &&
      (stale <= 0 ||
          ((says->has & GHCLI_CACHE_IF_ERROR) != 0 && stale <= says->if_error));
}

int ghcli_cache_is_error(int status) {
  return status == 500 || status == 502 || status == 503 || status == 504;
}

// ---- Asking about it ------------------------------------------------------------------------------

int ghcli_cache_can_check(const GHTTP_Headers * fields) {
  Text t;
  return (first_of(fields, "ETag", &t) && t.len > 0) ||
      (first_of(fields, "Last-Modified", &t) && t.len > 0);
}

static int is_same(Text a, Text b) {
  return a.len == b.len && (a.len == 0 || memcmp(a.at, b.at, a.len) == 0);
}

// Without what makes a tag weak, as RFC 9110 section 8.8.3.2 compares weakly.
static Text tag_of(Text t) {
  return t.len > 2 && t.at[0] == 'W' && t.at[1] == '/' ? (Text){t.at + 2, t.len - 2} : t;
}

int ghcli_cache_confirms(const GHTTP_Headers * stored, const GHTTP_Headers * fields) {
  Text now;
  Text then;
  if (first_of(fields, "ETag", &now)) {
    return first_of(stored, "ETag", &then) && is_same(tag_of(now), tag_of(then));
  }
  if (first_of(fields, "Last-Modified", &now) && first_of(stored, "Last-Modified", &then) &&
      !first_of(stored, "ETag", &then)) {
    return is_same(now, then);
  }
  return 1; // Only one was asked about.
}

int ghcli_cache_agrees(const GHTTP_Headers * stored, const GHTTP_Headers * fields) {
  static const char * const names[] = {"ETag", "Last-Modified", "Content-Length"};
  for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
    Text now;
    Text then = {NULL, 0};
    if (first_of(fields, names[i], &now) &&
        !(first_of(stored, names[i], &then) && is_same(now, then))) {
      return 0;
    }
  }
  return 1;
}

// ---- Fields ------------------------------------------------------------------------------------------

static int is_named_in(const GHTTP_Headers * fields, const char * list, Text name) {
  Members m = members_of(fields, list);
  for (Text t; next_of(&m, &t);) {
    if (t.len == name.len) {
      size_t i = 0;
      while (i < t.len && ((t.at[i] >= 'A' && t.at[i] <= 'Z' ? t.at[i] | 0x20 : t.at[i]) ==
                              (name.at[i] >= 'A' && name.at[i] <= 'Z' ? name.at[i] | 0x20
                                                                      : name.at[i]))) {
        i++;
      }
      if (i == t.len) {
        return 1;
      }
    }
  }
  return 0;
}

static int is_one_of(Text name, const char * const * all) {
  for (; *all != NULL; all++) {
    if (is_word(name, *all)) {
      return 1;
    }
  }
  return 0;
}

// Those of the connection, and of a proxy (section 3.1).
static int is_kept(const GHTTP_Headers * fields, Text name) {
  static const char * const never[] = {"connection", "keep-alive", "proxy-connection", "te",
      "trailer", "transfer-encoding", "upgrade", "proxy-authenticate",
      "proxy-authentication-info", "proxy-authorization", NULL};
  return !is_one_of(name, never) && !is_named_in(fields, "Connection", name);
}

// Those that say how the content is written, which stays (section 3.2).
static int is_updated(Text name) {
  static const char * const never[] = {
      "content-length", "content-encoding", "content-range", NULL};
  return !is_one_of(name, never);
}

static GHCLI_Result add(GHTTP_Headers * to, const GHTTP_Headers * from, size_t at,
    const GHTTP_Field * f) {
  if (ghttp_headers_add(to, f->name, f->value) != GHTTP_OK) {
    return GHCLI_ERR_OOM;
  }
  return !ghttp_headers_is_sensitive(from, at) ||
          ghttp_headers_mark_sensitive(to, ghttp_headers_count(to) - 1) == GHTTP_OK
      ? GHCLI_OK
      : GHCLI_ERR_OOM;
}

GHCLI_Result ghcli_cache_keep(const GHCLI_Allocator * allocator,
    const GHTTP_Headers * fields, GHTTP_Headers ** out) {
  *out = NULL;
  GHTTP_Headers * all = NULL;
  if (ghttp_headers_create(allocator, &all) != GHTTP_OK) {
    return GHCLI_ERR_OOM;
  }
  GHTTP_Field f;
  for (size_t i = 0; ghttp_headers_at(fields, i, &f) == GHTTP_OK; i++) {
    if (is_kept(fields, (Text){f.name, f.name_len}) &&
        add(all, fields, i, &f) != GHCLI_OK) {
      ghttp_headers_destroy(all);
      return GHCLI_ERR_OOM;
    }
  }
  *out = all;
  return GHCLI_OK;
}

GHCLI_Result ghcli_cache_freshen(const GHCLI_Allocator * allocator,
    const GHTTP_Headers * stored, const GHTTP_Headers * fields, GHTTP_Headers ** out) {
  *out = NULL;
  GHTTP_Headers * all = NULL;
  if (ghttp_headers_create(allocator, &all) != GHTTP_OK) {
    return GHCLI_ERR_OOM;
  }
  GHCLI_Result r = GHCLI_OK;
  GHTTP_Field f;
  for (size_t i = 0; r == GHCLI_OK && ghttp_headers_at(stored, i, &f) == GHTTP_OK; i++) {
    const Text name = {f.name, f.name_len};
    if (!is_updated(name) || !is_kept(fields, name) ||
        ghttp_headers_find(fields, f.name, 0) == GHTTP_HEADERS_NPOS) {
      r = add(all, stored, i, &f);
    }
  }
  for (size_t i = 0; r == GHCLI_OK && ghttp_headers_at(fields, i, &f) == GHTTP_OK; i++) {
    const Text name = {f.name, f.name_len};
    if (is_updated(name) && is_kept(fields, name)) {
      r = add(all, fields, i, &f);
    }
  }
  if (r != GHCLI_OK) {
    ghttp_headers_destroy(all);
    return r;
  }
  *out = all;
  return GHCLI_OK;
}

// ---- Vary ----------------------------------------------------------------------------------------------

int ghcli_cache_varies_always(const GHTTP_Headers * fields) {
  Members m = members_of(fields, "Vary");
  for (Text t; next_of(&m, &t);) {
    if (t.len == 1 && t.at[0] == '*') {
      return 1;
    }
  }
  return 0;
}

// A list is the same however it is spread over lines and spaced. Empty members count for
// nothing, but a field that is empty is another than none.
static int is_same_field(
    const GHTTP_Headers * a, const GHTTP_Headers * b, const char * name) {
  if ((ghttp_headers_find(a, name, 0) == GHTTP_HEADERS_NPOS) !=
      (ghttp_headers_find(b, name, 0) == GHTTP_HEADERS_NPOS)) {
    return 0;
  }
  Members in_a = members_of(a, name);
  Members in_b = members_of(b, name);
  for (;;) {
    Text t = {NULL, 0};
    Text u = {NULL, 0};
    while (next_of(&in_a, &t) && t.len == 0) {
    }
    while (next_of(&in_b, &u) && u.len == 0) {
    }
    if (!is_same(t, u)) {
      return 0;
    }
    if (t.len == 0) {
      return 1;
    }
  }
}

int ghcli_cache_names(const GHTTP_Headers * fields, const char * name, size_t len) {
  Members m = members_of(fields, "Vary");
  for (Text t; next_of(&m, &t);) {
    if (t.len != len) {
      continue;
    }
    size_t i = 0;
    while (i < len && (t.at[i] | 0x20) == (name[i] | 0x20)) {
      i++;
    }
    if (i == len) {
      return 1;
    }
  }
  return 0;
}

int ghcli_cache_matches(const GHTTP_Headers * fields, const GHTTP_Headers * asked_then,
    const GHTTP_Headers * asked_now) {
  Members m = members_of(fields, "Vary");
  for (Text t; next_of(&m, &t);) {
    char name[256];
    if (t.len == 0) {
      continue;
    }
    if (t.len >= sizeof name || (t.len == 1 && t.at[0] == '*')) {
      return 0;
    }
    memcpy(name, t.at, t.len);
    name[t.len] = '\0';
    if (!is_same_field(asked_then, asked_now, name)) {
      return 0;
    }
  }
  return 1;
}

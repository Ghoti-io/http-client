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
 * Which hosts want TLS (RFC 6797). Section numbers without a name are that RFC's.
 */

#include <ghoti.io/http-client/macros.h>

#include "state.h"

#include "../auth/auth.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/cutil/mutex.h>

#include <string.h>

/** The longest that a host is remembered: over thirty thousand years. */
#define SECONDS_MAX ((uint64_t)1 << 40)
/** A field with more directives than these is ignored: none may be there twice. */
#define DIRECTIVES_MAX 32u

static const char TITLE[] = "ghoti.io hsts"; // and " 1", its version

typedef struct Host {
  GHCLI_Name name; // first: what is found by it
  struct Host * before; // by when they said so
  struct Host * after;
  int64_t expires;
  int subdomains;
  char text[];
} Host;

struct GHCLI_Hsts {
  const GHCLI_Allocator * allocator;
  size_t max_hosts;
  GCU_Atomic_Int refs;
  GCU_MUTEX_T lock; // for what follows
  GHCLI_Names names;
  Host * oldest;
  Host * newest;
};

GHCLI_Result ghcli_hsts_create(
    const GHCLI_Allocator * allocator, size_t max_hosts, GHCLI_Hsts ** out_store) {
  if (out_store == NULL) {
    return GHCLI_ERR_INVALID;
  }
  const GHCLI_Allocator * a = allocator ? allocator : ghcli_allocator_default();
  GHCLI_Hsts * s = gcu_allocator_calloc(a, 1, sizeof *s);
  if (s == NULL) {
    return GHCLI_ERR_OOM;
  }
  if (GCU_MUTEX_CREATE(s->lock) != 0) {
    gcu_allocator_free(a, s);
    return GHCLI_ERR_OOM;
  }
  s->allocator = s->names.allocator = a;
  s->max_hosts = max_hosts == 0 ? GHCLI_HSTS_HOSTS_DEFAULT : max_hosts;
  gcu_atomic_int_init(&s->refs, 1);
  *out_store = s;
  return GHCLI_OK;
}

GHCLI_Hsts * ghcli_hsts_ref(GHCLI_Hsts * s) {
  if (s != NULL) {
    (void)gcu_atomic_int_fetch_add(&s->refs, 1);
  }
  return s;
}

// ---- The hosts ----------------------------------------------------------------------------

static void take_out(GHCLI_Hsts * s, Host * h) {
  *(h->before ? &h->before->after : &s->oldest) = h->after;
  *(h->after ? &h->after->before : &s->newest) = h->before;
}

static void put_last(GHCLI_Hsts * s, Host * h) {
  h->before = s->newest;
  h->after = NULL;
  *(s->newest ? &s->newest->after : &s->oldest) = h;
  s->newest = h;
}

static void drop(GHCLI_Hsts * s, Host * h) {
  ghcli_names_remove(&s->names, &h->name);
  take_out(s, h);
  gcu_allocator_free(s->allocator, h);
}

static void clear(GHCLI_Hsts * s) {
  while (s->oldest != NULL) {
    drop(s, s->oldest);
  }
}

// `a.example.` is `a.example` to the DNS, and so it is here (section 8.2).
static size_t without_root(const char * host, size_t len) {
  return len > 1 && host[len - 1] == '.' ? len - 1 : len;
}

// The lock is held.
static GHCLI_Result note(GHCLI_Hsts * s, const char * host, size_t len, int64_t expires,
    int subdomains, int64_t now_s, int keep) {
  len = without_root(host, len);
  void * found = ghcli_names_find(&s->names, host, len);
  Host * h = found;
  if (h != NULL && keep && h->expires > now_s) {
    return GHCLI_OK;
  }
  if (expires <= now_s) {
    if (h != NULL) {
      drop(s, h); // Section 6.1.1: `max-age=0`.
    }
    return GHCLI_OK;
  }
  if (h == NULL) {
    h = gcu_allocator_calloc(s->allocator, 1, sizeof *h + len + 1);
    if (h == NULL) {
      return GHCLI_ERR_OOM;
    }
    memcpy(h->text, host, len);
    h->name.text = h->text;
    h->name.len = len;
    if (!ghcli_names_add(&s->names, &h->name)) {
      gcu_allocator_free(s->allocator, h);
      return GHCLI_ERR_OOM;
    }
    if (s->names.count > s->max_hosts) {
      drop(s, s->oldest); // It is not in the list yet itself, so there is another.
    }
  } else {
    take_out(s, h);
  }
  h->expires = expires;
  h->subdomains = subdomains;
  put_last(s, h);
  return GHCLI_OK;
}

static int64_t end_of(uint64_t seconds, int64_t now_s) {
  return now_s + (int64_t)(seconds > SECONDS_MAX ? SECONDS_MAX : seconds);
}

GHCLI_Result ghcli_hsts_add_at(GHCLI_Hsts * s, const char * host, uint64_t seconds,
    int subdomains, int64_t now_s) {
  if (s == NULL || host == NULL || !ghcli_state_is_host(host, strlen(host)) ||
      strchr(host, ':') != NULL) {
    return GHCLI_ERR_INVALID;
  }
  (void)GCU_MUTEX_LOCK(s->lock);
  const GHCLI_Result r = note(
      s, host, strlen(host), end_of(seconds, now_s), subdomains != 0, now_s, 0);
  (void)GCU_MUTEX_UNLOCK(s->lock);
  return r;
}

GHCLI_Result ghcli_hsts_add(
    GHCLI_Hsts * store, const char * host, uint64_t seconds, int subdomains) {
  return ghcli_hsts_add_at(store, host, seconds, subdomains, ghcli_state_now());
}

size_t ghcli_hsts_count(GHCLI_Hsts * s) {
  if (s == NULL) {
    return 0;
  }
  (void)GCU_MUTEX_LOCK(s->lock);
  const size_t count = s->names.count;
  (void)GCU_MUTEX_UNLOCK(s->lock);
  return count;
}

void ghcli_hsts_clear(GHCLI_Hsts * s) {
  if (s != NULL) {
    (void)GCU_MUTEX_LOCK(s->lock);
    clear(s);
    (void)GCU_MUTEX_UNLOCK(s->lock);
  }
}

void ghcli_hsts_release(GHCLI_Hsts * s) {
  if (s == NULL || gcu_atomic_int_fetch_sub(&s->refs, 1) != 1) {
    return;
  }
  clear(s);
  ghcli_names_free(&s->names);
  (void)GCU_MUTEX_DESTROY(s->lock);
  gcu_allocator_free(s->allocator, s);
}

// Sections 8.2 and 8.3.
int ghcli_hsts_covers_at(GHCLI_Hsts * s, const GHCLI_Url * u, int64_t now_s) {
  if (s == NULL || u == NULL || u->host_kind != GHCLI_HOST_NAME) {
    return 0;
  }
  int covers = 0;
  const size_t len = without_root(u->host, u->host_len);
  (void)GCU_MUTEX_LOCK(s->lock);
  for (size_t at = 0; at < len && !covers;) {
    void * found = ghcli_names_find(&s->names, u->host + at, len - at);
    Host * h = found;
    if (h != NULL && h->expires <= now_s) {
      drop(s, h);
    } else if (h != NULL) {
      covers = at == 0 || h->subdomains;
    }
    while (at < len && u->host[at] != '.') {
      at++;
    }
    at++;
  }
  (void)GCU_MUTEX_UNLOCK(s->lock);
  return covers;
}

int ghcli_hsts_covers(GHCLI_Hsts * store, const GHCLI_Url * url) {
  return ghcli_hsts_covers_at(store, url, ghcli_state_now());
}

// ---- The field ------------------------------------------------------------------------------

typedef struct Directive {
  const char * name;
  size_t name_len;
  const char * value; // between its quotes, if it has any; NULL for none
  size_t value_len;
} Directive;

static size_t skip_space(const char * s, size_t len, size_t at) {
  while (at < len && (s[at] == ' ' || s[at] == '\t')) {
    at++;
  }
  return at;
}

static size_t token_end(const char * s, size_t len, size_t at) {
  while (at < len && ghcli_auth_is_token(s[at])) {
    at++;
  }
  return at;
}

// The one at @p at, and to where it goes; GHCLI_SUFFIXES_NONE when it is none.
static size_t read_directive(const char * s, size_t len, size_t at, Directive * d) {
  *d = (Directive){.name = s + at};
  size_t end = token_end(s, len, at);
  d->name_len = end - at;
  at = skip_space(s, len, end);
  if (d->name_len == 0 || at == len || s[at] != '=') {
    return at;
  }
  at = skip_space(s, len, at + 1);
  if (at < len && s[at] == '"') {
    d->value = s + ++at;
    while (at < len && s[at] != '"') {
      at += s[at] == '\\' ? 2 : 1;
    }
    if (at >= len) {
      return GHCLI_SUFFIXES_NONE;
    }
    d->value_len = (size_t)(s + at - d->value);
    at++;
  } else {
    end = token_end(s, len, at);
    if (end == at) {
      return GHCLI_SUFFIXES_NONE;
    }
    d->value = s + at;
    d->value_len = end - at;
    at = end;
  }
  return skip_space(s, len, at);
}

static int same_name(const Directive * a, const Directive * b) {
  if (a->name_len != b->name_len) {
    return 0;
  }
  for (size_t i = 0; i < a->name_len; i++) {
    const char x = a->name[i], y = b->name[i];
    if ((x >= 'A' && x <= 'Z' ? x + 32 : x) != (y >= 'A' && y <= 'Z' ? y + 32 : y)) {
      return 0;
    }
  }
  return 1;
}

// Section 6.1. 0 when the field is not as it says there.
static int read_field(const char * s, size_t len, uint64_t * out_age, int * out_below) {
  Directive all[DIRECTIVES_MAX];
  size_t count = 0;
  int has_age = 0;
  *out_below = 0;
  for (size_t at = 0; at <= len; at++) {
    at = skip_space(s, len, at);
    Directive d;
    at = read_directive(s, len, at, &d);
    if (at == GHCLI_SUFFIXES_NONE || (at < len && s[at] != ';')) {
      return 0;
    }
    if (d.name_len == 0) {
      continue; // One may be empty.
    }
    for (size_t i = 0; i < count; i++) {
      if (same_name(&all[i], &d)) {
        return 0;
      }
    }
    if (count == DIRECTIVES_MAX) {
      return 0;
    }
    all[count++] = d;
    if (ghcli_state_is_word(d.name, d.name_len, "max-age")) {
      uint64_t n = 0;
      for (size_t i = 0; i < d.value_len; i++) {
        if (d.value[i] < '0' || d.value[i] > '9') {
          return 0;
        }
        n = n * 10 + (uint64_t)(d.value[i] - '0');
        n = n > SECONDS_MAX ? SECONDS_MAX : n;
      }
      has_age = d.value_len > 0;
      *out_age = n;
    } else if (ghcli_state_is_word(d.name, d.name_len, "includesubdomains")) {
      if (d.value != NULL) {
        return 0;
      }
      *out_below = 1;
    }
  }
  return has_age;
}

GHCLI_Result ghcli_hsts_receive_at(GHCLI_Hsts * s, const GHCLI_Url * u, const char * text,
    size_t len, int64_t now_s) {
  if (s == NULL || u == NULL || (text == NULL && len > 0)) {
    return GHCLI_ERR_INVALID;
  }
  uint64_t age = 0;
  int below = 0;
  if (u->scheme != GHCLI_SCHEME_HTTPS || u->host_kind != GHCLI_HOST_NAME ||
      !read_field(text, len, &age, &below)) {
    return GHCLI_ERR_REFUSED; // Section 8.1.
  }
  (void)GCU_MUTEX_LOCK(s->lock);
  const GHCLI_Result r =
      note(s, u->host, u->host_len, end_of(age, now_s), below, now_s, 0);
  (void)GCU_MUTEX_UNLOCK(s->lock);
  return r;
}

GHCLI_Result ghcli_hsts_receive(
    GHCLI_Hsts * store, const GHCLI_Url * url, const char * text, size_t len) {
  return ghcli_hsts_receive_at(store, url, text, len, ghcli_state_now());
}

int ghcli_hsts_applies(GHCLI_Hsts * store, const GHCLI_Url * url) {
  return url->scheme == GHCLI_SCHEME_HTTP && ghcli_hsts_covers(store, url);
}

GHCLI_Result ghcli_hsts_upgrade(
    const GHCLI_Url * url, const GHCLI_Allocator * a, GHCLI_Url ** out_url) {
  // Port 80 is not written, and a URL without a port has its scheme's.
  size_t len = 0;
  (void)ghcli_url_write(url, GHCLI_URL_WHOLE, NULL, 0, &len);
  char * text = gcu_allocator_malloc(a, len + 2);
  if (text == NULL) {
    return GHCLI_ERR_OOM;
  }
  (void)ghcli_url_write(url, GHCLI_URL_WHOLE, text + 1, len + 1, NULL);
  memcpy(text, "https", 5); // over what was "http" one further on
  const GHCLI_Result r = ghcli_url_parse(text, len + 1, a, out_url);
  gcu_allocator_free(a, text);
  return r;
}

// ---- Saving and loading -----------------------------------------------------------------------

// A line has the host, whether the names below it are meant too, and the end. The lines are
// in the order in which the hosts said so.

GHCLI_Result ghcli_hsts_save(GHCLI_Hsts * s, GHCLI_SaveFn save, void * user) {
  if (s == NULL || save == NULL) {
    return GHCLI_ERR_INVALID;
  }
  const int64_t now_s = ghcli_state_now();
  GHCLI_StateText t = {.allocator = s->allocator};
  ghcli_state_add(&t, TITLE, sizeof TITLE - 1);
  ghcli_state_add(&t, " 1\n", 3);
  (void)GCU_MUTEX_LOCK(s->lock);
  for (const Host * h = s->oldest; h != NULL; h = h->after) {
    if (h->expires > now_s) {
      ghcli_state_add(&t, h->text, h->name.len);
      ghcli_state_add(&t, h->subdomains ? "\t1\t" : "\t0\t", 3);
      ghcli_state_add_number(&t, (uint64_t)h->expires);
      ghcli_state_add(&t, "\n", 1);
    }
  }
  (void)GCU_MUTEX_UNLOCK(s->lock);
  return ghcli_state_save(&t, save, user);
}

// All of the text, once to check it and once to take it.
static GHCLI_Result read_all(GHCLI_Hsts * s, const char * text, size_t len,
    size_t * out_line, int64_t now_s, int take) {
  GHCLI_StateReader r;
  GHCLI_Result result = ghcli_state_open(&r, text, len, TITLE);
  if (result != GHCLI_OK) {
    *out_line = r.line;
    return result;
  }
  while (result == GHCLI_OK && ghcli_state_next(&r)) {
    const char * host;
    size_t n;
    uint64_t below, expires;
    if (!ghcli_state_part(&r, &host, &n) || !ghcli_state_is_host(host, n) ||
        memchr(host, ':', n) != NULL || !ghcli_state_number(&r, 1, &below) ||
        !ghcli_state_number(&r, SECONDS_MAX * 2, &expires) || r.at <= r.line_end) {
      *out_line = r.line;
      return GHCLI_ERR_INVALID;
    }
    if (take) {
      result = (int64_t)expires <= now_s
          ? GHCLI_OK
          : note(s, host, n, (int64_t)expires, (int)below, now_s, 1);
    }
  }
  if (result == GHCLI_OK && !ghcli_state_is_whole(&r)) {
    *out_line = r.line;
    result = GHCLI_ERR_INVALID;
  }
  return result;
}

GHCLI_Result ghcli_hsts_load_at(GHCLI_Hsts * s, const char * text, size_t len,
    size_t * out_line, int64_t now_s) {
  size_t line = 0;
  GHCLI_Result r = GHCLI_ERR_INVALID;
  if (s != NULL && (text != NULL || len == 0)) {
    // Text that is wrong anywhere changes nothing.
    r = read_all(NULL, text, len, &line, now_s, 0);
    if (r == GHCLI_OK) {
      (void)GCU_MUTEX_LOCK(s->lock);
      r = read_all(s, text, len, &line, now_s, 1);
      (void)GCU_MUTEX_UNLOCK(s->lock);
    }
  }
  if (out_line != NULL) {
    *out_line = r == GHCLI_ERR_INVALID ? line : 0;
  }
  return r;
}

GHCLI_Result ghcli_hsts_load(
    GHCLI_Hsts * store, const char * text, size_t len, size_t * out_line) {
  return ghcli_hsts_load_at(store, text, len, out_line, ghcli_state_now());
}

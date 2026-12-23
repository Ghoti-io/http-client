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
 * The cookie jar, by draft-ietf-httpbis-rfc6265bis-22. Section numbers without a name are
 * that draft's.
 *
 * Cookies hang from the domain they are for, so that a request looks at those of its host and
 * of the names above it and at no others. All of them are also in one list, the longest unused
 * first. What came first and what was used last is counted and not timed: a clock has no two
 * answers for cookies of one response, and can be set back.
 */

#include <ghoti.io/http-client/macros.h>

#include "state.h"

#include "../client/link.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/cutil/mutex.h>
#include <ghoti.io/security/secret.h>

#include <stdlib.h>
#include <string.h>

#define ATTRIBUTE_MAX 1024u // section 5.6, step 6 of the attributes
#define ALWAYS INT64_MAX

static const char TITLE[] = "ghoti.io cookies"; // and " 1", its version

typedef struct Domain Domain;

typedef struct Kept {
  struct Kept * before; // in the list of all, which is by use
  struct Kept * after;
  struct Kept * beside; // of the same domain
  Domain * home;
  uint64_t made;
  uint64_t used;
  int64_t expires; // ALWAYS for a session's
  GHCLI_SameSite same_site;
  uint8_t host_only;
  uint8_t secure;
  uint8_t http_only;
  size_t name_len;
  size_t value_len;
  size_t path_len;
  size_t size; // of all of it
  char text[]; // the name, the value and the path, with a zero after each
} Kept;

struct Domain {
  GHCLI_Name name; // first: what is found by it
  Kept * first;
  size_t count;
  size_t awaited; // how many are about to be added
  char text[];
};

struct GHCLI_Cookies {
  GHCLI_CookieConfig config; // with a reference to the suffixes
  GCU_Atomic_Int refs;
  GCU_MUTEX_T lock; // for what follows
  GHCLI_Names domains;
  Kept * oldest; // by use
  Kept * newest;
  size_t count;
  uint64_t turn;   // counts what is made and used
  int64_t soonest; // nothing has expired before it
};

typedef struct Span {
  const char * at;
  size_t len;
} Span;

static const char * name_of(const Kept * k) {
  return k->text;
}

static const char * value_of(const Kept * k) {
  return k->text + k->name_len + 1;
}

static const char * path_of(const Kept * k) {
  return value_of(k) + k->value_len + 1;
}

static int same(Span a, Span b) {
  return a.len == b.len && (a.len == 0 || memcmp(a.at, b.at, a.len) == 0);
}

// ---- Configuration ----------------------------------------------------------------------

void ghcli_cookie_config_default(GHCLI_CookieConfig * config) {
  if (config != NULL) {
    *config = (GHCLI_CookieConfig){.max_cookies = 3000,
        .max_per_domain = 50,
        .max_age_s = GHCLI_COOKIE_AGE_MAX};
  }
}

GHCLI_Result ghcli_cookies_create(
    const GHCLI_CookieConfig * config, GHCLI_Cookies ** out_jar) {
  if (config == NULL || out_jar == NULL ||
      (config->suffixes == NULL) == (config->without_suffixes == 0) ||
      config->max_cookies == 0 || config->max_per_domain == 0 || config->max_age_s == 0 ||
      config->max_age_s > GHCLI_COOKIE_AGE_MAX) {
    return GHCLI_ERR_INVALID;
  }
  const GHCLI_Allocator * a =
      config->allocator ? config->allocator : ghcli_allocator_default();
  GHCLI_Cookies * jar = gcu_allocator_calloc(a, 1, sizeof *jar);
  if (jar == NULL) {
    return GHCLI_ERR_OOM;
  }
  if (GCU_MUTEX_CREATE(jar->lock) != 0) {
    gcu_allocator_free(a, jar);
    return GHCLI_ERR_OOM;
  }
  jar->config = *config;
  jar->config.allocator = jar->domains.allocator = a;
  (void)ghcli_suffixes_ref(config->suffixes);
  jar->soonest = ALWAYS;
  gcu_atomic_int_init(&jar->refs, 1);
  *out_jar = jar;
  return GHCLI_OK;
}

GHCLI_Cookies * ghcli_cookies_ref(GHCLI_Cookies * jar) {
  if (jar != NULL) {
    (void)gcu_atomic_int_fetch_add(&jar->refs, 1);
  }
  return jar;
}

// ---- What is kept -------------------------------------------------------------------------

static void free_one(const GHCLI_Cookies * jar, Kept * k) {
  if (k != NULL) {
    (void)gsec_wipe(k, k->size);
    gcu_allocator_free(jar->config.allocator, k);
  }
}

static Kept * make_one(const GHCLI_Cookies * jar, Span name, Span value, Span path) {
  const size_t size = sizeof(Kept) + name.len + value.len + path.len + 3;
  Kept * k = gcu_allocator_calloc(jar->config.allocator, 1, size);
  if (k == NULL) {
    return NULL;
  }
  k->size = size;
  k->name_len = name.len;
  k->value_len = value.len;
  k->path_len = path.len;
  char * at = k->text;
  const Span all[] = {name, value, path};
  for (size_t i = 0; i < 3; i++) {
    if (all[i].len > 0) {
      memcpy(at, all[i].at, all[i].len);
    }
    at += all[i].len + 1;
  }
  return k;
}

static Domain * domain_of(const GHCLI_Cookies * jar, const char * name, size_t len) {
  return (Domain *)ghcli_names_find(&jar->domains, name, len);
}

// The one of that name, made if there is none.
static Domain * want_domain(GHCLI_Cookies * jar, Span name) {
  Domain * d = domain_of(jar, name.at, name.len);
  if (d != NULL) {
    return d;
  }
  d = gcu_allocator_calloc(jar->config.allocator, 1, sizeof *d + name.len + 1);
  if (d == NULL) {
    return NULL;
  }
  memcpy(d->text, name.at, name.len);
  d->name.text = d->text;
  d->name.len = name.len;
  if (!ghcli_names_add(&jar->domains, &d->name)) {
    gcu_allocator_free(jar->config.allocator, d);
    return NULL;
  }
  return d;
}

static void drop_if_empty(GHCLI_Cookies * jar, Domain * d) {
  if (d->first == NULL && d->awaited == 0) {
    ghcli_names_remove(&jar->domains, &d->name);
    gcu_allocator_free(jar->config.allocator, d);
  }
}

static void take_out(GHCLI_Cookies * jar, Kept * k) {
  *(k->before ? &k->before->after : &jar->oldest) = k->after;
  *(k->after ? &k->after->before : &jar->newest) = k->before;
}

static void put_last(GHCLI_Cookies * jar, Kept * k) {
  k->used = ++jar->turn;
  k->before = jar->newest;
  k->after = NULL;
  *(jar->newest ? &jar->newest->after : &jar->oldest) = k;
  jar->newest = k;
}

static void add(GHCLI_Cookies * jar, Domain * d, Kept * k) {
  k->home = d;
  k->beside = d->first;
  d->first = k;
  d->count++;
  put_last(jar, k);
  jar->count++;
  if (k->expires < jar->soonest) {
    jar->soonest = k->expires;
  }
}

// Its domain goes too when it was the last.
static void drop(GHCLI_Cookies * jar, Kept * k) {
  Domain * d = k->home;
  Kept ** at = &d->first;
  while (*at != k) {
    at = &(*at)->beside;
  }
  *at = k->beside;
  d->count--;
  drop_if_empty(jar, d);
  take_out(jar, k);
  jar->count--;
  free_one(jar, k);
}

// Section 5.7: no expired cookie stays.
static void drop_expired(GHCLI_Cookies * jar, int64_t now_s) {
  if (now_s < jar->soonest) {
    return;
  }
  jar->soonest = ALWAYS;
  for (Kept *k = jar->oldest, *next; k != NULL; k = next) {
    next = k->after;
    if (k->expires <= now_s) {
      drop(jar, k);
    } else if (k->expires < jar->soonest) {
      jar->soonest = k->expires;
    }
  }
}

// Section 5.7, the order in which cookies go; the expired are gone already. No domain but
// @p d can have too many.
static void drop_excess(GHCLI_Cookies * jar, Domain * d) {
  while (d->count > jar->config.max_per_domain) {
    Kept * worst = d->first;
    for (Kept * k = worst->beside; k != NULL; k = k->beside) {
      if (k->secure != worst->secure ? !k->secure : k->used < worst->used) {
        worst = k;
      }
    }
    drop(jar, worst); // Others are left, so the domain is.
  }
  while (jar->count > jar->config.max_cookies) {
    drop(jar, jar->oldest);
  }
}

static Kept * find(const Domain * d, Span name, Span path, int host_only) {
  Kept * k = d == NULL ? NULL : d->first;
  while (k != NULL &&
      (k->host_only != host_only || !same((Span){name_of(k), k->name_len}, name) ||
          !same((Span){path_of(k), k->path_len}, path))) {
    k = k->beside;
  }
  return k;
}

void ghcli_cookies_release(GHCLI_Cookies * jar) {
  if (jar == NULL || gcu_atomic_int_fetch_sub(&jar->refs, 1) != 1) {
    return;
  }
  while (jar->oldest != NULL) {
    drop(jar, jar->oldest);
  }
  ghcli_names_free(&jar->domains);
  ghcli_suffixes_release(jar->config.suffixes);
  (void)GCU_MUTEX_DESTROY(jar->lock);
  gcu_allocator_free(jar->config.allocator, jar);
}

// ---- Matching -----------------------------------------------------------------------------

// Section 5.1.3, for names; an address has no names below it.
static int is_below_or_same(Span name, Span domain) {
  return name.len >= domain.len &&
      memcmp(name.at + (name.len - domain.len), domain.at, domain.len) == 0 &&
      (name.len == domain.len || name.at[name.len - domain.len - 1] == '.');
}

// Section 5.1.4.
static int path_matches(Span request, Span cookie) {
  return request.len >= cookie.len && memcmp(request.at, cookie.at, cookie.len) == 0 &&
      (request.len == cookie.len || cookie.at[cookie.len - 1] == '/' ||
          request.at[cookie.len] == '/');
}

static int is_secure(const GHCLI_Cookies * jar, const GHCLI_Url * u) {
  return u->scheme == GHCLI_SCHEME_HTTPS ||
      (jar->config.local_is_secure && ghcli_link_is_here(u));
}

static int is_same_site(
    const GHCLI_Cookies * jar, const GHCLI_Url * u, const GHCLI_CookieUse * use) {
  return use->site == NULL || ghcli_suffixes_same_site(jar->config.suffixes, use->site, u);
}

// Those with a "yes" for safe in IANA's Hypertext Transfer Protocol (HTTP) Method Registry,
// in its order, as of December 2026.
static int is_safe(const char * method) {
  static const char * const safe[] = {
      "GET", "HEAD", "OPTIONS", "PRI", "PROPFIND", "QUERY", "REPORT", "SEARCH", "TRACE"};
  for (size_t i = 0; method != NULL && i < sizeof safe / sizeof *safe; i++) {
    if (strcmp(method, safe[i]) == 0) {
      return 1;
    }
  }
  return method == NULL;
}

// ---- Reading a field --------------------------------------------------------------------------

typedef struct Read {
  Span name;
  Span value;
  Span domain; // empty for none
  Span path;   // empty for the default
  int64_t expires;
  int has_age;
  int is_nowhere; // its `Domain` is a dot alone
  int secure;
  int http_only;
  GHCLI_SameSite same_site;
} Read;

static char lower(char c) {
  return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
}

static int is_digit(char c) {
  return c >= '0' && c <= '9';
}

static Span trim(Span s) {
  while (s.len > 0 && (s.at[0] == ' ' || s.at[0] == '\t')) {
    s.at++;
    s.len--;
  }
  while (s.len > 0 && (s.at[s.len - 1] == ' ' || s.at[s.len - 1] == '\t')) {
    s.len--;
  }
  return s;
}

// The part up to @p c, which is taken from @p rest with it. 0 when it is not there: then the
// part is all of it.
static int cut(Span * rest, char c, Span * part) {
  const char * at = rest->len == 0 ? NULL : memchr(rest->at, c, rest->len);
  *part = *rest;
  if (at == NULL) {
    rest->len = 0;
    return 0;
  }
  part->len = (size_t)(at - rest->at);
  rest->at = at + 1;
  rest->len -= part->len + 1;
  return 1;
}

static int has_controls(Span s) {
  for (size_t i = 0; i < s.len; i++) {
    const uint8_t c = (uint8_t)s.at[i];
    if ((c < 0x20 && c != '\t') || c == 0x7F) {
      return 1;
    }
  }
  return 0;
}

// Between @p least and @p most digits and then none. How many, or 0.
static size_t read_digits(Span s, size_t least, size_t most, int * out) {
  size_t n = 0;
  int v = 0;
  while (n < s.len && is_digit(s.at[n])) {
    if (n == most) {
      return 0;
    }
    v = v * 10 + (s.at[n++] - '0');
  }
  *out = v;
  return n >= least ? n : 0;
}

static int read_time(Span s, int out[3]) {
  for (int i = 0; i < 3; i++) {
    const size_t n = read_digits(s, 1, 2, &out[i]);
    if (n == 0 || (i < 2 && (n == s.len || s.at[n] != ':'))) {
      return 0;
    }
    if (i < 2) {
      s.at += n + 1;
      s.len -= n + 1;
    }
  }
  return 1;
}

static int read_month(Span s) {
  static const char names[] = "janfebmaraprmayjunjulaugsepoctnovdec";
  for (int m = 0; m < 12 && s.len >= 3; m++) {
    if (ghcli_state_is_word(s.at, 3, (char[4]){names[m * 3], names[m * 3 + 1],
                                         names[m * 3 + 2], '\0'})) {
      return m + 1;
    }
  }
  return 0;
}

static int is_delimiter(char c) {
  const uint8_t u = (uint8_t)c;
  return u == 0x09 || (u >= 0x20 && u <= 0x2F) || (u >= 0x3B && u <= 0x40) ||
      (u >= 0x5B && u <= 0x60) || (u >= 0x7B && u <= 0x7E);
}

static int64_t days_since_1970(int64_t year, int month, int day) {
  // Years that begin in March end with the leap day.
  year -= month <= 2;
  const int64_t era = year / 400;
  const int64_t of_era = year - era * 400;
  const int64_t of_year = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1;
  return era * 146097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719468;
}

// Section 5.1.1.
static int read_date(Span s, int64_t * out) {
  int time[3] = {0};
  int day = 0, month = 0, year = 0;
  int has_time = 0, has_day = 0, has_year = 0;
  for (size_t i = 0; i < s.len;) {
    if (is_delimiter(s.at[i])) {
      i++;
      continue;
    }
    Span t = {s.at + i, 0};
    while (i < s.len && !is_delimiter(s.at[i])) {
      i++;
      t.len++;
    }
    if (!has_time && read_time(t, time)) {
      has_time = 1;
    } else if (!has_day && read_digits(t, 1, 2, &day) > 0) {
      has_day = 1;
    } else if (month == 0 && (month = read_month(t)) != 0) {
      continue;
    } else if (!has_year && read_digits(t, 2, 4, &year) > 0) {
      has_year = 1;
    }
  }
  if (!has_time || !has_day || month == 0 || !has_year) {
    return 0;
  }
  year += year >= 100 ? 0 : year >= 70 ? 1900 : 2000;
  static const int days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
  const int leap = month == 2 && year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
  if (year < 1601 || day < 1 || day > days[month - 1] + leap || time[0] > 23 ||
      time[1] > 59 || time[2] > 59) {
    return 0;
  }
  *out = days_since_1970(year, month, day) * 86400 + time[0] * 3600 + time[1] * 60 + time[2];
  return 1;
}

// Section 5.6.2. How many seconds, 0 for none or fewer; -1 when it is no number.
static int64_t read_age(Span s, uint64_t most) {
  const int minus = s.len > 0 && s.at[0] == '-';
  uint64_t n = 0;
  if (s.len == (size_t)minus) {
    return -1;
  }
  for (size_t i = (size_t)minus; i < s.len; i++) {
    if (!is_digit(s.at[i])) {
      return -1;
    }
    n = n * 10 + (uint64_t)(s.at[i] - '0');
    n = n > most ? most : n;
  }
  return minus ? 0 : (int64_t)n;
}

static void read_attribute(
    Read * r, Span name, Span value, int64_t now_s, uint64_t max_age) {
  if (ghcli_state_is_word(name.at, name.len, "expires")) {
    int64_t at;
    if (!r->has_age && read_date(value, &at)) {
      const int64_t last = now_s + (int64_t)max_age;
      r->expires = at > last ? last : at;
    }
  } else if (ghcli_state_is_word(name.at, name.len, "max-age")) {
    const int64_t age = read_age(value, max_age);
    if (age >= 0) {
      r->has_age = 1; // It goes before `Expires`, wherever that is.
      r->expires = age == 0 ? INT64_MIN : now_s + age;
    }
  } else if (ghcli_state_is_word(name.at, name.len, "domain")) {
    const size_t dot = value.len > 0 && value.at[0] == '.';
    r->domain = (Span){value.at + dot, value.len - dot};
    r->is_nowhere = dot && value.len == 1;
  } else if (ghcli_state_is_word(name.at, name.len, "path")) {
    r->path = value.len > 0 && value.at[0] == '/' ? value : (Span){NULL, 0};
  } else if (ghcli_state_is_word(name.at, name.len, "secure")) {
    r->secure = 1;
  } else if (ghcli_state_is_word(name.at, name.len, "httponly")) {
    r->http_only = 1;
  } else if (ghcli_state_is_word(name.at, name.len, "samesite")) {
    r->same_site = ghcli_state_is_word(value.at, value.len, "none") ? GHCLI_SAME_SITE_NONE
        : ghcli_state_is_word(value.at, value.len, "strict") ? GHCLI_SAME_SITE_STRICT
        : ghcli_state_is_word(value.at, value.len, "lax")    ? GHCLI_SAME_SITE_LAX
                                                             : GHCLI_SAME_SITE_DEFAULT;
  }
}

// Section 5.6. 0 when all of it is to be ignored.
static int read_field(Read * r, Span rest, int64_t now_s, uint64_t max_age) {
  *r = (Read){.expires = ALWAYS};
  if (has_controls(rest)) {
    return 0;
  }
  Span pair;
  int more = cut(&rest, ';', &pair);
  Span name;
  if (!cut(&pair, '=', &name)) {
    pair = name;
    name.len = 0;
  }
  r->name = trim(name);
  r->value = trim(pair);
  while (more) {
    more = cut(&rest, ';', &pair);
    if (!cut(&pair, '=', &name)) {
      pair.len = 0;
    }
    pair = trim(pair);
    if (pair.len <= ATTRIBUTE_MAX) {
      read_attribute(r, trim(name), pair, now_s, max_age);
    }
  }
  return 1;
}

// ---- Storing ------------------------------------------------------------------------------

static int has_prefix(Span s, const char * prefix) {
  const size_t n = strlen(prefix);
  return s.len >= n && ghcli_state_is_word(s.at, n, prefix);
}

static const char for_tls[] = "__secure-";
static const char for_host[] = "__host-";
// These two are of the draft that comes after, draft-ietf-httpbis-layered-cookies, and are
// what browsers do.
static const char from_http[] = "__http-";
static const char for_host_from_http[] = "__host-http-";

// What a cookie has to be whoever set it (section 5.7, steps 2 to 4 and 19 to 22).
static int is_sound(Span name, Span value, Span path, int host_only, int secure,
    int http_only, GHCLI_SameSite same_site) {
  if (name.len + value.len == 0 || name.len + value.len > GHCLI_COOKIE_SIZE_MAX ||
      has_controls(name) || has_controls(value) ||
      (same_site == GHCLI_SAME_SITE_NONE && !secure) ||
      (has_prefix(name, for_tls) && !secure) ||
      (has_prefix(name, from_http) && (!secure || !http_only)) ||
      (has_prefix(name, for_host_from_http) && !http_only) ||
      (has_prefix(name, for_host) && (!secure || !host_only || path.len != 1))) {
    return 0;
  }
  // The name would be read into the value.
  return name.len > 0 ||
      (!has_prefix(value, for_tls) && !has_prefix(value, for_host) &&
          !has_prefix(value, from_http));
}

static Span default_path(const GHCLI_Url * u) {
  size_t n = u->path_len;
  while (n > 1 && u->path[n - 1] != '/') {
    n--;
  }
  return (Span){u->path, n > 1 ? n - 1 : 1};
}

// Section 5.7, step 16: a cookie that came in the clear would hide one that did not.
static int would_hide(const GHCLI_Cookies * jar, Span name, Span domain, Span path) {
  for (const Kept * k = jar->oldest; k != NULL; k = k->after) {
    const Span its = {k->home->text, k->home->name.len};
    if (k->secure && same((Span){name_of(k), k->name_len}, name) &&
        (is_below_or_same(its, domain) || is_below_or_same(domain, its)) &&
        path_matches(path, (Span){path_of(k), k->path_len})) {
      return 1;
    }
  }
  return 0;
}

GHCLI_Result ghcli_cookies_receive_at(GHCLI_Cookies * jar, const GHCLI_Url * u,
    const char * text, size_t len, const GHCLI_CookieUse * use, int64_t now_s) {
  static const GHCLI_CookieUse nothing;
  if (jar == NULL || u == NULL || (text == NULL && len > 0)) {
    return GHCLI_ERR_INVALID;
  }
  use = use == NULL ? &nothing : use;
  Read c;
  // The draft takes a dot alone for no `Domain`; browsers refuse it.
  if (!read_field(&c, (Span){text, len}, now_s, jar->config.max_age_s) || c.is_nowhere) {
    return GHCLI_ERR_REFUSED;
  }
  const Span host = {u->host, u->host_len};
  Span domain = c.domain;
  char lowered[256];
  if (domain.len > sizeof lowered) {
    return GHCLI_ERR_REFUSED; // Longer than any name.
  }
  for (size_t i = 0; i < domain.len; i++) {
    lowered[i] = lower(domain.at[i]);
  }
  domain.at = lowered;
  if (domain.len > 0) {
    // An address has nothing below it, and is not found below a name (url.c).
    if (!is_below_or_same(host, domain) ||
        (domain.len < host.len && u->host_kind != GHCLI_HOST_NAME)) {
      return GHCLI_ERR_REFUSED; // Section 5.7, step 10.
    }
    if (jar->config.suffixes != NULL &&
        ghcli_suffixes_is_public(jar->config.suffixes, domain.at, domain.len)) {
      if (domain.len < host.len) {
        return GHCLI_ERR_REFUSED; // Step 9.
      }
      domain.len = 0;
    }
  }
  // Without a list any name may be a public suffix. The cookie is kept for its host, but it
  // is not one that was set without a `Domain`, as `__Host-` promises.
  const int host_only = domain.len == 0;
  if (host_only || jar->config.suffixes == NULL) {
    domain = host;
  }
  const Span path = c.path.len > 0 ? c.path : default_path(u);
  const int secure_way = is_secure(jar, u);
  // `__Host-` has to say its path, which the draft leaves open for an empty one.
  if (!is_sound(c.name, c.value, path, host_only, c.secure, c.http_only, c.same_site) ||
      (has_prefix(c.name, for_host) && c.path.len == 0) || (c.secure && !secure_way) ||
      (use->script && c.http_only) ||
      (c.same_site != GHCLI_SAME_SITE_NONE && !is_same_site(jar, u, use) &&
          (use->script || !use->navigation))) {
    return GHCLI_ERR_REFUSED;
  }
  const int only_here = host_only || jar->config.suffixes == NULL;
  const int over = c.expires <= now_s;
  Kept * k = over ? NULL : make_one(jar, c.name, c.value, path);
  if (k == NULL && !over) {
    return GHCLI_ERR_OOM;
  }
  if (k != NULL) {
    k->expires = c.expires;
    k->same_site = c.same_site;
    k->host_only = (uint8_t)only_here;
    k->secure = (uint8_t)c.secure;
    k->http_only = (uint8_t)c.http_only;
  }

  GHCLI_Result r = GHCLI_OK;
  (void)GCU_MUTEX_LOCK(jar->lock);
  drop_expired(jar, now_s);
  Domain * d = domain_of(jar, domain.at, domain.len);
  Kept * old = find(d, c.name, path, only_here);
  if ((!c.secure && !secure_way && would_hide(jar, c.name, domain, path)) ||
      (old != NULL && use->script && old->http_only)) {
    r = GHCLI_ERR_REFUSED;
  } else if (!over && d == NULL && (d = want_domain(jar, domain)) == NULL) {
    r = GHCLI_ERR_OOM;
  } else {
    if (k != NULL) {
      k->made = old != NULL ? old->made : ++jar->turn;
      add(jar, d, k);
    }
    if (old != NULL) {
      drop(jar, old);
    }
    if (k != NULL) {
      drop_excess(jar, d);
      k = NULL;
    }
  }
  (void)GCU_MUTEX_UNLOCK(jar->lock);
  free_one(jar, k);
  return r;
}

GHCLI_Result ghcli_cookies_receive(GHCLI_Cookies * jar, const GHCLI_Url * url,
    const char * text, size_t len, const GHCLI_CookieUse * use) {
  return ghcli_cookies_receive_at(jar, url, text, len, use, ghcli_state_now());
}

// ---- Sending ------------------------------------------------------------------------------

typedef struct Asked {
  const GHCLI_Cookies * jar;
  Span path;
  int secure;
  int script;
  int all_sites; // `Strict` too
  int lax;
} Asked;

static int goes(const Asked * q, const Kept * k, int below) {
  return (!below || !k->host_only) && (q->secure || !k->secure) &&
      (!q->script || !k->http_only) &&
      (q->all_sites || k->same_site == GHCLI_SAME_SITE_NONE ||
          (q->lax && k->same_site != GHCLI_SAME_SITE_STRICT)) &&
      path_matches(q->path, (Span){path_of(k), k->path_len});
}

// Section 5.8.3, step 4.
static int by_path_and_age(const void * a, const void * b) {
  const Kept * x = *(Kept * const *)a;
  const Kept * y = *(Kept * const *)b;
  if (x->path_len != y->path_len) {
    return x->path_len > y->path_len ? -1 : 1;
  }
  return x->made < y->made ? -1 : x->made > y->made;
}

// Those that go, or only how many when @p out is NULL.
static size_t gather(const Asked * q, const GHCLI_Url * u, Kept ** out) {
  size_t n = 0;
  for (size_t at = 0; at < u->host_len;) {
    const Domain * d = domain_of(q->jar, u->host + at, u->host_len - at);
    for (Kept * k = d == NULL ? NULL : d->first; k != NULL; k = k->beside) {
      if (goes(q, k, at > 0)) {
        if (out != NULL) {
          out[n] = k;
        }
        n++;
      }
    }
    if (u->host_kind != GHCLI_HOST_NAME) {
      break;
    }
    while (at < u->host_len && u->host[at] != '.') {
      at++;
    }
    at++;
  }
  return n;
}

GHCLI_Result ghcli_cookies_say(GHCLI_Cookies * jar, const GHCLI_Url * u,
    const GHCLI_CookieUse * use, int64_t now_s, const GHCLI_Allocator * a,
    char ** out_value, size_t * out_len) {
  static const GHCLI_CookieUse nothing;
  use = use == NULL ? &nothing : use;
  Asked q = {.jar = jar,
      .path = {u->path, u->path_len},
      .secure = is_secure(jar, u),
      .script = use->script,
      .all_sites = is_same_site(jar, u, use),
      .lax = use->navigation && !use->script && is_safe(use->method)};
  *out_value = NULL;
  *out_len = 0;
  GHCLI_Result r = GHCLI_OK;
  (void)GCU_MUTEX_LOCK(jar->lock);
  drop_expired(jar, now_s);
  const size_t count = gather(&q, u, NULL);
  Kept ** list = count == 0 ? NULL : gcu_allocator_malloc(a, count * sizeof(Kept *));
  if (list != NULL) {
    (void)gather(&q, u, list);
    qsort(list, count, sizeof(Kept *), by_path_and_age);
    size_t len = 0;
    for (size_t i = 0; i < count; i++) {
      len += list[i]->name_len + list[i]->value_len + 3; // at most: "=" and "; "
    }
    char * all = gcu_allocator_malloc(a, len);
    if (all != NULL) {
      char * to = all;
      for (size_t i = 0; i < count; i++) {
        const Kept * k = list[i];
        if (i > 0) {
          *to++ = ';';
          *to++ = ' ';
        }
        if (k->name_len > 0) {
          memcpy(to, name_of(k), k->name_len);
          to += k->name_len;
          *to++ = '=';
        }
        memcpy(to, value_of(k), k->value_len);
        to += k->value_len;
        take_out(jar, list[i]);
        put_last(jar, list[i]);
      }
      *out_value = all;
      *out_len = (size_t)(to - all);
    }
    gcu_allocator_free(a, list);
  }
  if (count > 0 && *out_value == NULL) {
    r = GHCLI_ERR_OOM;
  }
  (void)GCU_MUTEX_UNLOCK(jar->lock);
  return r;
}

GHCLI_Result ghcli_cookies_write(GHCLI_Cookies * jar, const GHCLI_Url * url,
    const GHCLI_CookieUse * use, char * buffer, size_t size, size_t * out_len) {
  if (jar == NULL || url == NULL || (buffer == NULL && size > 0)) {
    return GHCLI_ERR_INVALID;
  }
  if (size > 0) {
    buffer[0] = '\0';
  }
  const GHCLI_Allocator * a = jar->config.allocator;
  char * value;
  size_t len;
  GHCLI_Result r = ghcli_cookies_say(jar, url, use, ghcli_state_now(), a, &value, &len);
  if (r != GHCLI_OK) {
    return r;
  }
  if (out_len != NULL) {
    *out_len = len;
  }
  if (len >= size) {
    r = GHCLI_ERR_LIMIT;
  } else if (len > 0) {
    memcpy(buffer, value, len);
    buffer[len] = '\0';
  }
  if (value != NULL) {
    (void)gsec_wipe(value, len);
    gcu_allocator_free(a, value);
  }
  return r;
}

// ---- Looking at all ------------------------------------------------------------------------

size_t ghcli_cookies_each(GHCLI_Cookies * jar,
    GHCLI_CookieFate (*judge)(void * user, const GHCLI_Cookie * cookie), void * user) {
  if (jar == NULL || judge == NULL) {
    return 0;
  }
  (void)GCU_MUTEX_LOCK(jar->lock);
  drop_expired(jar, ghcli_state_now());
  for (Kept *k = jar->oldest, *next; k != NULL; k = next) {
    next = k->after;
    const GHCLI_Cookie c = {.name = name_of(k),
        .value = value_of(k),
        .domain = k->home->text,
        .path = path_of(k),
        .host_only = k->host_only,
        .secure = k->secure,
        .http_only = k->http_only,
        .same_site = k->same_site,
        .session = k->expires == ALWAYS,
        .expires = k->expires == ALWAYS ? 0 : k->expires};
    if (judge(user, &c) == GHCLI_COOKIE_DROP) {
      drop(jar, k);
    }
  }
  const size_t left = jar->count;
  (void)GCU_MUTEX_UNLOCK(jar->lock);
  return left;
}

static GHCLI_CookieFate until_the_end(void * user, const GHCLI_Cookie * cookie) {
  (void)user;
  return cookie->session ? GHCLI_COOKIE_DROP : GHCLI_COOKIE_KEEP;
}

void ghcli_cookies_end_session(GHCLI_Cookies * jar) {
  (void)ghcli_cookies_each(jar, until_the_end, NULL);
}

// ---- Saving and loading -----------------------------------------------------------------------

// A line has the domain, whether it is the host's alone, the path, `Secure`, `HttpOnly`,
// `SameSite`, the end or 0, which cookie was made before which, the name and the value. The
// lines are in the order of use.
#define NUMBER_MAX ((uint64_t)1 << 53)

GHCLI_Result ghcli_cookies_save(
    GHCLI_Cookies * jar, int with_session, GHCLI_SaveFn save, void * user) {
  if (jar == NULL || save == NULL) {
    return GHCLI_ERR_INVALID;
  }
  GHCLI_StateText t = {.allocator = jar->config.allocator};
  ghcli_state_add(&t, TITLE, sizeof TITLE - 1);
  ghcli_state_add(&t, " 1\n", 3);
  (void)GCU_MUTEX_LOCK(jar->lock);
  drop_expired(jar, ghcli_state_now());
  for (const Kept * k = jar->oldest; k != NULL; k = k->after) {
    if (k->expires == ALWAYS && !with_session) {
      continue;
    }
    const uint64_t numbers[] = {k->secure, k->http_only, (uint64_t)k->same_site,
        k->expires == ALWAYS ? 0 : (uint64_t)k->expires, k->made};
    ghcli_state_add(&t, k->home->text, k->home->name.len);
    ghcli_state_add(&t, k->host_only ? "\t1\t" : "\t0\t", 3);
    ghcli_state_add_escaped(&t, path_of(k), k->path_len);
    for (size_t i = 0; i < sizeof numbers / sizeof *numbers; i++) {
      ghcli_state_add(&t, "\t", 1);
      ghcli_state_add_number(&t, numbers[i]);
    }
    ghcli_state_add(&t, "\t", 1);
    ghcli_state_add_escaped(&t, name_of(k), k->name_len);
    ghcli_state_add(&t, "\t", 1);
    ghcli_state_add_escaped(&t, value_of(k), k->value_len);
    ghcli_state_add(&t, "\n", 1);
  }
  (void)GCU_MUTEX_UNLOCK(jar->lock);
  return ghcli_state_save(&t, save, user);
}

// Make what a line says. A cookie that is not to be kept is no failure and gives NULL.
static GHCLI_Result read_line(const GHCLI_Cookies * jar, GHCLI_StateReader * r,
    int64_t now_s, Span * out_domain, Kept ** out) {
  *out = NULL;
  Span domain, raw[3];
  uint64_t host_only, secure, http_only, same_site, expires, made;
  if (!ghcli_state_part(r, &domain.at, &domain.len) ||
      !ghcli_state_is_host(domain.at, domain.len) ||
      !ghcli_state_number(r, 1, &host_only) ||
      !ghcli_state_part(r, &raw[2].at, &raw[2].len) ||
      !ghcli_state_number(r, 1, &secure) || !ghcli_state_number(r, 1, &http_only) ||
      !ghcli_state_number(r, GHCLI_SAME_SITE_STRICT, &same_site) ||
      !ghcli_state_number(r, NUMBER_MAX, &expires) ||
      !ghcli_state_number(r, NUMBER_MAX, &made) ||
      !ghcli_state_part(r, &raw[0].at, &raw[0].len) ||
      !ghcli_state_part(r, &raw[1].at, &raw[1].len) || r->at <= r->line_end) {
    return GHCLI_ERR_INVALID;
  }
  size_t lens[3];
  for (size_t i = 0; i < 3; i++) {
    lens[i] = ghcli_state_unescape(raw[i].at, raw[i].len, NULL);
    if (lens[i] == GHCLI_SUFFIXES_NONE) {
      return GHCLI_ERR_INVALID;
    }
  }
  // Made with what is as long, and then written over.
  Kept * k = make_one(jar, (Span){raw[0].at, lens[0]}, (Span){raw[1].at, lens[1]},
      (Span){raw[2].at, lens[2]});
  if (k == NULL) {
    return GHCLI_ERR_OOM;
  }
  char * at = k->text;
  Span parts[3];
  for (size_t i = 0; i < 3; i++) {
    (void)ghcli_state_unescape(raw[i].at, raw[i].len, at);
    parts[i] = (Span){at, lens[i]};
    at += lens[i] + 1;
  }
  if (parts[2].len == 0 || parts[2].at[0] != '/' || has_controls(parts[2]) ||
      !same(trim(parts[0]), parts[0]) || !same(trim(parts[1]), parts[1]) ||
      memchr(k->text, ';', lens[0] + 1 + lens[1]) != NULL ||
      memchr(k->text, '=', lens[0]) != NULL ||
      !is_sound(parts[0], parts[1], parts[2], (int)host_only, (int)secure,
          (int)http_only, (GHCLI_SameSite)same_site)) {
    free_one(jar, k);
    return GHCLI_ERR_INVALID;
  }
  const int64_t last = now_s + (int64_t)jar->config.max_age_s;
  k->expires = expires == 0 ? ALWAYS
      : (int64_t)expires > last ? last
                                : (int64_t)expires;
  k->made = made;
  k->host_only = (uint8_t)host_only;
  k->secure = (uint8_t)secure;
  k->http_only = (uint8_t)http_only;
  k->same_site = (GHCLI_SameSite)same_site;
  if (k->expires <= now_s ||
      (!host_only &&
          (jar->config.suffixes == NULL ||
              ghcli_suffixes_is_public(jar->config.suffixes, domain.at, domain.len)))) {
    free_one(jar, k); // Section 5.8.3: the list may have changed.
    k = NULL;
  }
  *out_domain = domain;
  *out = k;
  return GHCLI_OK;
}

static int by_age(const void * a, const void * b) {
  const Kept * x = *(Kept * const *)a;
  const Kept * y = *(Kept * const *)b;
  if (x->made != y->made) {
    return x->made < y->made ? -1 : 1;
  }
  return x->used < y->used ? -1 : x->used > y->used;
}

// Put cookies that were read after all that the jar has, in their own order. They get
// numbers of the jar's: added to one another at every loading, those of the text would grow
// past what a text can say. 0 without memory.
static int number(GHCLI_Cookies * jar, Kept * first, size_t count) {
  if (count == 0) {
    return 1;
  }
  const GHCLI_Allocator * a = jar->config.allocator;
  Kept ** list = gcu_allocator_malloc(a, count * sizeof(Kept *));
  if (list == NULL) {
    return 0;
  }
  size_t n = 0;
  for (Kept * k = first; k != NULL; k = k->after) {
    k->used = n;
    list[n++] = k;
  }
  qsort(list, n, sizeof(Kept *), by_age);
  for (size_t i = 0; i < n; i++) {
    list[i]->made = ++jar->turn;
  }
  gcu_allocator_free(a, list);
  return 1;
}

GHCLI_Result ghcli_cookies_load_at(GHCLI_Cookies * jar, const char * text, size_t len,
    size_t * out_line, int64_t now_s) {
  if (out_line != NULL) {
    *out_line = 0;
  }
  if (jar == NULL || (text == NULL && len > 0)) {
    return GHCLI_ERR_INVALID;
  }
  GHCLI_StateReader r;
  GHCLI_Result result = ghcli_state_open(&r, text, len, TITLE);
  Kept * first = NULL;
  Kept ** last = &first;
  (void)GCU_MUTEX_LOCK(jar->lock);
  drop_expired(jar, now_s);
  size_t count = 0;
  while (result == GHCLI_OK && ghcli_state_next(&r)) {
    Span domain;
    Kept * k;
    result = read_line(jar, &r, now_s, &domain, &k);
    if (k != NULL) {
      k->home = want_domain(jar, domain);
      if (k->home == NULL) {
        free_one(jar, k);
        result = GHCLI_ERR_OOM;
        break;
      }
      k->home->awaited++;
      *last = k;
      last = &k->after;
      count++;
    }
  }
  if (result == GHCLI_OK && !ghcli_state_is_whole(&r)) {
    result = GHCLI_ERR_INVALID;
  }
  if (result == GHCLI_ERR_INVALID && out_line != NULL) {
    *out_line = r.line;
  }
  if (result == GHCLI_OK && !number(jar, first, count)) {
    result = GHCLI_ERR_OOM;
  }
  for (Kept *k = first, *next; k != NULL; k = next) {
    next = k->after;
    Domain * d = k->home;
    if (result == GHCLI_OK &&
        find(d, (Span){name_of(k), k->name_len}, (Span){path_of(k), k->path_len},
            k->host_only) == NULL) {
      add(jar, d, k);
      drop_excess(jar, d);
    } else {
      free_one(jar, k);
    }
    d->awaited--;
    drop_if_empty(jar, d);
  }
  (void)GCU_MUTEX_UNLOCK(jar->lock);
  return result;
}

GHCLI_Result ghcli_cookies_load(
    GHCLI_Cookies * jar, const char * text, size_t len, size_t * out_line) {
  return ghcli_cookies_load_at(jar, text, len, out_line, ghcli_state_now());
}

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
 * A store of credentials (auth.h). Beside each is what servers said when they asked for
 * it, its *spaces* (RFC 9110 section 11.5): the realm, where it applies, and Digest's
 * nonce with its count. A space has a number that a request keeps, since the store may
 * change under it.
 */

#include <ghoti.io/http-client/macros.h>

#include "auth.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/cutil/base64.h>
#include <ghoti.io/cutil/mutex.h>
#include <ghoti.io/security/random.h>
#include <ghoti.io/security/secret.h>
#include <ghoti.io/unicode/norm.h>

#include <stdio.h>
#include <string.h>

/** Past these the oldest is forgotten, and its server asks again. */
#define SPACES_MAX 8u
/** Of a Digest's `domain`; past these the rest is asked for. */
#define PLACES_MAX 16u

typedef struct Space {
  struct Space * next; // the newest first
  uint64_t id;
  GHCLI_AuthScheme scheme;
  int utf8; // the server takes names in Unicode's composed form
  GHCLI_DigestTerms terms;
  uint32_t nc;
  char cnonce[33]; // of a session
  char * nonce;    // apart, since servers replace it
  const char * realm;
  const char * opaque; // or NULL
  // The paths it applies to, by how they begin.
  size_t place_count;
  const char * places[PLACES_MAX];
  char text[];
} Space;

typedef struct Entry {
  struct Entry * next;
  uint64_t id;
  GHCLI_Scheme scheme;
  uint16_t port;
  size_t size; // of all of it, to overwrite it
  const char * host;
  const char * realm; // or NULL
  const char * username; // or NULL
  const char * password;
  const char * composed_username; // the same in form C
  const char * composed_password;
  const char * token; // or NULL
  int ahead;
  int allow_old_digest;
  Space * spaces;
  char text[];
} Entry;

struct GHCLI_Credentials {
  const GHCLI_Allocator * allocator;
  GCU_Atomic_Int refs;
  GCU_MUTEX_T lock;
  Entry * entries;
  size_t count;
  uint64_t last_id;
};

const char * ghcli_auth_scheme_string(GHCLI_AuthScheme scheme) {
  static const char * const names[] = {"none", "basic", "bearer", "digest"};
  _Static_assert(sizeof names / sizeof *names == GHCLI_AUTH_SCHEMES, "a name each");
  return (unsigned)scheme < GHCLI_AUTH_SCHEMES ? names[scheme] : "unknown";
}

// ---- The store ------------------------------------------------------------------------------

static void free_text(const GHCLI_Allocator * a, char * text) {
  if (text != NULL) {
    (void)gsec_wipe(text, strlen(text));
    gcu_allocator_free(a, text);
  }
}

static void free_space(const GHCLI_Allocator * a, Space * s) {
  free_text(a, s->nonce);
  gcu_allocator_free(a, s);
}

static void free_entry(const GHCLI_Allocator * a, Entry * e) {
  while (e->spaces != NULL) {
    Space * s = e->spaces;
    e->spaces = s->next;
    free_space(a, s);
  }
  (void)gsec_wipe(e->text, e->size);
  gcu_allocator_free(a, e);
}

GHCLI_Result ghcli_credentials_create(
    const GHCLI_Allocator * allocator, GHCLI_Credentials ** out_store) {
  if (out_store == NULL) {
    return GHCLI_ERR_INVALID;
  }
  const GHCLI_Allocator * a = allocator ? allocator : ghcli_allocator_default();
  GHCLI_Credentials * s = gcu_allocator_calloc(a, 1, sizeof *s);
  if (s == NULL) {
    return GHCLI_ERR_OOM;
  }
  if (GCU_MUTEX_CREATE(s->lock) != 0) {
    gcu_allocator_free(a, s);
    return GHCLI_ERR_OOM;
  }
  s->allocator = a;
  gcu_atomic_int_init(&s->refs, 1);
  *out_store = s;
  return GHCLI_OK;
}

GHCLI_Credentials * ghcli_credentials_ref(GHCLI_Credentials * s) {
  if (s != NULL) {
    (void)gcu_atomic_int_fetch_add(&s->refs, 1);
  }
  return s;
}

void ghcli_credentials_release(GHCLI_Credentials * s) {
  if (s == NULL || gcu_atomic_int_fetch_sub(&s->refs, 1) != 1) {
    return;
  }
  (void)ghcli_credentials_remove(s, NULL, NULL);
  (void)GCU_MUTEX_DESTROY(s->lock);
  gcu_allocator_free(s->allocator, s);
}

static int is_at(const Entry * e, const GHCLI_Url * u) {
  return e->scheme == u->scheme && e->port == u->port && strcmp(e->host, u->host) == 0;
}

static int same_realm(const char * a, const char * b) {
  return a == NULL || b == NULL ? a == b : strcmp(a, b) == 0;
}

size_t ghcli_credentials_remove(
    GHCLI_Credentials * s, const GHCLI_Url * origin, const char * realm) {
  if (s == NULL) {
    return 0;
  }
  size_t count = 0;
  (void)GCU_MUTEX_LOCK(s->lock);
  for (Entry ** at = &s->entries; *at != NULL;) {
    Entry * e = *at;
    if (origin != NULL && (!is_at(e, origin) || !same_realm(e->realm, realm))) {
      at = &e->next;
      continue;
    }
    *at = e->next;
    free_entry(s->allocator, e);
    s->count--;
    count++;
  }
  (void)GCU_MUTEX_UNLOCK(s->lock);
  return count;
}

// No control character: RFC 7617 section 2, and RFC 7616 has no way to write one.
static int is_text(const char * text) {
  for (const char * p = text; *p != '\0'; p++) {
    if ((unsigned char)*p < 0x20 || *p == 0x7F) {
      return 0;
    }
  }
  // Ill-formed UTF-8 has no composed form, not even itself.
  size_t len = 0;
  const GUNI_Result r = guni_normalize_utf8(
      GUNI_NFC, text, strlen(text), GUNI_INVALID_REFUSE, NULL, NULL, 0, &len);
  return r == GUNI_OK || r == GUNI_ERR_LIMIT;
}

static int is_bearer(const char * token) {
  size_t i = 0;
  while ((token[i] >= '0' && token[i] <= '9') || (token[i] >= 'A' && token[i] <= 'Z') ||
      (token[i] >= 'a' && token[i] <= 'z') ||
      (token[i] != '\0' && strchr("-._~+/", token[i]) != NULL)) {
    i++;
  }
  const size_t n = strspn(token + i, "=");
  return i > 0 && token[i + n] == '\0';
}

// Text put one after the other; only counted while `base` is NULL.
typedef struct Text {
  char * base;
  size_t at;
} Text;

static const char * put(Text * t, const char * text, size_t len) {
  char * to = t->base ? t->base + t->at : NULL;
  if (to != NULL) {
    memcpy(to, text, len);
    to[len] = '\0';
  }
  t->at += len + 1;
  return to;
}

static const char * put_text(Text * t, const char * text) {
  return text == NULL ? NULL : put(t, text, strlen(text));
}

static const char * put_composed(Text * t, const char * text) {
  if (text == NULL) {
    return NULL;
  }
  size_t len = 0;
  if (t->base == NULL) {
    // What is certainly enough.
    (void)guni_normalize_utf8(
        GUNI_NFC, text, strlen(text), GUNI_INVALID_REFUSE, NULL, NULL, 0, &len);
    t->at += len + 1;
    return NULL;
  }
  char * to = t->base + t->at;
  size_t most = 0;
  (void)guni_normalize_utf8(
      GUNI_NFC, text, strlen(text), GUNI_INVALID_REFUSE, NULL, NULL, 0, &most);
  if (guni_normalize_utf8(GUNI_NFC, text, strlen(text), GUNI_INVALID_REFUSE, NULL, to,
          most, &len) != GUNI_OK) {
    return NULL;
  }
  to[len] = '\0';
  t->at += most + 1;
  return to;
}

static void fill(Entry * e, const GHCLI_Credential * c, Text * t) {
  e->host = put(t, c->origin->host, c->origin->host_len);
  e->realm = put_text(t, c->realm);
  e->username = put_text(t, c->username);
  e->password = c->username ? put_text(t, c->password) : NULL;
  e->composed_username = put_composed(t, c->username);
  e->composed_password = c->username ? put_composed(t, c->password) : NULL;
  e->token = put_text(t, c->token);
}

GHCLI_Result ghcli_credentials_add(GHCLI_Credentials * s, const GHCLI_Credential * c) {
  if (s == NULL || c == NULL || c->origin == NULL ||
      (c->username == NULL && c->token == NULL) ||
      (c->username != NULL &&
          (c->password == NULL || !is_text(c->username) || !is_text(c->password))) ||
      (c->token != NULL && !is_bearer(c->token))) {
    return GHCLI_ERR_INVALID;
  }
  Entry sized;
  Text t = {NULL, 0};
  fill(&sized, c, &t);
  Entry * e = gcu_allocator_calloc(s->allocator, 1, sizeof *e + t.at);
  if (e == NULL) {
    return GHCLI_ERR_OOM;
  }
  e->size = t.at;
  t = (Text){e->text, 0};
  fill(e, c, &t);
  if (e->username != NULL &&
      (e->composed_username == NULL || e->composed_password == NULL)) {
    free_entry(s->allocator, e);
    return GHCLI_ERR_INVALID; // more marks on one letter than any text has
  }
  e->scheme = c->origin->scheme;
  e->port = c->origin->port;
  e->ahead = c->ahead != 0;
  e->allow_old_digest = c->allow_old_digest != 0;
  GHCLI_Result result = GHCLI_OK;
  Entry * old = NULL;
  (void)GCU_MUTEX_LOCK(s->lock);
  Entry ** at = &s->entries;
  while (*at != NULL && (!is_at(*at, c->origin) || !same_realm((*at)->realm, e->realm))) {
    at = &(*at)->next;
  }
  if (*at == NULL && s->count == GHCLI_CREDENTIALS_MAX) {
    old = e;
    result = GHCLI_ERR_LIMIT;
  } else {
    old = *at;
    e->next = old ? old->next : NULL;
    e->id = ++s->last_id;
    *at = e;
    s->count += old ? 0 : 1;
  }
  (void)GCU_MUTEX_UNLOCK(s->lock);
  if (old != NULL) {
    free_entry(s->allocator, old);
  }
  return result;
}

// ---- Which one ------------------------------------------------------------------------------

typedef struct Found {
  Entry * entry; // NULL for nothing
  Space * space; // or NULL, when it is sent unasked
  GHCLI_AuthScheme scheme;
} Found;

// How much of the path of @p u is in the space's places; 0 when it is in none.
static size_t reach(const Space * s, const GHCLI_Url * u) {
  size_t best = 0;
  for (size_t i = 0; i < s->place_count; i++) {
    const size_t len = strlen(s->places[i]);
    if (len > best && len <= u->path_len && memcmp(s->places[i], u->path, len) == 0) {
      best = len;
    }
  }
  return best;
}

static int is_usable(const Space * s, const GHCLI_AuthAsk * ask) {
  return s->scheme != GHCLI_AUTH_DIGEST ||
      (s->nc != UINT32_MAX && (s->terms.auth || !s->terms.auth_int || !ask->streams));
}

// Basic cannot say a name with a colon (RFC 7617 section 2).
static int has_basic(const Entry * e) {
  return e->username != NULL && strchr(e->username, ':') == NULL;
}

// With the lock held.
static Found find(GHCLI_Credentials * s, const GHCLI_AuthAsk * ask, uint64_t space) {
  Found f = {NULL, NULL, GHCLI_AUTH_NONE};
  size_t best = 0;
  for (Entry * e = s->entries; e != NULL; e = e->next) {
    if (!is_at(e, ask->url)) {
      continue;
    }
    for (Space * p = e->spaces; p != NULL; p = p->next) {
      const size_t n = reach(p, ask->url);
      if (is_usable(p, ask) && (space != 0 ? p->id == space : n > best)) {
        best = n;
        f = (Found){e, p, p->scheme};
      }
    }
  }
  for (Entry * e = s->entries; e != NULL && f.entry == NULL && space == 0; e = e->next) {
    if (is_at(e, ask->url) && e->ahead && (e->token != NULL || has_basic(e))) {
      f = (Found){e, NULL, e->token ? GHCLI_AUTH_BEARER : GHCLI_AUTH_BASIC};
    }
  }
  return f;
}

int ghcli_credentials_would(
    GHCLI_Credentials * s, const GHCLI_AuthAsk * ask, uint64_t space) {
  if (s == NULL) {
    return 0;
  }
  (void)GCU_MUTEX_LOCK(s->lock);
  const Found f = find(s, ask, space);
  (void)GCU_MUTEX_UNLOCK(s->lock);
  return f.entry != NULL;
}

// ---- The answer ------------------------------------------------------------------------------

static void add(Text * t, const char * text, size_t len) {
  if (t->base != NULL) {
    memcpy(t->base + t->at, text, len);
  }
  t->at += len;
}

static void add_text(Text * t, const char * text) {
  add(t, text, strlen(text));
}

static void add_quoted(Text * t, const char * name, const char * text) {
  add_text(t, name);
  add_text(t, "=\"");
  for (; *text != '\0'; text++) {
    if (*text == '"' || *text == '\\') {
      add(t, "\\", 1);
    }
    add(t, text, 1);
  }
  add_text(t, "\", ");
}

// `ext-value` (RFC 8187 section 3.2).
static void add_encoded(Text * t, const char * text) {
  static const char digits[] = "0123456789ABCDEF";
  for (; *text != '\0'; text++) {
    const unsigned char c = (unsigned char)*text;
    if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
        strchr("!#$&+-.^_`|~", c) != NULL) {
      add(t, text, 1);
    } else {
      const char three[3] = {'%', digits[c >> 4], digits[c & 15]};
      add(t, three, 3);
    }
  }
}

static int is_ascii(const char * text) {
  while (*text != '\0' && (unsigned char)*text < 0x80) {
    text++;
  }
  return *text == '\0';
}

typedef struct DigestParts {
  const Space * space;
  const char * username;
  char hashed[GHCLI_DIGEST_HEX];
  char response[GHCLI_DIGEST_HEX];
  const GHCLI_AuthAsk * ask;
  const GHCLI_AuthAnswer * answer;
} DigestParts;

// Which are quoted is not a matter of taste (RFC 7616 section 3.4).
static void write_digest(Text * t, const DigestParts * p) {
  static const char * const names[] = {"MD5", "SHA-256", "SHA-512-256"};
  const Space * s = p->space;
  add_text(t, "Digest ");
  if (s->terms.userhash) {
    add_quoted(t, "username", p->hashed);
  } else if (is_ascii(p->username)) {
    add_quoted(t, "username", p->username);
  } else {
    add_text(t, "username*=UTF-8''");
    add_encoded(t, p->username);
    add_text(t, ", ");
  }
  add_quoted(t, "realm", s->realm);
  add_text(t, "uri=\"");
  add(t, p->ask->target, p->ask->target_len);
  add_text(t, "\", algorithm=");
  add_text(t, names[s->terms.hash]);
  add_text(t, s->terms.session ? "-sess, " : ", ");
  add_quoted(t, "nonce", s->nonce);
  if (p->answer->qop != GHCLI_DIGEST_NO_QOP) {
    char nc[16];
    (void)snprintf(nc, sizeof nc, "nc=%08x, ", (unsigned)p->answer->nc);
    add_text(t, nc);
    add_quoted(t, "cnonce", p->answer->cnonce);
    add_text(t, p->answer->qop == GHCLI_DIGEST_AUTH_INT ? "qop=auth-int, " : "qop=auth, ");
  }
  if (s->opaque != NULL) {
    add_quoted(t, "opaque", s->opaque);
  }
  if (s->terms.userhash) {
    add_text(t, "userhash=true, ");
  }
  add_text(t, "response=\"");
  add_text(t, p->response);
  add_text(t, "\"");
}

static int make_cnonce(char out[33]) {
  uint8_t raw[16];
  if (gsec_random_bytes(raw, sizeof raw, NULL) != GSEC_OK) {
    return 0;
  }
  ghcli_auth_hex(raw, sizeof raw, out);
  return 1;
}

static GHCLI_Result answer_digest(const Entry * e, Space * s, const GHCLI_AuthAsk * ask,
    const GHCLI_Allocator * allocator, GHCLI_AuthAnswer * a) {
  a->qop = s->terms.auth ? GHCLI_DIGEST_AUTH
      : s->terms.auth_int ? GHCLI_DIGEST_AUTH_INT
                          : GHCLI_DIGEST_NO_QOP;
  // A session's key has the first one in it.
  if (s->terms.session) {
    memcpy(a->cnonce, s->cnonce, sizeof a->cnonce);
  } else if (!make_cnonce(a->cnonce)) {
    return GHCLI_ERR_INTERNAL;
  }
  a->nc = ++s->nc;
  DigestParts p = {.space = s,
      .username = s->utf8 ? e->composed_username : e->username,
      .ask = ask,
      .answer = a};
  if (s->terms.userhash) {
    ghcli_digest_userhash(s->terms.hash, p.username, s->realm, p.hashed);
  }
  const GHCLI_DigestFacts f = {.hash = s->terms.hash,
      .session = s->terms.session,
      .qop = a->qop,
      .username = p.username,
      .realm = s->realm,
      .password = s->utf8 ? e->composed_password : e->password,
      .nonce = s->nonce,
      .cnonce = a->cnonce,
      .nc = a->nc,
      .method = ask->method,
      .method_len = ask->method_len,
      .target = ask->target,
      .target_len = ask->target_len,
      .body = ask->body,
      .body_len = ask->body_len};
  ghcli_digest_compute(&f, p.response, a->rspauth);
  Text t = {NULL, 0};
  write_digest(&t, &p);
  a->value = gcu_allocator_malloc(allocator, t.at);
  if (a->value == NULL) {
    return GHCLI_ERR_OOM;
  }
  a->len = t.at;
  t = (Text){a->value, 0};
  write_digest(&t, &p);
  return GHCLI_OK;
}

static GHCLI_Result answer_basic(const Entry * e, const Space * s,
    const GHCLI_Allocator * allocator, GHCLI_AuthAnswer * a) {
  const int composed = s != NULL && s->utf8;
  const char * name = composed ? e->composed_username : e->username;
  const char * password = composed ? e->composed_password : e->password;
  const size_t name_len = strlen(name);
  const size_t len = name_len + 1 + strlen(password);
  size_t coded = 0;
  if (!gcu_base64_encoded_size(len, GCU_BASE64_ENCODE_PADDING_ALWAYS, &coded)) {
    return GHCLI_ERR_OOM;
  }
  char * pair = gcu_allocator_malloc(allocator, len + 1);
  a->value = pair ? gcu_allocator_malloc(allocator, 6 + coded + 1) : NULL;
  if (a->value != NULL) {
    memcpy(pair, name, name_len);
    pair[name_len] = ':';
    memcpy(pair + name_len + 1, password, len - name_len);
    memcpy(a->value, "Basic ", 6);
    (void)gcu_base64_encode(pair, len, a->value + 6, coded + 1, GCU_BASE64_ALPHABET_STANDARD,
        GCU_BASE64_ENCODE_PADDING_ALWAYS, &coded);
    a->len = 6 + coded;
  }
  if (pair != NULL) {
    (void)gsec_wipe(pair, len);
    gcu_allocator_free(allocator, pair);
  }
  return a->value ? GHCLI_OK : GHCLI_ERR_OOM;
}

static GHCLI_Result answer_bearer(
    const Entry * e, const GHCLI_Allocator * allocator, GHCLI_AuthAnswer * a) {
  const size_t len = strlen(e->token);
  a->value = gcu_allocator_malloc(allocator, 7 + len);
  if (a->value == NULL) {
    return GHCLI_ERR_OOM;
  }
  memcpy(a->value, "Bearer ", 7);
  memcpy(a->value + 7, e->token, len);
  a->len = 7 + len;
  return GHCLI_OK;
}

void ghcli_auth_answer_clear(GHCLI_AuthAnswer * a) {
  if (a->value != NULL) {
    (void)gsec_wipe(a->value, a->len);
    gcu_allocator_free(a->allocator, a->value);
  }
  memset(a, 0, sizeof *a);
}

GHCLI_Result ghcli_credentials_answer(GHCLI_Credentials * s, const GHCLI_AuthAsk * ask,
    uint64_t space, const GHCLI_Allocator * allocator, GHCLI_AuthAnswer * out) {
  GHCLI_AuthAnswer a = {.allocator = allocator};
  GHCLI_Result result = GHCLI_OK;
  if (s != NULL) {
    (void)GCU_MUTEX_LOCK(s->lock);
    const Found f = find(s, ask, space);
    if (f.entry != NULL) {
      a.scheme = f.scheme;
      a.credential = f.entry->id;
      a.space = f.space ? f.space->id : 0;
      result = f.scheme == GHCLI_AUTH_DIGEST
          ? answer_digest(f.entry, f.space, ask, allocator, &a)
          : f.scheme == GHCLI_AUTH_BASIC ? answer_basic(f.entry, f.space, allocator, &a)
                                         : answer_bearer(f.entry, allocator, &a);
    }
    (void)GCU_MUTEX_UNLOCK(s->lock);
  }
  if (result != GHCLI_OK) {
    ghcli_auth_answer_clear(&a);
    return result;
  }
  *out = a;
  return GHCLI_OK;
}

// ---- The challenge ------------------------------------------------------------------------------

// Where it applies: for Basic and Bearer up to the last slash (RFC 7617 section 2.2), for
// Digest what `domain` says, or all of the origin (RFC 7616 section 3.3).
static GHCLI_Result put_places(Space * s, Text * t, const GHCLI_AuthAsk * ask,
    const char * domain, const GHCLI_Allocator * allocator) {
  s->place_count = 0;
  if (s->scheme != GHCLI_AUTH_DIGEST) {
    size_t len = ask->url->path_len;
    while (len > 1 && ask->url->path[len - 1] != '/') {
      len--;
    }
    s->places[s->place_count++] = put(t, ask->url->path, len);
    return GHCLI_OK;
  }
  if (domain == NULL || ask->proxy || domain[strspn(domain, " ")] == '\0') {
    s->places[s->place_count++] = put(t, "/", 1);
    return GHCLI_OK;
  }
  while (*domain != '\0' && s->place_count < PLACES_MAX) {
    domain += strspn(domain, " ");
    const size_t len = strcspn(domain, " ");
    GHCLI_Url * u = NULL;
    const GHCLI_Result r = len == 0
        ? GHCLI_ERR_INVALID
        : ghcli_url_resolve(
              ask->url, domain, len, GHCLI_REFERENCE_LOCATION, allocator, &u);
    if (r == GHCLI_ERR_OOM) {
      return r;
    }
    // What is on another origin is not ours to send there, and what cannot be read is
    // nowhere.
    if (r == GHCLI_OK) {
      if (ghcli_url_origin_equal(u, ask->url)) {
        s->places[s->place_count++] = put(t, u->path, u->path_len);
      }
      ghcli_url_free(u);
    }
    domain += len;
  }
  return GHCLI_OK;
}

static GHCLI_Result fill_space(Space * s, Text * t, const GHCLI_AuthAsk * ask,
    const GHCLI_Challenges * c, size_t index, const GHCLI_Allocator * allocator) {
  const char * realm = ghcli_challenge_param(c, index, "realm");
  s->realm = put_text(t, realm ? realm : "");
  s->opaque = put_text(t, ghcli_challenge_param(c, index, "opaque"));
  return put_places(
      s, t, ask, ghcli_challenge_param(c, index, "domain"), allocator);
}

static GHCLI_Result make_space(const GHCLI_AuthAsk * ask, const GHCLI_Challenges * c,
    size_t index, GHCLI_AuthScheme scheme, const GHCLI_Allocator * a, Space ** out) {
  Space sized = {.scheme = scheme};
  Text t = {NULL, 0};
  GHCLI_Result result = fill_space(&sized, &t, ask, c, index, a);
  Space * s =
      result == GHCLI_OK ? gcu_allocator_calloc(a, 1, sizeof *s + t.at) : NULL;
  if (s == NULL) {
    return GHCLI_ERR_OOM;
  }
  s->scheme = scheme;
  t = (Text){s->text, 0};
  result = fill_space(s, &t, ask, c, index, a);
  if (result != GHCLI_OK) {
    free_space(a, s);
    return result;
  }
  const char * charset = ghcli_challenge_param(c, index, "charset");
  s->utf8 = charset != NULL && ghcli_auth_is(charset, "UTF-8");
  if (scheme == GHCLI_AUTH_DIGEST) {
    (void)ghcli_digest_terms(c, index, &s->terms);
    const char * nonce = ghcli_challenge_param(c, index, "nonce");
    s->nonce = gcu_allocator_malloc(a, strlen(nonce) + 1);
    if (s->nonce == NULL || !make_cnonce(s->cnonce)) {
      const GHCLI_Result r = s->nonce ? GHCLI_ERR_INTERNAL : GHCLI_ERR_OOM;
      if (s->nonce != NULL) {
        s->nonce[0] = '\0';
      }
      free_space(a, s);
      return r;
    }
    memcpy(s->nonce, nonce, strlen(nonce) + 1);
  }
  *out = s;
  return GHCLI_OK;
}

// With the lock held: the credential for a realm, its own before the one for any.
static Entry * entry_for(
    GHCLI_Credentials * s, const GHCLI_Url * u, const char * realm) {
  Entry * any = NULL;
  for (Entry * e = s->entries; e != NULL; e = e->next) {
    if (is_at(e, u)) {
      if (e->realm != NULL && strcmp(e->realm, realm) == 0) {
        return e;
      }
      any = e->realm == NULL ? e : any;
    }
  }
  return any;
}

// How good an answer to a challenge would be; 0 for none.
static int rank(const Entry * e, const GHCLI_Challenges * c, size_t index,
    const GHCLI_AuthAsk * ask, const GHCLI_AuthAnswer * refused, int stale_only,
    GHCLI_AuthScheme * out_scheme) {
  const char * scheme = c->list[index].scheme;
  GHCLI_DigestTerms d;
  if (e->username != NULL && ghcli_digest_terms(c, index, &d)) {
    *out_scheme = GHCLI_AUTH_DIGEST;
    const int old = d.hash == GHCLI_DIGEST_MD5 || (!d.auth && !d.auth_int);
    if ((stale_only && !d.stale) || (old && !e->allow_old_digest) ||
        (!d.auth && d.auth_int && ask->streams)) {
      return 0;
    }
    return d.hash == GHCLI_DIGEST_SHA512_256          ? 6
        : d.hash == GHCLI_DIGEST_SHA256               ? 5
        : ask->url->scheme == GHCLI_SCHEME_HTTPS ? 1
                                                      : 3;
  }
  *out_scheme = strcmp(scheme, "bearer") == 0 ? GHCLI_AUTH_BEARER
      : strcmp(scheme, "basic") == 0          ? GHCLI_AUTH_BASIC
                                              : GHCLI_AUTH_NONE;
  if (stale_only || (refused->credential == e->id && refused->scheme == *out_scheme)) {
    return 0;
  }
  return *out_scheme == GHCLI_AUTH_BEARER && e->token != NULL ? 4
      : *out_scheme == GHCLI_AUTH_BASIC && has_basic(e)       ? 2
                                                              : 0;
}

static void keep_space(GHCLI_Credentials * s, Entry * e, Space * made) {
  // What the same realm said before is over. It keeps its number, for the requests that
  // are to answer it.
  size_t count = 0;
  for (Space ** at = &e->spaces; *at != NULL;) {
    Space * p = *at;
    const int same = made->id == 0 && p->scheme == made->scheme &&
        strcmp(p->realm, made->realm) == 0;
    if (same) {
      made->id = p->id;
    }
    if (same || ++count == SPACES_MAX) {
      *at = p->next;
      free_space(s->allocator, p);
    } else {
      at = &p->next;
    }
  }
  made->id = made->id ? made->id : ++s->last_id;
  made->next = e->spaces;
  e->spaces = made;
}

GHCLI_Result ghcli_credentials_choose(GHCLI_Credentials * s, const GHCLI_AuthAsk * ask,
    const GHCLI_Challenges * c, const GHCLI_AuthAnswer * refused, int stale_only,
    uint64_t * out_space) {
  *out_space = 0;
  if (s == NULL) {
    return GHCLI_OK;
  }
  (void)GCU_MUTEX_LOCK(s->lock);
  Entry * entry = NULL;
  GHCLI_AuthScheme scheme = GHCLI_AUTH_NONE;
  size_t index = 0;
  int best = 0;
  for (size_t i = 0; i < c->count; i++) {
    const char * realm = ghcli_challenge_param(c, i, "realm");
    Entry * e = entry_for(s, ask->url, realm ? realm : "");
    GHCLI_AuthScheme how = GHCLI_AUTH_NONE;
    const int n = e ? rank(e, c, i, ask, refused, stale_only, &how) : 0;
    if (n > best) {
      best = n;
      entry = e;
      scheme = how;
      index = i;
    }
  }
  GHCLI_Result result = GHCLI_OK;
  if (entry != NULL) {
    Space * made = NULL;
    result = make_space(ask, c, index, scheme, s->allocator, &made);
    if (result == GHCLI_OK) {
      keep_space(s, entry, made);
      *out_space = made->id;
    }
  }
  (void)GCU_MUTEX_UNLOCK(s->lock);
  return result;
}

// With the lock held.
static Space ** space_of(GHCLI_Credentials * s, uint64_t id) {
  for (Entry * e = s->entries; e != NULL && id != 0; e = e->next) {
    for (Space ** at = &e->spaces; *at != NULL; at = &(*at)->next) {
      if ((*at)->id == id) {
        return at;
      }
    }
  }
  return NULL;
}

void ghcli_credentials_refuse(GHCLI_Credentials * s, const GHCLI_AuthAnswer * answer) {
  if (s == NULL) {
    return;
  }
  (void)GCU_MUTEX_LOCK(s->lock);
  Space ** at = space_of(s, answer->space);
  if (at != NULL) {
    Space * p = *at;
    *at = p->next;
    free_space(s->allocator, p);
  }
  (void)GCU_MUTEX_UNLOCK(s->lock);
}

static int proves(const GHCLI_AuthAnswer * a, const GHCLI_Challenges * info) {
  const char * rspauth = ghcli_challenge_param(info, 0, "rspauth");
  if (rspauth == NULL || a->rspauth[0] == '\0') {
    return 1; // not said, or of content that is not here
  }
  if (a->qop != GHCLI_DIGEST_NO_QOP) {
    char nc[9];
    (void)snprintf(nc, sizeof nc, "%08x", (unsigned)a->nc);
    const char * its_nc = ghcli_challenge_param(info, 0, "nc");
    const char * its_cnonce = ghcli_challenge_param(info, 0, "cnonce");
    if (its_nc == NULL || !ghcli_auth_is(its_nc, nc) || its_cnonce == NULL ||
        strcmp(its_cnonce, a->cnonce) != 0) {
      return 0;
    }
  }
  const size_t len = strlen(a->rspauth);
  char lower[GHCLI_DIGEST_HEX];
  if (strlen(rspauth) != len) {
    return 0;
  }
  for (size_t i = 0; i < len; i++) {
    const char ch = rspauth[i];
    lower[i] = ch >= 'A' && ch <= 'F' ? (char)(ch - 'A' + 'a') : ch;
  }
  return gsec_equal(lower, a->rspauth, len) == GSEC_OK;
}

GHCLI_Result ghcli_credentials_learn(GHCLI_Credentials * s,
    const GHCLI_AuthAnswer * answer, const GHTTP_Headers * fields, const char * name) {
  if (s == NULL || answer->scheme != GHCLI_AUTH_DIGEST) {
    return GHCLI_OK;
  }
  GHCLI_Challenges info;
  GHCLI_Result result = ghcli_auth_info_read(fields, name, s->allocator, &info);
  if (result != GHCLI_OK || info.count == 0) {
    ghcli_challenges_free(&info);
    return result;
  }
  const char * next = ghcli_challenge_param(&info, 0, "nextnonce");
  if (!proves(answer, &info)) {
    result = GHCLI_ERR_CORRUPT;
  } else if (next != NULL) {
    char * nonce = gcu_allocator_malloc(s->allocator, strlen(next) + 1);
    if (nonce == NULL) {
      result = GHCLI_ERR_OOM;
    } else {
      memcpy(nonce, next, strlen(next) + 1);
      (void)GCU_MUTEX_LOCK(s->lock);
      Space ** at = space_of(s, answer->space);
      if (at != NULL && strcmp((*at)->nonce, nonce) != 0) {
        char * old = (*at)->nonce;
        (*at)->nonce = nonce;
        (*at)->nc = 0;
        nonce = old;
      }
      (void)GCU_MUTEX_UNLOCK(s->lock);
      free_text(s->allocator, nonce);
    }
  }
  ghcli_challenges_free(&info);
  return result;
}

// ---- One who asks ---------------------------------------------------------------------------------

GHCLI_Result ghcli_auth_say(GHCLI_AuthTalk * talk, GHCLI_Credentials * store,
    const GHCLI_AuthAsk * ask, const GHCLI_Allocator * allocator) {
  ghcli_auth_answer_clear(&talk->answer);
  return ghcli_credentials_answer(store, ask, talk->space, allocator, &talk->answer);
}

GHCLI_Result ghcli_auth_hear(GHCLI_AuthTalk * t, GHCLI_Credentials * store,
    const GHCLI_AuthAsk * ask, const GHCLI_Challenges * challenges) {
  GHCLI_Result result = GHCLI_OK;
  t->space = 0;
  // An answer is wrong when it was made for this one's challenge, unless its nonce has
  // only aged; what was sent unasked may have been for another.
  const int aged = t->answered && !t->renewed && t->answer.scheme == GHCLI_AUTH_DIGEST;
  if (!t->answered || aged) {
    result = ghcli_credentials_choose(
        store, ask, challenges, &t->answer, t->answered, &t->space);
    t->renewed = t->renewed || t->answered;
  }
  if (result == GHCLI_OK && t->space == 0) {
    ghcli_credentials_refuse(store, &t->answer);
  }
  return result;
}

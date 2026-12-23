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
 * What a request does with its client's cache (RFC 9111). The decisions are rules.c's and the
 * keeping the store's; here they meet the request.
 *
 * A request that may be answered from the cache asks the store when it arrives at a place,
 * before a connection is looked for. A stored response is told as one from a server is,
 * without a connection: the head, then the content piece by piece as it is consumed, then the
 * end. A response from a server is written to the store as it comes, coded as it is, and can
 * be found once it is whole.
 *
 * Nothing here is told to the application but through request.c.
 */

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/security/secret.h>
#include <ghoti.io/security/sha256.h>

#include <stdio.h>
#include <string.h>

#include "../cache/cache.h"
#include "../cache/object.h"
#include "../state/state.h"
#include "request_internal.h"

/** The most variants of one URL that are looked through. */
#define VARIANTS 8u
/** The most content asked of a store at once. */
#define PIECE 16384u

// Pseudo-fields among those of the request that are written: who it was, which `Vary` need
// not name.
#define PARTITION "x-ghcli-partition"
#define AUTHORIZATION "x-ghcli-authorization"

typedef enum Asking { ASKING_NOTHING = 0, ASKING_FIND, ASKING_READ } Asking;

struct GHCLI_Cached {
  GHCLI_Request * r;
  GHCLI_Cache * cache; // the client's, which outlives the request
  GHCLI_CacheKey key;
  GHTTP_Headers * sent; // the request's fields as a server would have them
  GHCLI_CacheSays asked;
  int64_t asked_at; // when it was sent to the server
  size_t fields;    // of the request, without the conditions

  GHCLI_CacheAsk ask;
  Asking asking;

  // The stored response that is the one for the request.
  int have;
  uint64_t id;
  uint64_t content_len;
  GHCLI_CacheRecord old;
  GHCLI_CacheSays says;
  GHCLI_CacheLife life;
  int validating;

  // Telling it.
  int replaying;
  int head_told;
  int ending; // the content was all given
  int stepping;
  int more;
  uint64_t at;
  size_t unread;

  // Writing what the server sends.
  GHCLI_CacheWrite * write;
  GHCLI_CacheRecord new_one;
};

static const GHCLI_CacheStore * store_of(const GHCLI_Cached * c) {
  return ghcli_cache_store(c->cache);
}

static int64_t now_s(void) {
  return ghcli_state_now();
}

// ---- The request's fields ----------------------------------------------------------------

static int is_method(const GHCLI_Request * r, const char * method) {
  return r->ask.method_len == strlen(method) &&
      memcmp(r->ask.method, method, r->ask.method_len) == 0;
}

static const GHCLI_EngineField * field_named(const GHCLI_Request * r, const char * name) {
  for (size_t i = 0; i < r->ask.field_count; i++) {
    const GHCLI_EngineField * f = &r->ask.fields[i];
    if (ghcli_state_is_word(f->name, f->name_len, name)) {
      return f;
    }
  }
  return NULL;
}

// Add a field given with lengths. 0 without memory.
static int add_field(const GHCLI_Allocator * a, GHTTP_Headers * to, const char * name,
    size_t name_len, const char * value, size_t value_len) {
  char * text = gcu_allocator_malloc(a, name_len + value_len + 2);
  if (text == NULL) {
    return 0;
  }
  memcpy(text, name, name_len);
  text[name_len] = '\0';
  if (value_len > 0) {
    memcpy(text + name_len + 1, value, value_len);
  }
  text[name_len + 1 + value_len] = '\0';
  const GHTTP_Result added = ghttp_headers_add(to, text, text + name_len + 1);
  gcu_allocator_free(a, text);
  return added != GHTTP_ERR_OOM;
}

static int add_text(
    const GHCLI_Allocator * a, GHTTP_Headers * to, const char * name, const char * value) {
  return add_field(a, to, name, strlen(name), value, strlen(value));
}

// The fields of the request as a server would have them, which `Vary` speaks of.
static int collect(GHCLI_Cached * c) {
  GHCLI_Request * r = c->r;
  const GHCLI_Client * client = r->client;
  const GHCLI_Allocator * a = client->alloc;
  if (ghttp_headers_create(a, &c->sent) != GHTTP_OK ||
      !add_field(a, c->sent, "host", 4, r->ask.authority, r->ask.authority_len)) {
    return 0;
  }
  const GHCLI_EngineField * authorization = NULL;
  for (size_t i = 0; i < r->ask.field_count; i++) {
    const GHCLI_EngineField * f = &r->ask.fields[i];
    if (ghcli_state_is_word(f->name, f->name_len, "authorization")) {
      authorization = f;
    }
    if (!add_field(a, c->sent, f->name, f->name_len, f->value, f->value_len)) {
      return 0;
    }
  }
  if (client->cookies != NULL && field_named(r, "cookie") == NULL) {
    const GHCLI_CookieUse use = {
        .site = r->site, .navigation = r->navigation, .method = r->ask.method};
    char * value = NULL;
    size_t len = 0;
    if (ghcli_cookies_say(client->cookies, r->url, &use, now_s(), a, &value, &len) !=
        GHCLI_OK) {
      return 0;
    }
    if (value != NULL) {
      const int added = add_field(a, c->sent, "cookie", 6, value, len);
      (void)gsec_wipe(value, len);
      gcu_allocator_free(a, value);
      if (!added) {
        return 0;
      }
    }
  }
  if (client->cache_partition != 0) {
    char number[24];
    (void)snprintf(
        number, sizeof number, "%llu", (unsigned long long)client->cache_partition);
    if (!add_text(a, c->sent, PARTITION, number)) {
      return 0;
    }
  }
  if (authorization != NULL) {
    uint8_t digest[32];
    (void)gsec_sha256(authorization->value, authorization->value_len, digest);
    char hex[65];
    for (size_t i = 0; i < sizeof digest; i++) {
      (void)snprintf(hex + 2 * i, 3, "%02x", digest[i]);
    }
    return add_text(a, c->sent, AUTHORIZATION, hex);
  }
  return 1;
}

static const char * value_of(const GHTTP_Headers * fields, const char * name) {
  GHTTP_Field f;
  const size_t at = ghttp_headers_find(fields, name, 0);
  return at != GHTTP_HEADERS_NPOS && ghttp_headers_at(fields, at, &f) == GHTTP_OK
      ? f.value
      : NULL;
}

static int is_same(const GHTTP_Headers * then, const GHTTP_Headers * now,
    const char * name) {
  const char * a = value_of(then, name);
  const char * b = value_of(now, name);
  return a == NULL || b == NULL ? a == b : strcmp(a, b) == 0;
}

// What is written of the request: who it was, and what `Vary` names.
static GHCLI_Result keep_asked(const GHCLI_Cached * c, const GHTTP_Headers * response,
    GHTTP_Headers ** out) {
  const GHCLI_Allocator * a = c->r->client->alloc;
  if (ghttp_headers_create(a, out) != GHTTP_OK) {
    return GHCLI_ERR_OOM;
  }
  GHTTP_Field f;
  for (size_t i = 0; ghttp_headers_at(c->sent, i, &f) == GHTTP_OK; i++) {
    int wanted = ghcli_state_is_word(f.name, f.name_len, PARTITION) ||
        ghcli_state_is_word(f.name, f.name_len, AUTHORIZATION);
    wanted = wanted || ghcli_cache_names(response, f.name, f.name_len);
    if (wanted && !add_field(a, *out, f.name, f.name_len, f.value, f.value_len)) {
      return GHCLI_ERR_OOM;
    }
  }
  return GHCLI_OK;
}

// ---- Coming and going ----------------------------------------------------------------------

static void forget_stored(GHCLI_Cached * c) {
  ghcli_cache_record_clear(&c->old);
  c->have = 0;
}

static void stop_writing(GHCLI_Cached * c) {
  if (c->write != NULL) {
    store_of(c)->drop(store_of(c)->user, c->write);
    c->write = NULL;
  }
  ghcli_cache_record_clear(&c->new_one);
}

void ghcli_cached_leave(GHCLI_Request * r) {
  GHCLI_Cached * c = r->cached;
  if (c == NULL) {
    return;
  }
  r->cached = NULL;
  const int asked = c->asking != ASKING_NOTHING;
  if (asked) {
    store_of(c)->take_back(store_of(c)->user, &c->ask);
    c->asking = ASKING_NOTHING;
  }
  // The conditions are about this place's stored response.
  if (c->validating) {
    r->ask.field_count = c->fields;
  }
  stop_writing(c);
  forget_stored(c);
  ghttp_headers_destroy(c->sent);
  gcu_allocator_free(r->client->alloc, c);
  if (asked) {
    ghcli_request_let_go(r); // the question's, and never the last: a way in has one
  }
}

int ghcli_cached_replaying(const GHCLI_Request * r) {
  return r->cached != NULL && r->cached->replaying;
}

// ---- Telling a stored response ---------------------------------------------------------------

// Its fields, with how old it is (section 4).
static GHTTP_Headers * with_age(const GHCLI_Cached * c, uint64_t age) {
  const GHCLI_Allocator * a = c->r->client->alloc;
  GHTTP_Headers * fields = NULL;
  if (ghttp_headers_create(a, &fields) != GHTTP_OK) {
    return NULL;
  }
  char number[24];
  (void)snprintf(number, sizeof number, "%llu", (unsigned long long)age);
  GHTTP_Field f;
  for (size_t i = 0; ghttp_headers_at(c->old.fields, i, &f) == GHTTP_OK; i++) {
    if (ghcli_state_is_word(f.name, f.name_len, "age")) {
      continue;
    }
    if (!add_field(a, fields, f.name, f.name_len, f.value, f.value_len)) {
      ghttp_headers_destroy(fields);
      return NULL;
    }
  }
  if (!add_text(a, fields, "Age", number)) {
    ghttp_headers_destroy(fields);
    return NULL;
  }
  return fields;
}

// A response made here: what `only-if-cached` gets when there is nothing (section 5.2.1.7).
static void answer_504(GHCLI_Request * r) {
  GHTTP_Headers * fields = NULL;
  if (ghttp_headers_create(r->client->alloc, &fields) != GHTTP_OK) {
    ghcli_request_fail(r, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
    return;
  }
  const GHCLI_EngineHead head = {.major = 1,
      .minor = 1,
      .status = 504,
      .reason = "",
      .fields = fields};
  r->outcome = GHCLI_CACHE_UNAVAILABLE;
  ghcli_request_tell_head(r, &head);
  ghttp_headers_destroy(fields);
  ghcli_request_stored_end(r);
}

// The head of the stored response. 0 when there is nothing more to do with it.
static int tell_stored_head(GHCLI_Request * r) {
  GHCLI_Cached * c = r->cached;
  GHTTP_Headers * fields = with_age(c, r->age);
  if (fields == NULL) {
    ghcli_request_fail(r, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
    return 0;
  }
  const int http2 = c->old.protocol == GHCLI_PROTOCOL_HTTP2;
  const GHCLI_EngineHead head = {.major = http2 ? 2 : 1,
      .minor = http2 ? 0 : 1,
      .status = c->old.status,
      .reason = "",
      .fields = fields};
  c->head_told = 1;
  const int away = ghcli_request_redirects(r, &head); // which may leave this place
  if (!away) {
    ghcli_request_tell_head(r, &head);
  }
  ghttp_headers_destroy(fields);
  return !away && r->cached == c && !r->ended;
}

static int has_content(const GHCLI_Cached * c) {
  return c->content_len > 0 && !is_method(c->r, "HEAD");
}

static void got(GHCLI_CacheAsk * ask, const uint8_t * data, size_t len);

void ghcli_cached_step(GHCLI_Request * r) {
  GHCLI_Cached * c = r->cached;
  if (c == NULL || !c->replaying || r->ended || c->ending) {
    return;
  }
  if (c->stepping) {
    c->more = 1;
    return;
  }
  const size_t most = (size_t)r->client->limits.max_stream_buffered_bytes;
  c->stepping = 1;
  do {
    c->more = 0;
    if (c->asking != ASKING_NOTHING) {
      break;
    }
    if (has_content(c) && c->at < c->content_len) {
      if (c->unread >= most) {
        break; // The application has enough.
      }
      size_t want = most - c->unread < PIECE ? most - c->unread : PIECE;
      if (want > c->content_len - c->at) {
        want = (size_t)(c->content_len - c->at);
      }
      c->asking = ASKING_READ;
      c->ask.got = got;
      ghcli_request_hold(r);
      store_of(c)->read(store_of(c)->user, c->id, c->at, want, &c->ask);
    } else {
      if (!c->head_told && !tell_stored_head(r)) {
        break;
      }
      c->ending = 1;
      ghcli_request_stored_end(r);
    }
  } while (r->cached == c && c->more && !r->ended && !c->ending);
  if (r->cached == c) {
    c->stepping = 0;
  }
}

// The stored response is what the request gets.
static void replay(GHCLI_Request * r, GHCLI_CacheOutcome outcome) {
  GHCLI_Cached * c = r->cached;
  stop_writing(c);
  c->replaying = 1;
  c->head_told = 0;
  c->at = 0;
  c->unread = 0;
  r->outcome = outcome;
  r->age = (uint64_t)ghcli_cache_age(&c->life, now_s());
}

static void got(GHCLI_CacheAsk * ask, const uint8_t * data, size_t len) {
  GHCLI_Cached * c = ask->user;
  GHCLI_Request * r = c->r;
  ghcli_request_enter(r);
  c->asking = ASKING_NOTHING;
  if (r->ended) {
    // Nothing.
  } else if (data == NULL || len == 0 || len > c->content_len - c->at) {
    // It went while it was read. Before the head was told the server can still be asked.
    if (!c->head_told) {
      c->replaying = 0;
      r->outcome = GHCLI_CACHE_MISS;
      r->age = 0;
      forget_stored(c);
      ghcli_request_attempt(r);
    } else {
      ghcli_request_fail(r, GHCLI_ERR_IO, GHCLI_CAUSE_CUT, NULL);
    }
  } else if (c->head_told || tell_stored_head(r)) {
    c->at += len;
    c->unread += len;
    ghcli_request_tell_content(r, data, len);
    if (r->cached == c) {
      ghcli_cached_step(r);
    }
  }
  ghcli_request_let_go(r);
  ghcli_request_leave(r);
}

int ghcli_cached_consume(GHCLI_Request * r, size_t len) {
  GHCLI_Cached * c = r->cached;
  if (len > c->unread) {
    return 0;
  }
  c->unread -= len;
  // Who calls from outside steps after; a step under way goes on by itself.
  c->more = 1;
  return 1;
}

// ---- Asking the server about a stored response --------------------------------------------------

static void add_condition(GHCLI_Request * r, const char * name, size_t name_len,
    const char * value, size_t value_len) {
  // fill() left room for them.
  GHCLI_EngineField * fields = (GHCLI_EngineField *)(uintptr_t)r->ask.fields;
  fields[r->ask.field_count++] =
      (GHCLI_EngineField){name, name_len, value, value_len, 0};
}

// Section 4.3.1. The values are the stored record's, which stays for as long.
static void add_conditions(GHCLI_Request * r) {
  GHCLI_Cached * c = r->cached;
  GHTTP_Field f;
  size_t at = ghttp_headers_find(c->old.fields, "etag", 0);
  if (at != GHTTP_HEADERS_NPOS && ghttp_headers_at(c->old.fields, at, &f) == GHTTP_OK) {
    add_condition(r, "If-None-Match", 13, f.value, f.value_len);
  }
  at = ghttp_headers_find(c->old.fields, "last-modified", 0);
  if (at != GHTTP_HEADERS_NPOS && ghttp_headers_at(c->old.fields, at, &f) == GHTTP_OK) {
    add_condition(r, "If-Modified-Since", 17, f.value, f.value_len);
  }
  c->validating = 1;
}

static void check_content(void * user, GHCLI_Request * request, const uint8_t * data,
    size_t len) {
  (void)user;
  (void)data;
  (void)ghcli_request_consume(request, len);
}

// Take it from the client's list of those that are under way.
static void unlist(GHCLI_Client * client, GHCLI_Request * check) {
  (void)GCU_MUTEX_LOCK(client->lock);
  GHCLI_Request ** at = &client->checks;
  while (*at != NULL && *at != check) {
    at = &(*at)->next_check;
  }
  if (*at == check) {
    *at = check->next_check;
  }
  (void)GCU_MUTEX_UNLOCK(client->lock);
}

void ghcli_cached_cancel_checks(GHCLI_Client * client) {
  // One that is in the list is there while the lock is held: it leaves it before it goes.
  (void)GCU_MUTEX_LOCK(client->lock);
  for (GHCLI_Request * r = client->checks; r != NULL; r = r->next_check) {
    (void)ghcli_request_cancel(r);
  }
  (void)GCU_MUTEX_UNLOCK(client->lock);
}

static void check_end(void * user, GHCLI_Request * request, const GHCLI_End * end) {
  (void)user;
  (void)end;
  unlist(request->client, request);
  ghcli_request_release(request);
}

// RFC 5861 section 3: the stored response is used, and the server asked meanwhile, by a
// request that nobody hears. What goes wrong with it is found again by the next one.
static void start_check(GHCLI_Request * r) {
  const GHCLI_Cached * c = r->cached;
  GHCLI_Field * fields = NULL;
  if (c->fields > 0) {
    fields = gcu_allocator_calloc(r->client->alloc, c->fields, sizeof *fields);
    if (fields == NULL) {
      return;
    }
    memcpy(fields, r->ask.fields, c->fields * sizeof *fields);
  }
  const GHCLI_RequestOptions options = {.url = r->url,
      .fields = fields,
      .field_count = c->fields,
      .protocol = r->protocol,
      .as_sent = 1,
      .site = r->site,
      .navigation = r->navigation,
      .address_rule = r->ruled ? &r->rule : NULL,
      .handler = {.on_content = check_content, .on_end = check_end}};
  GHCLI_Request * check = NULL;
  if (ghcli_request_create(r->client, &options, &check) == GHCLI_OK) {
    check->check_only = 1;
    GHCLI_Client * const client = r->client;
    (void)GCU_MUTEX_LOCK(client->lock);
    check->next_check = client->checks;
    client->checks = check;
    (void)GCU_MUTEX_UNLOCK(client->lock);
    if (ghcli_request_start(check, r->loop) != GHCLI_OK) {
      unlist(client, check);
      ghcli_request_release(check);
    }
  }
  gcu_allocator_free(r->client->alloc, fields);
}

// ---- Asking the store ------------------------------------------------------------------------

// Take the newest of @p entries that is for this request.
static GHCLI_Result choose(
    GHCLI_Cached * c, const GHCLI_CacheEntry * entries, size_t count) {
  const GHCLI_Allocator * a = c->r->client->alloc;
  for (size_t i = 0; i < count && i < VARIANTS; i++) {
    GHCLI_CacheRecord record;
    const GHCLI_Result read = ghcli_cache_record_read(
        a, entries[i].about, entries[i].about_len, &record);
    if (read == GHCLI_ERR_OOM) {
      return read;
    }
    if (read != GHCLI_OK) {
      continue;
    }
    if (is_same(record.asked, c->sent, PARTITION) &&
        is_same(record.asked, c->sent, AUTHORIZATION) &&
        ghcli_cache_matches(record.fields, record.asked, c->sent)) {
      c->old = record;
      c->have = 1;
      c->id = entries[i].id;
      c->content_len = entries[i].content_len;
      ghcli_cache_says(c->old.fields, &c->says);
      ghcli_cache_life(c->old.status, c->old.fields, &c->says, c->old.asked_at,
          c->old.got_at, &c->life);
      return GHCLI_OK;
    }
    ghcli_cache_record_clear(&record);
  }
  return GHCLI_OK;
}

static void found(
    GHCLI_CacheAsk * ask, const GHCLI_CacheEntry * entries, size_t count) {
  GHCLI_Cached * c = ask->user;
  GHCLI_Request * r = c->r;
  ghcli_request_enter(r);
  c->asking = ASKING_NOTHING;
  if (r->ended) {
    // Nothing.
  } else if (choose(c, entries, count) != GHCLI_OK) {
    ghcli_request_fail(r, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
  } else {
    const int only = (c->asked.has & GHCLI_CACHE_ONLY_IF_CACHED) != 0;
    GHCLI_CacheUse use = GHCLI_CACHE_USE_CHECK;
    if (c->have && !r->check_only) {
      use = ghcli_cache_use(&c->asked, &c->says, &c->life, now_s());
    }
    if (use != GHCLI_CACHE_USE_CHECK) {
      if (use == GHCLI_CACHE_USE_BEHIND) {
        start_check(r);
      }
      replay(r, use == GHCLI_CACHE_USE_FRESH ? GHCLI_CACHE_HIT : GHCLI_CACHE_STALE);
      ghcli_cached_step(r);
    } else if (only) {
      forget_stored(c);
      answer_504(r);
    } else {
      r->outcome = GHCLI_CACHE_MISS;
      if (c->have && ghcli_cache_can_check(c->old.fields)) {
        add_conditions(r);
      }
      c->asked_at = now_s();
      ghcli_request_attempt(r);
    }
  }
  ghcli_request_let_go(r);
  ghcli_request_leave(r);
}

int ghcli_cached_start(GHCLI_Request * r) {
  GHCLI_Client * client = r->client;
  ghcli_cached_leave(r);
  // Content, a tunnel, credentials of its own, and conditions or a range of the caller's
  // are what the cache stands aside for.
  if (client->cache == NULL || r->tunnel != NULL ||
      (!is_method(r, "GET") && !is_method(r, "HEAD")) ||
      r->ask.content != GHCLI_ENGINE_CONTENT_NONE || r->given != NULL ||
      r->credentials != client->credentials || field_named(r, "if-match") ||
      field_named(r, "if-none-match") || field_named(r, "if-modified-since") ||
      field_named(r, "if-unmodified-since") || field_named(r, "if-range") ||
      field_named(r, "range")) {
    return 0;
  }
  GHCLI_Cached * c = gcu_allocator_calloc(client->alloc, 1, sizeof *c);
  if (c == NULL) {
    ghcli_request_fail(r, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
    return 1;
  }
  r->cached = c;
  c->r = r;
  c->cache = client->cache;
  c->fields = r->ask.field_count;
  c->asked_at = now_s();
  c->ask.loop = r->loop;
  c->ask.user = c;
  c->ask.found = found;
  if (!collect(c)) {
    ghcli_request_fail(r, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
    return 1;
  }
  ghcli_cache_asks(c->sent, &c->asked);
  ghcli_cache_key(r->ask.scheme, r->ask.authority, r->ask.authority_len, r->ask.target,
      r->ask.target_len, &c->key);
  c->asking = ASKING_FIND;
  ghcli_request_hold(r);
  store_of(c)->find(
      store_of(c)->user, c->key.data, sizeof c->key.data, VARIANTS, &c->ask);
  return 1;
}

// ---- What a server says ------------------------------------------------------------------

// Forget what is kept for the URL, and for what the response names on the same origin
// (section 4.4).
static void invalidate(GHCLI_Request * r, const GHCLI_EngineHead * head) {
  const GHCLI_Cache * cache = r->client->cache;
  const GHCLI_CacheStore * store = ghcli_cache_store(cache);
  GHCLI_CacheKey key;
  ghcli_cache_key(r->ask.scheme, r->ask.authority, r->ask.authority_len, r->ask.target,
      r->ask.target_len, &key);
  store->remove(store->user, key.data, sizeof key.data);
  static const char * const names[] = {"location", "content-location"};
  for (size_t i = 0; i < 2; i++) {
    GHTTP_Field f;
    const size_t at = ghttp_headers_find(head->fields, names[i], 0);
    if (at == GHTTP_HEADERS_NPOS ||
        ghttp_headers_at(head->fields, at, &f) != GHTTP_OK) {
      continue;
    }
    GHCLI_Url * url = NULL;
    if (ghcli_url_resolve(r->url, f.value, f.value_len, GHCLI_REFERENCE_STRICT,
            r->client->alloc, &url) != GHCLI_OK) {
      continue;
    }
    size_t host = 0;
    (void)ghcli_url_write_host(url, NULL, 0, &host);
    const size_t query = url->query == NULL ? 0 : 1 + url->query_len;
    char * text = ghcli_url_origin_equal(url, r->url)
        ? gcu_allocator_malloc(r->client->alloc, host + 1 + url->path_len + query)
        : NULL;
    if (text != NULL) {
      (void)ghcli_url_write_host(url, text, host + 1, NULL);
      char * target = text + host + 1;
      memcpy(target, url->path, url->path_len);
      if (query > 0) {
        target[url->path_len] = '?';
        memcpy(target + url->path_len + 1, url->query, url->query_len);
      }
      ghcli_cache_key(
          r->ask.scheme, text, host, target, url->path_len + query, &key);
      store->remove(store->user, key.data, sizeof key.data);
      gcu_allocator_free(r->client->alloc, text);
    }
    ghcli_url_free(url);
  }
}

// Write the fields, and the rest, of a response. 0 when it is not to be had.
static int write_about(
    GHCLI_Cached * c, const GHCLI_CacheRecord * record, uint8_t ** out, size_t * len) {
  return ghcli_cache_record_write(c->r->client->alloc, record, out, len) == GHCLI_OK;
}

// A newer response confirms the stored one (sections 4.3.4 and 4.3.5): its fields go to it.
// 0 without memory.
static int freshen(GHCLI_Cached * c, const GHCLI_EngineHead * head) {
  const GHCLI_Allocator * a = c->r->client->alloc;
  GHTTP_Headers * fields = NULL;
  if (ghcli_cache_freshen(a, c->old.fields, head->fields, &fields) != GHCLI_OK) {
    return 0;
  }
  ghttp_headers_destroy(c->old.fields);
  c->old.fields = fields;
  c->old.asked_at = c->asked_at;
  c->old.got_at = now_s();
  ghcli_cache_says(c->old.fields, &c->says);
  ghcli_cache_life(c->old.status, c->old.fields, &c->says, c->old.asked_at,
      c->old.got_at, &c->life);
  uint8_t * about = NULL;
  size_t len = 0;
  if (write_about(c, &c->old, &about, &len)) {
    store_of(c)->update(store_of(c)->user, c->id, about, len);
    gcu_allocator_free(a, about);
  }
  return 1;
}

static void start_writing(GHCLI_Request * r, const GHCLI_EngineHead * head) {
  GHCLI_Cached * c = r->cached;
  GHCLI_CacheSays says;
  GHCLI_CacheLife life;
  const int64_t got_at = now_s();
  ghcli_cache_says(head->fields, &says);
  ghcli_cache_life(head->status, head->fields, &says, c->asked_at, got_at, &life);
  if (!ghcli_cache_may_store(head->status, head->fields, &c->asked, &says, &life)) {
    return;
  }
  c->new_one.status = head->status;
  c->new_one.protocol =
      head->major == 2 ? GHCLI_PROTOCOL_HTTP2 : GHCLI_PROTOCOL_HTTP1;
  c->new_one.asked_at = c->asked_at;
  c->new_one.got_at = got_at;
  // Without memory it is not kept, and that is all.
  if (ghcli_cache_keep(r->client->alloc, head->fields, &c->new_one.fields) == GHCLI_OK &&
      keep_asked(c, head->fields, &c->new_one.asked) == GHCLI_OK) {
    c->write = store_of(c)->begin(store_of(c)->user, c->key.data, sizeof c->key.data);
  }
  if (c->write == NULL) {
    ghcli_cache_record_clear(&c->new_one);
  }
}

int ghcli_cached_head(GHCLI_Request * r, const GHCLI_EngineHead * head) {
  if (r->client->cache == NULL) {
    return 0;
  }
  if (!ghcli_method_is_safe(r->ask.method, r->ask.method_len) && head->status >= 200 &&
      head->status < 400) {
    invalidate(r, head);
  }
  GHCLI_Cached * c = r->cached;
  if (c == NULL || c->replaying) {
    return 0;
  }
  if (c->have && ghcli_cache_is_error(head->status) && !r->check_only &&
      ghcli_cache_covers_error(&c->asked, &c->says, &c->life, now_s())) {
    if (c->validating) {
      r->ask.field_count = c->fields;
      c->validating = 0;
    }
    replay(r, GHCLI_CACHE_STALE);
    ghcli_request_drop_attempt(r);
    return 1;
  }
  if (c->validating && head->status == 304) {
    r->ask.field_count = c->fields;
    c->validating = 0;
    if (!ghcli_cache_confirms(c->old.fields, head->fields)) {
      // It is about something else than what was asked about: ask for all of it.
      forget_stored(c);
      r->plan = GHCLI_RETRY_AGAIN;
      ghcli_request_drop_attempt(r);
    } else if (!freshen(c, head)) {
      ghcli_request_fail(r, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
    } else {
      replay(r, GHCLI_CACHE_VALIDATED);
      ghcli_request_drop_attempt(r);
    }
    return 1;
  }
  if (is_method(r, "HEAD")) {
    if (c->have && head->status == 200) {
      // Section 4.3.5.
      if (ghcli_cache_agrees(c->old.fields, head->fields)) {
        (void)freshen(c, head);
      } else {
        store_of(c)->remove(store_of(c)->user, c->key.data, sizeof c->key.data);
      }
    }
  } else if (head->status != 304) {
    start_writing(r, head);
  }
  return 0;
}

int ghcli_cached_writing(const GHCLI_Request * r) {
  return r->cached != NULL && r->cached->write != NULL;
}

void ghcli_cached_content(GHCLI_Request * r, const uint8_t * data, size_t len) {
  GHCLI_Cached * c = r->cached;
  if (c != NULL && c->write != NULL &&
      !store_of(c)->append(store_of(c)->user, c->write, data, len)) {
    stop_writing(c);
  }
}

void ghcli_cached_end(GHCLI_Request * r) {
  GHCLI_Cached * c = r->cached;
  if (c == NULL || c->write == NULL) {
    return;
  }
  uint8_t * about = NULL;
  size_t len = 0;
  if (write_about(c, &c->new_one, &about, &len)) {
    store_of(c)->commit(
        store_of(c)->user, c->write, about, len, c->have ? c->id : 0);
    c->write = NULL;
    gcu_allocator_free(r->client->alloc, about);
  }
  stop_writing(c);
}

int ghcli_cached_failed(GHCLI_Request * r, GHCLI_Cause cause) {
  GHCLI_Cached * c = r->cached;
  if (c == NULL || c->replaying || !c->have || r->check_only || r->ended ||
      (cause != GHCLI_CAUSE_RESOLVE && cause != GHCLI_CAUSE_CONNECT &&
          cause != GHCLI_CAUSE_CUT && cause != GHCLI_CAUSE_TIMEOUT &&
          cause != GHCLI_CAUSE_PROTOCOL) ||
      !ghcli_cache_covers_error(&c->asked, &c->says, &c->life, now_s())) {
    return 0;
  }
  if (c->validating) {
    r->ask.field_count = c->fields;
    c->validating = 0;
  }
  replay(r, GHCLI_CACHE_STALE);
  ghcli_cached_step(r);
  return 1;
}

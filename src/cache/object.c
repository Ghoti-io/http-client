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
 * The cache itself (cache.h): its store, what a response is filed under, and what is written
 * about one.
 *
 * **The key** is a digest of the URL without its fragment, so that removing it reaches every
 * response for that URL. Who may be told which of them is for the one who asks to say.
 *
 * **What is written** is the status, the protocol, the times, the fields that are kept, and
 * of the request the fields that `Vary` names. It comes back from a store that may be a disk,
 * so it is read as anything from outside is.
 */

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/security/sha256.h>

#include <string.h>

#include "cache.h"
#include "object.h"
#include "store.h"

#define VERSION 1u
#define FIELDS_MAX 1024u

struct GHCLI_Cache {
  const GHCLI_Allocator * allocator;
  GCU_Atomic_Int refs;
  GHCLI_CacheStore store;
  int in_memory;
  uint64_t max_entry;
};

GHCLI_Result ghcli_cache_create(const GHCLI_Allocator * allocator,
    const GHCLI_CacheConfig * config, GHCLI_Cache ** out_cache) {
  static const GHCLI_CacheConfig defaults = {0};
  const GHCLI_CacheConfig * o = config ? config : &defaults;
  const GHCLI_CacheStore * s = o->store;
  if (out_cache == NULL ||
      (s != NULL &&
          (s->find == NULL || s->read == NULL || s->take_back == NULL ||
              s->begin == NULL || s->append == NULL || s->commit == NULL ||
              s->drop == NULL || s->update == NULL || s->remove == NULL ||
              s->clear == NULL || o->max_bytes != 0))) {
    return GHCLI_ERR_INVALID;
  }
  const GHCLI_Allocator * a = allocator ? allocator : ghcli_allocator_default();
  GHCLI_Cache * cache = gcu_allocator_calloc(a, 1, sizeof *cache);
  if (cache == NULL) {
    return GHCLI_ERR_OOM;
  }
  cache->allocator = a;
  cache->max_entry =
      o->max_entry_bytes ? o->max_entry_bytes : GHCLI_CACHE_ENTRY_BYTES_DEFAULT;
  if (s != NULL) {
    cache->store = *s;
  } else {
    const uint64_t most = o->max_bytes ? o->max_bytes : GHCLI_CACHE_BYTES_DEFAULT;
    if (ghcli_cache_memory(a, most, cache->max_entry, &cache->store) != GHCLI_OK) {
      gcu_allocator_free(a, cache);
      return GHCLI_ERR_OOM;
    }
    cache->in_memory = 1;
  }
  gcu_atomic_int_init(&cache->refs, 1);
  *out_cache = cache;
  return GHCLI_OK;
}

GHCLI_Cache * ghcli_cache_ref(GHCLI_Cache * cache) {
  if (cache != NULL) {
    (void)gcu_atomic_int_fetch_add(&cache->refs, 1);
  }
  return cache;
}

void ghcli_cache_release(GHCLI_Cache * cache) {
  if (cache == NULL || gcu_atomic_int_fetch_sub(&cache->refs, 1) != 1) {
    return;
  }
  if (cache->store.destroy != NULL) {
    cache->store.destroy(cache->store.user);
  }
  gcu_allocator_free(cache->allocator, cache);
}

void ghcli_cache_clear(GHCLI_Cache * cache) {
  if (cache != NULL) {
    cache->store.clear(cache->store.user);
  }
}

uint64_t ghcli_cache_bytes(GHCLI_Cache * cache) {
  return cache == NULL || !cache->in_memory ? 0 : ghcli_cache_memory_bytes(&cache->store);
}

const GHCLI_CacheStore * ghcli_cache_store(const GHCLI_Cache * cache) {
  return &cache->store;
}

uint64_t ghcli_cache_max_entry(const GHCLI_Cache * cache) {
  return cache->max_entry;
}

void ghcli_cache_key(const char * scheme, const char * authority, size_t authority_len,
    const char * target, size_t target_len, GHCLI_CacheKey * out) {
  GSEC_Sha256 hash;
  (void)gsec_sha256_init(&hash);
  (void)gsec_sha256_update(&hash, scheme, strlen(scheme) + 1);
  (void)gsec_sha256_update(&hash, authority, authority_len);
  (void)gsec_sha256_update(&hash, "", 1); // which no authority has
  (void)gsec_sha256_update(&hash, target, target_len);
  (void)gsec_sha256_final(&hash, out->data);
}

// ---- What is written about a response --------------------------------------------------

typedef struct Out {
  uint8_t * base; // NULL while counting
  size_t at;
} Out;

static void put_bytes(Out * o, const void * data, size_t len) {
  if (o->base != NULL && len > 0) {
    memcpy(o->base + o->at, data, len);
  }
  o->at += len;
}

static void put_number(Out * o, uint64_t n, size_t octets) {
  uint8_t b[8];
  for (size_t i = 0; i < octets; i++) {
    b[i] = (uint8_t)(n >> (8 * i));
  }
  put_bytes(o, b, octets);
}

static void put_fields(Out * o, const GHTTP_Headers * fields) {
  const size_t count = fields ? ghttp_headers_count(fields) : 0;
  put_number(o, count, 2);
  GHTTP_Field f;
  for (size_t i = 0; i < count && ghttp_headers_at(fields, i, &f) == GHTTP_OK; i++) {
    put_number(o, (uint64_t)ghttp_headers_is_sensitive(fields, i), 1);
    put_number(o, f.name_len, 4);
    put_bytes(o, f.name, f.name_len + 1); // with the zero that the reader wants
    put_number(o, f.value_len, 4);
    put_bytes(o, f.value, f.value_len + 1);
  }
}

static void put_record(Out * o, const GHCLI_CacheRecord * r) {
  put_number(o, VERSION, 1);
  put_number(o, (uint64_t)r->status, 2);
  put_number(o, (uint64_t)r->protocol, 1);
  put_number(o, (uint64_t)r->asked_at, 8);
  put_number(o, (uint64_t)r->got_at, 8);
  put_fields(o, r->fields);
  put_fields(o, r->asked);
}

GHCLI_Result ghcli_cache_record_write(const GHCLI_Allocator * allocator,
    const GHCLI_CacheRecord * record, uint8_t ** out_data, size_t * out_len) {
  if (ghttp_headers_count(record->fields) > FIELDS_MAX ||
      (record->asked != NULL && ghttp_headers_count(record->asked) > FIELDS_MAX)) {
    return GHCLI_ERR_LIMIT;
  }
  Out o = {NULL, 0};
  put_record(&o, record);
  uint8_t * data = gcu_allocator_malloc(allocator, o.at);
  if (data == NULL) {
    return GHCLI_ERR_OOM;
  }
  o = (Out){data, 0};
  put_record(&o, record);
  *out_data = data;
  *out_len = o.at;
  return GHCLI_OK;
}

typedef struct In {
  const uint8_t * at;
  size_t left;
  int bad;
} In;

static const uint8_t * take_bytes(In * in, size_t len) {
  if (in->bad || len > in->left) {
    in->bad = 1;
    return NULL;
  }
  const uint8_t * p = in->at;
  in->at += len;
  in->left -= len;
  return p;
}

static uint64_t take_number(In * in, size_t octets) {
  const uint8_t * p = take_bytes(in, octets);
  uint64_t n = 0;
  for (size_t i = 0; p != NULL && i < octets; i++) {
    n |= (uint64_t)p[i] << (8 * i);
  }
  return n;
}

// Text of a length that was written before it, and whose zero is where it should be.
static const char * take_text(In * in) {
  const uint64_t len = take_number(in, 4);
  if (len >= in->left) {
    in->bad = 1;
    return NULL;
  }
  const uint8_t * p = take_bytes(in, (size_t)len + 1);
  if (p == NULL || p[len] != 0 || memchr(p, 0, (size_t)len) != NULL) {
    in->bad = 1;
    return NULL;
  }
  return (const char *)p;
}

static GHCLI_Result take_fields(
    In * in, const GHCLI_Allocator * allocator, GHTTP_Headers ** out) {
  if (ghttp_headers_create(allocator, out) != GHTTP_OK) {
    return GHCLI_ERR_OOM;
  }
  const uint64_t count = take_number(in, 2);
  in->bad = in->bad || count > FIELDS_MAX;
  for (uint64_t i = 0; !in->bad && i < count; i++) {
    const uint64_t sensitive = take_number(in, 1);
    const char * name = take_text(in);
    const char * value = take_text(in);
    if (in->bad) {
      break;
    }
    const GHTTP_Result added = ghttp_headers_add(*out, name, value);
    if (added == GHTTP_ERR_OOM ||
        (added == GHTTP_OK && sensitive &&
            ghttp_headers_mark_sensitive(*out, ghttp_headers_count(*out) - 1) !=
                GHTTP_OK)) {
      return GHCLI_ERR_OOM;
    }
    in->bad = added != GHTTP_OK;
  }
  return GHCLI_OK;
}

void ghcli_cache_record_clear(GHCLI_CacheRecord * record) {
  ghttp_headers_destroy(record->fields);
  ghttp_headers_destroy(record->asked);
  memset(record, 0, sizeof *record);
}

GHCLI_Result ghcli_cache_record_read(const GHCLI_Allocator * allocator,
    const uint8_t * data, size_t len, GHCLI_CacheRecord * out) {
  memset(out, 0, sizeof *out);
  In in = {data, len, 0};
  if (take_number(&in, 1) != VERSION) {
    return GHCLI_ERR_INVALID;
  }
  out->status = (int)take_number(&in, 2);
  const uint64_t protocol = take_number(&in, 1);
  out->protocol = (GHCLI_Protocol)protocol;
  out->asked_at = (int64_t)take_number(&in, 8);
  out->got_at = (int64_t)take_number(&in, 8);
  in.bad = in.bad || out->status < 200 || out->status > 599 ||
      protocol > GHCLI_PROTOCOL_HTTP2 || out->asked_at < 0 || out->got_at < 0;
  GHCLI_Result result = in.bad ? GHCLI_OK : take_fields(&in, allocator, &out->fields);
  if (result == GHCLI_OK && !in.bad) {
    result = take_fields(&in, allocator, &out->asked);
  }
  if (result == GHCLI_OK && (in.bad || in.left != 0)) {
    result = GHCLI_ERR_INVALID;
  }
  if (result != GHCLI_OK) {
    ghcli_cache_record_clear(out);
  }
  return result;
}

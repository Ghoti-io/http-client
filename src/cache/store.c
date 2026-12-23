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
 * Responses in memory, behind ::GHCLI_CacheStore.
 *
 * Every response is in two lists: that of its bucket, by key, the newest first, and that of
 * all, the last used first, from whose end they go when there is no room. Content is in
 * pieces, so that nothing moves as it grows. What is being written counts too, and is in a
 * list of its own, so that removing a key reaches it.
 *
 * Every answer comes before the call returns, with the lock not held: `read` copies out what
 * it tells, since the response may go meanwhile.
 */

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/cutil/mutex.h>
#include <ghoti.io/security/secret.h>

#include <string.h>

#include "store.h"

#define BUCKETS 1024u // a power of two
#define PIECE 16384u
#define FOUND_MAX 32u

typedef struct Piece {
  struct Piece * next;
  size_t len;
  size_t room;
  uint8_t data[];
} Piece;

struct GHCLI_CacheWrite {
  struct GHCLI_CacheWrite * next; // in its bucket, or among those being written
  struct GHCLI_CacheWrite * newer; // used after it
  struct GHCLI_CacheWrite * older;
  uint64_t id;
  uint64_t bytes; // all it takes
  uint64_t content_len;
  Piece * first;
  Piece * last;
  uint8_t * about;
  size_t about_len;
  uint32_t hash;
  int dead; // its key was removed while it was written
  size_t key_len;
  uint8_t key[];
};

typedef GHCLI_CacheWrite Entry;

typedef struct Memory {
  const GHCLI_Allocator * allocator;
  GCU_MUTEX_T lock;
  uint64_t max_bytes;
  uint64_t max_entry;
  // Under the lock.
  uint64_t bytes;
  uint64_t last_id;
  Entry * writing;
  Entry * newest;
  Entry * oldest;
  Entry * buckets[BUCKETS];
} Memory;

static uint32_t hash_of(const uint8_t * key, size_t len) {
  uint32_t h = 2166136261u; // FNV-1a. The key begins with a digest, so this is enough.
  for (size_t i = 0; i < len; i++) {
    h = (h ^ key[i]) * 16777619u;
  }
  return h;
}

static int is_key(const Entry * e, uint32_t hash, const uint8_t * key, size_t len) {
  return e->hash == hash && e->key_len == len && memcmp(e->key, key, len) == 0;
}

static void wipe_free(const Memory * m, void * block, size_t len) {
  if (block != NULL) {
    (void)gsec_wipe(block, len);
    gcu_allocator_free(m->allocator, block);
  }
}

// What was read may be a secret of the user's.
static void free_entry(const Memory * m, Entry * e) {
  for (Piece * p = e->first; p != NULL;) {
    Piece * next = p->next;
    wipe_free(m, p, sizeof *p + p->room);
    p = next;
  }
  wipe_free(m, e->about, e->about_len);
  wipe_free(m, e, sizeof *e + e->key_len);
}

static void push_newest(Memory * m, Entry * e) {
  e->newer = NULL;
  e->older = m->newest;
  if (m->newest != NULL) {
    m->newest->newer = e;
  } else {
    m->oldest = e;
  }
  m->newest = e;
}

static void take_from_all(Memory * m, Entry * e) {
  *(e->newer ? &e->newer->older : &m->newest) = e->older;
  *(e->older ? &e->older->newer : &m->oldest) = e->newer;
}

// Take it out of its lists and count, and put it in front of @p gone.
static void take_out(Memory * m, Entry * e, Entry ** gone) {
  Entry ** at = &m->buckets[e->hash & (BUCKETS - 1)];
  while (*at != e) {
    at = &(*at)->next;
  }
  *at = e->next;
  take_from_all(m, e);
  m->bytes -= e->bytes;
  e->next = *gone;
  *gone = e;
}

static void free_all(const Memory * m, Entry * gone) {
  while (gone != NULL) {
    Entry * next = gone->next;
    free_entry(m, gone);
    gone = next;
  }
}

// Make room for @p more octets. 0 when what is being written has it all.
static int make_room(Memory * m, uint64_t more, Entry ** gone) {
  while (m->max_bytes - m->bytes < more && m->oldest != NULL) {
    take_out(m, m->oldest, gone);
  }
  return m->max_bytes - m->bytes >= more;
}

static Entry * by_id(Memory * m, uint64_t id) {
  // From the newest used, where `find` has just put it.
  Entry * e = m->newest;
  while (e != NULL && e->id != id) {
    e = e->older;
  }
  return e;
}

static void find(void * user, const uint8_t * key, size_t key_len, size_t most,
    GHCLI_CacheAsk * ask) {
  Memory * m = user;
  GHCLI_CacheEntry list[FOUND_MAX];
  uint8_t * copy = NULL;
  size_t count = 0;
  size_t bytes = 0;
  const uint32_t hash = hash_of(key, key_len);
  most = most < FOUND_MAX ? most : FOUND_MAX;
  (void)GCU_MUTEX_LOCK(m->lock);
  Entry * const first = m->buckets[hash & (BUCKETS - 1)];
  for (Entry * e = first; e != NULL && count < most; e = e->next) {
    if (is_key(e, hash, key, key_len)) {
      list[count++] = (GHCLI_CacheEntry){e->id, e->about, e->about_len, e->content_len};
      bytes += e->about_len;
    }
  }
  if (count > 0) {
    copy = gcu_allocator_malloc(m->allocator, bytes);
  }
  if (copy == NULL) {
    count = 0;
  }
  size_t at = 0;
  for (size_t i = 0; i < count; i++) {
    memcpy(copy + at, list[i].about, list[i].about_len);
    list[i].about = copy + at;
    at += list[i].about_len;
  }
  (void)GCU_MUTEX_UNLOCK(m->lock);
  ask->found(ask, list, count);
  wipe_free(m, copy, bytes);
}

static void read_some(
    void * user, uint64_t id, uint64_t at, size_t most, GHCLI_CacheAsk * ask) {
  Memory * m = user;
  uint8_t * copy = NULL;
  size_t len = 0;
  (void)GCU_MUTEX_LOCK(m->lock);
  Entry * e = by_id(m, id);
  if (e != NULL) {
    take_from_all(m, e);
    push_newest(m, e);
    const Piece * p = e->first;
    while (p != NULL && at >= p->len) {
      at -= p->len;
      p = p->next;
    }
    if (p != NULL && most > 0) {
      len = p->len - (size_t)at;
      len = len < most ? len : most;
      copy = gcu_allocator_malloc(m->allocator, len);
      if (copy != NULL) {
        memcpy(copy, p->data + at, len);
      }
    }
  }
  (void)GCU_MUTEX_UNLOCK(m->lock);
  ask->got(ask, copy, copy == NULL ? 0 : len);
  wipe_free(m, copy, len);
}

static void take_back(void * user, GHCLI_CacheAsk * ask) {
  (void)user;
  (void)ask; // Each was answered at once.
}

static GHCLI_CacheWrite * begin(void * user, const uint8_t * key, size_t key_len) {
  Memory * m = user;
  if (key_len > m->max_entry || sizeof(Entry) > m->max_entry - key_len) {
    return NULL;
  }
  const uint64_t bytes = sizeof(Entry) + key_len;
  Entry * e = gcu_allocator_calloc(m->allocator, 1, (size_t)bytes);
  if (e == NULL) {
    return NULL;
  }
  memcpy(e->key, key, key_len);
  e->key_len = key_len;
  e->hash = hash_of(key, key_len);
  e->bytes = bytes;
  Entry * gone = NULL;
  (void)GCU_MUTEX_LOCK(m->lock);
  const int fits = make_room(m, bytes, &gone);
  if (fits) {
    m->bytes += bytes;
    e->id = ++m->last_id;
    e->next = m->writing;
    m->writing = e;
  }
  (void)GCU_MUTEX_UNLOCK(m->lock);
  free_all(m, gone);
  if (!fits) {
    free_entry(m, e);
    return NULL;
  }
  return e;
}

// Count @p more octets as this one's. 0 when it, or all, would be too large.
static int count_more(Memory * m, Entry * e, uint64_t more) {
  Entry * gone = NULL;
  (void)GCU_MUTEX_LOCK(m->lock);
  const int fits =
      !e->dead && more <= m->max_entry - e->bytes && make_room(m, more, &gone);
  if (fits) {
    e->bytes += more;
    m->bytes += more;
  }
  (void)GCU_MUTEX_UNLOCK(m->lock);
  free_all(m, gone);
  return fits;
}

static int append(void * user, GHCLI_CacheWrite * e, const uint8_t * data, size_t len) {
  Memory * m = user;
  while (len > 0) {
    Piece * p = e->last;
    if (p == NULL || p->len == p->room) {
      const size_t room = len > PIECE ? len : PIECE;
      if (room > SIZE_MAX - sizeof *p || !count_more(m, e, sizeof *p + room)) {
        return 0;
      }
      p = gcu_allocator_malloc(m->allocator, sizeof *p + room);
      if (p == NULL) {
        return 0; // It is dropped, and with it what was counted.
      }
      p->next = NULL;
      p->len = 0;
      p->room = room;
      *(e->last ? &e->last->next : &e->first) = p;
      e->last = p;
    }
    const size_t n = len < p->room - p->len ? len : p->room - p->len;
    memcpy(p->data + p->len, data, n);
    p->len += n;
    e->content_len += n;
    data += n;
    len -= n;
  }
  return 1;
}

// Under the lock: it is written no more.
static void end_write(Memory * m, Entry * e) {
  Entry ** at = &m->writing;
  while (*at != e) {
    at = &(*at)->next;
  }
  *at = e->next;
}

static void drop(void * user, GHCLI_CacheWrite * e) {
  Memory * m = user;
  (void)GCU_MUTEX_LOCK(m->lock);
  end_write(m, e);
  m->bytes -= e->bytes;
  (void)GCU_MUTEX_UNLOCK(m->lock);
  free_entry(m, e);
}

static void commit(void * user, GHCLI_CacheWrite * e, const uint8_t * about,
    size_t about_len, uint64_t instead_of) {
  Memory * m = user;
  if (!count_more(m, e, about_len) ||
      (e->about = gcu_allocator_malloc(m->allocator, about_len ? about_len : 1)) ==
          NULL) {
    drop(m, e);
    return;
  }
  if (about_len > 0) {
    memcpy(e->about, about, about_len);
  }
  e->about_len = about_len;
  Entry * gone = NULL;
  (void)GCU_MUTEX_LOCK(m->lock);
  end_write(m, e);
  if (e->dead) {
    m->bytes -= e->bytes;
    e->next = NULL;
    gone = e;
  } else {
    Entry * old = instead_of == 0 ? NULL : by_id(m, instead_of);
    if (old != NULL) {
      take_out(m, old, &gone);
    }
    Entry ** bucket = &m->buckets[e->hash & (BUCKETS - 1)];
    e->next = *bucket;
    *bucket = e;
    push_newest(m, e);
  }
  (void)GCU_MUTEX_UNLOCK(m->lock);
  free_all(m, gone);
}

static void update(void * user, uint64_t id, const uint8_t * about, size_t about_len) {
  Memory * m = user;
  uint8_t * copy = gcu_allocator_malloc(m->allocator, about_len ? about_len : 1);
  if (copy != NULL && about_len > 0) {
    memcpy(copy, about, about_len);
  }
  uint8_t * old = copy;
  size_t old_len = about_len;
  Entry * gone = NULL;
  (void)GCU_MUTEX_LOCK(m->lock);
  Entry * e = by_id(m, id);
  if (e != NULL) {
    const uint64_t rest = e->bytes - e->about_len;
    // It goes when it cannot say what is so now, or takes too much. To be used last keeps it
    // from making room for itself.
    take_from_all(m, e);
    push_newest(m, e);
    if (copy == NULL || about_len > m->max_entry - rest) {
      take_out(m, e, &gone);
    } else {
      m->bytes -= e->about_len;
      e->bytes = rest;
      while (m->max_bytes - m->bytes < about_len && m->oldest != e) {
        take_out(m, m->oldest, &gone);
      }
      if (m->max_bytes - m->bytes < about_len) {
        take_out(m, e, &gone);
      } else {
        m->bytes += about_len;
        e->bytes += about_len;
        old = e->about;
        old_len = e->about_len;
        e->about = copy;
        e->about_len = about_len;
      }
    }
  }
  (void)GCU_MUTEX_UNLOCK(m->lock);
  wipe_free(m, old, old_len);
  free_all(m, gone);
}

static void remove_key(void * user, const uint8_t * key, size_t key_len) {
  Memory * m = user;
  const uint32_t hash = hash_of(key, key_len);
  Entry * gone = NULL;
  (void)GCU_MUTEX_LOCK(m->lock);
  for (Entry * e = m->buckets[hash & (BUCKETS - 1)]; e != NULL;) {
    Entry * next = e->next;
    if (is_key(e, hash, key, key_len)) {
      take_out(m, e, &gone);
    }
    e = next;
  }
  for (Entry * e = m->writing; e != NULL; e = e->next) {
    e->dead = e->dead || is_key(e, hash, key, key_len);
  }
  (void)GCU_MUTEX_UNLOCK(m->lock);
  free_all(m, gone);
}

static void clear(void * user) {
  Memory * m = user;
  Entry * gone = NULL;
  (void)GCU_MUTEX_LOCK(m->lock);
  while (m->oldest != NULL) {
    take_out(m, m->oldest, &gone);
  }
  for (Entry * e = m->writing; e != NULL; e = e->next) {
    e->dead = 1;
  }
  (void)GCU_MUTEX_UNLOCK(m->lock);
  free_all(m, gone);
}

static void destroy(void * user) {
  Memory * m = user;
  clear(m);
  (void)GCU_MUTEX_DESTROY(m->lock);
  gcu_allocator_free(m->allocator, m);
}

GHCLI_Result ghcli_cache_memory(const GHCLI_Allocator * allocator, uint64_t max_bytes,
    uint64_t max_entry, GHCLI_CacheStore * out_store) {
  Memory * m = gcu_allocator_calloc(allocator, 1, sizeof *m);
  if (m == NULL) {
    return GHCLI_ERR_OOM;
  }
  if (GCU_MUTEX_CREATE(m->lock) != 0) {
    gcu_allocator_free(allocator, m);
    return GHCLI_ERR_OOM;
  }
  m->allocator = allocator;
  m->max_bytes = max_bytes;
  m->max_entry = max_entry;
  *out_store = (GHCLI_CacheStore){.user = m,
      .find = find,
      .read = read_some,
      .take_back = take_back,
      .begin = begin,
      .append = append,
      .commit = commit,
      .drop = drop,
      .update = update,
      .remove = remove_key,
      .clear = clear,
      .destroy = destroy};
  return GHCLI_OK;
}

uint64_t ghcli_cache_memory_bytes(const GHCLI_CacheStore * store) {
  Memory * m = store->user;
  (void)GCU_MUTEX_LOCK(m->lock);
  const uint64_t bytes = m->bytes;
  (void)GCU_MUTEX_UNLOCK(m->lock);
  return bytes;
}

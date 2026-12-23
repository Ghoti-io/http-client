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
 * The TLS sessions a client keeps to resume (tls.h). Each is in two lists: its
 * bucket's, in which it is found by endpoint, host and port, and one of all of them by
 * age, from which the oldest is dropped. Both have the newest first.
 */

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/cutil/mutex.h>

#include <string.h>

#include "tls.h"

#define BUCKETS 256u

typedef struct Entry {
  struct Entry * next; // in its bucket
  struct Entry * older;
  struct Entry * newer;
  GNIO_TlsSession * session;
  size_t endpoint;
  uint16_t port;
  size_t host_len;
  char host[];
} Entry;

struct GHCLI_Sessions {
  const GHCLI_Allocator * alloc;
  GCU_MUTEX_T lock;
  size_t max;
  size_t count;
  Entry * newest;
  Entry * oldest;
  Entry * buckets[BUCKETS];
};

GHCLI_Sessions * ghcli_sessions_create(const GHCLI_Allocator * allocator, size_t max) {
  GHCLI_Sessions * s = gcu_allocator_calloc(allocator, 1, sizeof *s);
  if (s == NULL) {
    return NULL;
  }
  if (GCU_MUTEX_CREATE(s->lock) != 0) {
    gcu_allocator_free(allocator, s);
    return NULL;
  }
  s->alloc = allocator;
  s->max = max;
  return s;
}

// FNV-1a. Whoever chooses the hosts to visit can crowd a bucket, with `max` at most.
static Entry ** bucket(GHCLI_Sessions * s, size_t endpoint, const char * host,
    size_t len, uint16_t port) {
  uint32_t h = 2166136261u;
  for (size_t i = 0; i < len; i++) {
    h = (h ^ (unsigned char)host[i]) * 16777619u;
  }
  h = (h ^ port) * 16777619u;
  h = (h ^ (uint32_t)endpoint) * 16777619u;
  return &s->buckets[(h ^ h >> 16) % BUCKETS];
}

static int is_for(const Entry * e, size_t endpoint, const GHCLI_Url * url) {
  return e->endpoint == endpoint && e->port == url->port &&
      e->host_len == url->host_len && memcmp(e->host, url->host, e->host_len) == 0;
}

// Take what @p at points to out of both lists, and free it but for its session.
static GNIO_TlsSession * unlink_at(GHCLI_Sessions * s, Entry ** at) {
  Entry * e = *at;
  *at = e->next;
  *(e->newer ? &e->newer->older : &s->newest) = e->older;
  *(e->older ? &e->older->newer : &s->oldest) = e->newer;
  s->count--;
  GNIO_TlsSession * session = e->session;
  gcu_allocator_free(s->alloc, e);
  return session;
}

static void drop_oldest(GHCLI_Sessions * s) {
  Entry * e = s->oldest;
  Entry ** at = bucket(s, e->endpoint, e->host, e->host_len, e->port);
  while (*at != e) {
    at = &(*at)->next;
  }
  gnio_tls_session_release(unlink_at(s, at));
}

void ghcli_sessions_destroy(GHCLI_Sessions * s) {
  if (s == NULL) {
    return;
  }
  while (s->oldest != NULL) {
    drop_oldest(s);
  }
  (void)GCU_MUTEX_DESTROY(s->lock);
  gcu_allocator_free(s->alloc, s);
}

void ghcli_sessions_put(GHCLI_Sessions * s, size_t endpoint, const GHCLI_Url * url,
    GNIO_TlsSession * session) {
  Entry * e = s->max == 0 || url->host_len > SIZE_MAX - sizeof *e
      ? NULL
      : gcu_allocator_malloc(s->alloc, sizeof *e + url->host_len);
  if (e == NULL) {
    gnio_tls_session_release(session); // a full handshake next time
    return;
  }
  e->session = session;
  e->endpoint = endpoint;
  e->port = url->port;
  e->host_len = url->host_len;
  memcpy(e->host, url->host, url->host_len);
  (void)GCU_MUTEX_LOCK(s->lock);
  Entry ** first = bucket(s, endpoint, url->host, url->host_len, url->port);
  size_t same = 1;
  for (Entry ** at = first; *at != NULL;) {
    if (is_for(*at, endpoint, url) && ++same > GHCLI_SESSIONS_PER_ORIGIN) {
      gnio_tls_session_release(unlink_at(s, at));
    } else {
      at = &(*at)->next;
    }
  }
  if (s->count == s->max) {
    drop_oldest(s);
  }
  e->next = *first;
  *first = e;
  e->newer = NULL;
  e->older = s->newest;
  *(s->newest ? &s->newest->newer : &s->oldest) = e;
  s->newest = e;
  s->count++;
  (void)GCU_MUTEX_UNLOCK(s->lock);
}

GNIO_TlsSession * ghcli_sessions_take(GHCLI_Sessions * s, size_t endpoint,
    const GHCLI_Url * url, int64_t unix_s) {
  GNIO_TlsSession * found = NULL;
  (void)GCU_MUTEX_LOCK(s->lock);
  Entry ** at = bucket(s, endpoint, url->host, url->host_len, url->port);
  while (*at != NULL && found == NULL) {
    GTLS_SessionInfo info;
    if (!is_for(*at, endpoint, url)) {
      at = &(*at)->next;
    } else if (gnio_tls_session_info((*at)->session, &info) != GNIO_OK ||
        info.expires <= unix_s) {
      gnio_tls_session_release(unlink_at(s, at));
    } else if (info.version == 0x0304) {
      found = unlink_at(s, at); // RFC 9846 appendix C.4: not twice
    } else {
      found = (*at)->session;
      gnio_tls_session_retain(found);
    }
  }
  (void)GCU_MUTEX_UNLOCK(s->lock);
  return found;
}

void ghcli_sessions_forget(
    GHCLI_Sessions * s, size_t endpoint, const GHCLI_Url * url) {
  (void)GCU_MUTEX_LOCK(s->lock);
  Entry ** at = bucket(s, endpoint, url->host, url->host_len, url->port);
  while (*at != NULL) {
    if (is_for(*at, endpoint, url)) {
      gnio_tls_session_release(unlink_at(s, at));
    } else {
      at = &(*at)->next;
    }
  }
  (void)GCU_MUTEX_UNLOCK(s->lock);
}

size_t ghcli_sessions_count(GHCLI_Sessions * s) {
  (void)GCU_MUTEX_LOCK(s->lock);
  const size_t count = s->count;
  (void)GCU_MUTEX_UNLOCK(s->lock);
  return count;
}

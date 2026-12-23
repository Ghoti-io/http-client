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
 * The servers that answered a request in HTTP/2 with HTTP_1_1_REQUIRED (RFC 9113 section
 * 7). What they are asked next goes in HTTP/1.1 without asking in HTTP/2 first.
 *
 * A list is searched whole. It is empty for nearly every client, and never long.
 */

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/cutil/allocator.h>

#include <string.h>

#include "internal.h"

struct GHCLI_OldOrigin {
  GHCLI_OldOrigin * next;
  uint16_t port;
  size_t host_len;
  char host[];
};

// With the lock held.
static int is_there(const GHCLI_Client * c, const GHCLI_Url * u) {
  const GHCLI_OldOrigin * o = c->old_origins;
  while (o != NULL &&
      (o->port != u->port || o->host_len != u->host_len ||
          memcmp(o->host, u->host, u->host_len) != 0)) {
    o = o->next;
  }
  return o != NULL;
}

int ghcli_origins_is_old(GHCLI_Client * c, const GHCLI_Url * u) {
  (void)GCU_MUTEX_LOCK(c->lock);
  const int old = is_there(c, u);
  (void)GCU_MUTEX_UNLOCK(c->lock);
  return old;
}

void ghcli_origins_note_old(GHCLI_Client * c, const GHCLI_Url * u) {
  GHCLI_OldOrigin * o = gcu_allocator_malloc(c->alloc, sizeof *o + u->host_len);
  if (o == NULL) {
    return;
  }
  o->port = u->port;
  o->host_len = u->host_len;
  memcpy(o->host, u->host, u->host_len);
  GHCLI_OldOrigin * extra = o;
  (void)GCU_MUTEX_LOCK(c->lock);
  if (!is_there(c, u)) {
    extra = NULL;
    o->next = c->old_origins;
    c->old_origins = o;
    if (++c->old_origin_count > GHCLI_OLD_ORIGINS_MAX) {
      GHCLI_OldOrigin ** last = &c->old_origins;
      while ((*last)->next != NULL) {
        last = &(*last)->next;
      }
      extra = *last;
      *last = NULL;
      c->old_origin_count--;
    }
  }
  (void)GCU_MUTEX_UNLOCK(c->lock);
  gcu_allocator_free(c->alloc, extra);
}

void ghcli_origins_clear(GHCLI_Client * c) {
  while (c->old_origins != NULL) {
    GHCLI_OldOrigin * o = c->old_origins;
    c->old_origins = o->next;
    gcu_allocator_free(c->alloc, o);
  }
  c->old_origin_count = 0;
}

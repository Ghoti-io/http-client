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
 * What stores find by a host's name.
 */

#include <ghoti.io/http-client/macros.h>

#include "state.h"

#include <ghoti.io/cutil/allocator.h>

#include <string.h>

static uint32_t hash(const char * text, size_t len) {
  uint32_t h = 2166136261u;
  for (size_t i = 0; i < len; i++) {
    h = (h ^ (uint8_t)text[i]) * 16777619u;
  }
  return h ^ (h >> 15);
}

GHCLI_Name * ghcli_names_find(const GHCLI_Names * names, const char * text, size_t len) {
  if (names->room == 0) {
    return NULL;
  }
  const uint32_t h = hash(text, len);
  GHCLI_Name * n = names->buckets[h & (names->room - 1)];
  while (n != NULL &&
      (n->hash != h || n->len != len || memcmp(n->text, text, len) != 0)) {
    n = n->next;
  }
  return n;
}

static void put(GHCLI_Names * names, GHCLI_Name * n) {
  GHCLI_Name ** b = &names->buckets[n->hash & (names->room - 1)];
  n->next = *b;
  *b = n;
}

int ghcli_names_add(GHCLI_Names * names, GHCLI_Name * name) {
  if (names->count == names->room) {
    const size_t room = names->room == 0 ? 16 : names->room * 2;
    GHCLI_Name ** buckets = gcu_allocator_calloc(names->allocator, room, sizeof *buckets);
    if (buckets == NULL && names->room == 0) {
      return 0;
    }
    if (buckets != NULL) { // Else the chains get longer, which is no failure.
      GHCLI_Names more = {names->allocator, buckets, room, names->count};
      for (size_t i = 0; i < names->room; i++) {
        for (GHCLI_Name *n = names->buckets[i], *next; n != NULL; n = next) {
          next = n->next;
          put(&more, n);
        }
      }
      gcu_allocator_free(names->allocator, names->buckets);
      *names = more;
    }
  }
  name->hash = hash(name->text, name->len);
  put(names, name);
  names->count++;
  return 1;
}

void ghcli_names_remove(GHCLI_Names * names, GHCLI_Name * name) {
  GHCLI_Name ** at = &names->buckets[name->hash & (names->room - 1)];
  while (*at != name) {
    at = &(*at)->next;
  }
  *at = name->next;
  names->count--;
}

void ghcli_names_free(GHCLI_Names * names) {
  gcu_allocator_free(names->allocator, names->buckets);
  names->buckets = NULL;
  names->room = names->count = 0;
}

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
 * Turns at opening a WebSocket (turn.h).
 */

#include <ghoti.io/http-client/macros.h>

#include <string.h>

#include "turn.h"

// The first of a place, which is the one that has the turn.
static GHCLI_Turn * first(GHCLI_Turn * from, const char * place) {
  while (from != NULL && strcmp(from->place, place) != 0) {
    from = from->next;
  }
  return from;
}

int ghcli_turn_take(GHCLI_Client * c, GHCLI_Turn * t, const char * place) {
  int has = -1;
  (void)GCU_MUTEX_LOCK(c->lock);
  if (!t->listed) {
    GHCLI_Turn ** at = &c->turns;
    uint64_t count = 0;
    while (*at != NULL) {
      at = &(*at)->next;
      count++;
    }
    if (count < c->limits.max_waiting) {
      (void)strcpy(t->place, place);
      t->next = NULL;
      t->listed = 1;
      *at = t;
    }
  }
  if (t->listed) {
    has = first(c->turns, t->place) == t;
  }
  (void)GCU_MUTEX_UNLOCK(c->lock);
  return has;
}

void ghcli_turn_give(GHCLI_Client * c, GHCLI_Turn * t) {
  (void)GCU_MUTEX_LOCK(c->lock);
  if (t->listed) {
    const int had = first(c->turns, t->place) == t;
    GHCLI_Turn ** at = &c->turns;
    while (*at != t) {
      at = &(*at)->next;
    }
    *at = t->next;
    t->listed = 0;
    GHCLI_Turn * next = had ? first(t->next, t->place) : NULL;
    if (next != NULL) {
      next->wake(next->user);
    }
  }
  (void)GCU_MUTEX_UNLOCK(c->lock);
}

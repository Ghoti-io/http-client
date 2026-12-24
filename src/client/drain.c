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
 * Finishing what a client is doing (client.h).
 *
 * A request belongs to its loop, so draining only marks it and posts to it: what that means
 * for it is decided there (request.c).
 */

#include <ghoti.io/http-client/macros.h>

#include "link.h"
#include "request_internal.h"

GHCLI_Result ghcli_client_drain(GHCLI_Client * client, uint64_t within_ms,
    void (*done)(void * user), void * user) {
  if (client == NULL) {
    return GHCLI_ERR_INVALID;
  }
  const uint64_t now = ghcli_now_ms();
  (void)GCU_MUTEX_LOCK(client->lock);
  if (client->draining) {
    (void)GCU_MUTEX_UNLOCK(client->lock);
    return GHCLI_ERR_REFUSED;
  }
  client->draining = 1;
  client->drain_at =
      within_ms >= GHCLI_NO_DEADLINE - now ? GHCLI_NO_DEADLINE : now + within_ms;
  const int idle = client->live == NULL;
  if (!idle) {
    client->drained = done;
    client->drained_user = user;
  }
  // One that is in the list is there while the lock is held: it leaves it before it goes.
  for (GHCLI_Request * r = client->live; r != NULL; r = r->live_next) {
    ghcli_request_post_drain(r);
  }
  (void)GCU_MUTEX_UNLOCK(client->lock);
  ghcli_cached_cancel_checks(client); // whose answers nobody would use
  if (idle) {
    (void)ghcli_lanes_drain(client);
    if (done != NULL) {
      done(user);
    }
  }
  return GHCLI_OK;
}

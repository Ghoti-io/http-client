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
 * The connections of one loop, kept in one of `net`'s pools (link.h).
 *
 * A lane is made when a loop first needs one and goes when its pool has nothing left,
 * so a client keeps nothing of a loop that is gone. The client's list of them is guarded,
 * and a lane is taken off it, on its loop's thread, before the loop can be: whoever
 * finds a lane in the list may post to its loop while the lock is held.
 */

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/cutil/allocator.h>

#include <string.h>

#include "link.h"

struct GHCLI_Lane {
  GHCLI_Client * client;
  GCU_Loop * loop;
  GNIO_Pool * pool;
  GCU_Loop_Op drain;
  // Under the client's lock.
  GHCLI_Lane * next;
  int posted; // `drain` is in flight
  int gone;   // off the list; freed by the last of the two
};

static void free_lane(GHCLI_Lane * lane) {
  GHCLI_Client * c = lane->client;
  gcu_allocator_free(c->alloc, lane);
  (void)gcu_atomic_size_fetch_sub(&c->connections, 1);
}

// Take it off the list. Its pool has been destroyed.
static void forget(GHCLI_Lane * lane) {
  GHCLI_Client * c = lane->client;
  (void)GCU_MUTEX_LOCK(c->lock);
  GHCLI_Lane ** at = &c->lanes;
  while (*at != lane) {
    at = &(*at)->next;
  }
  *at = lane->next;
  lane->gone = 1;
  const int posted = lane->posted;
  (void)GCU_MUTEX_UNLOCK(c->lock);
  if (!posted) {
    free_lane(lane);
  }
}

static void on_empty(void * user) {
  GHCLI_Lane * lane = user;
  if (gnio_pool_destroy(lane->pool) == GNIO_OK) {
    forget(lane);
  }
}

static GNIO_Result on_connect(void * user, GNIO_PoolPlace * place,
    const GNIO_PoolTarget * target, void * wait_user) {
  (void)target; // It was made from the route.
  GHCLI_Lane * lane = user;
  return ghcli_link_open(lane->client, lane->loop, place, wait_user);
}

static void on_close(void * user, GNIO_PoolPlace * place, GNIO_PoolClose why) {
  (void)user;
  (void)why;
  ghcli_link_close(gnio_pool_place_data(place));
}

static void on_gone(void * user, GNIO_PoolPlace * place) {
  (void)user;
  ghcli_link_unref(gnio_pool_place_data(place));
}

static void on_drain(GCU_Loop_Op * op, void * user) {
  GHCLI_Lane * lane = user;
  (void)GCU_MUTEX_LOCK(lane->client->lock);
  lane->posted = 0;
  const int gone = lane->gone;
  (void)GCU_MUTEX_UNLOCK(lane->client->lock);
  if (gone) {
    free_lane(lane);
  } else if (op->result.status == GCU_LOOP_OK) {
    (void)gnio_pool_drain(lane->pool);
  }
}

int ghcli_lanes_drain(GHCLI_Client * client) {
  (void)GCU_MUTEX_LOCK(client->lock);
  const int none = client->lanes == NULL;
  for (GHCLI_Lane * lane = client->lanes; lane != NULL; lane = lane->next) {
    // Refused by a loop that is being destroyed, which drains the pool too.
    if (!lane->posted) {
      lane->posted = gcu_loop_post(lane->loop, &lane->drain) == GCU_LOOP_OK;
    }
  }
  (void)GCU_MUTEX_UNLOCK(client->lock);
  return none;
}

static GNIO_Result make(GHCLI_Client * c, GCU_Loop * loop, GHCLI_Lane ** out_lane) {
  GHCLI_Lane * lane = gcu_allocator_calloc(c->alloc, 1, sizeof *lane);
  if (lane == NULL) {
    return GNIO_ERR_OOM;
  }
  lane->client = c;
  lane->loop = loop;
  gcu_loop_op_init(&lane->drain, on_drain, lane);
  GNIO_PoolConfig config;
  gnio_pool_config_default(&config);
  config.allocator = c->alloc;
  config.loop = loop;
  config.total = c->total;
  config.max_per_key = (size_t)c->limits.max_connections_per_key;
  config.idle_ms = c->timeouts.pool_idle_ms;
  config.life_ms = c->timeouts.connection_life_ms;
  config.connect = on_connect;
  config.close = on_close;
  config.gone = on_gone;
  config.on_empty = on_empty;
  config.user = lane;
  const GNIO_Result r = gnio_pool_create(&config, &lane->pool);
  if (r != GNIO_OK) {
    gcu_allocator_free(c->alloc, lane);
    return r;
  }
  (void)gcu_atomic_size_fetch_add(&c->connections, 1);
  (void)GCU_MUTEX_LOCK(c->lock);
  lane->next = c->lanes;
  c->lanes = lane;
  (void)GCU_MUTEX_UNLOCK(c->lock);
  *out_lane = lane;
  return GNIO_OK;
}

// What the requests that share a connection must agree on, besides where it goes. A
// request that may only reach public addresses must not ride a connection that another
// made to a private one.
typedef struct Partition {
  uint32_t ruled;
  uint32_t allow;
  uint32_t protocol; // where TLS does not say
  uint32_t forward;  // to a proxy as one, and not as a server
  uint32_t tunnel;   // it is not given back
} Partition;

// How long requests wait for the first connection to a server that may speak HTTP/2, on
// which they could all go, before each has one opened.
#define HOLD_BACK_MS 300u

GNIO_Result ghcli_lane_acquire(GHCLI_Client * client, GCU_Loop * loop,
    const GHCLI_Route * route, GNIO_PoolUse use, GNIO_PoolReadyFn fn, void * user,
    GNIO_PoolWait ** out_wait) {
  const GHCLI_Url * u = ghcli_link_target(route);
  Partition partition = {.protocol = (uint32_t)route->protocol,
      .forward = route->forward ? 1u : 0u,
      .tunnel = route->tunnel ? 1u : 0u};
  if (route->rule != NULL) {
    partition.ruled = 1;
    partition.allow = route->rule->allow;
  }
  GNIO_DialOptions o;
  memset(&o, 0, sizeof o);
  (void)ghcli_link_options(client, route, &o);
  char room[GHCLI_LITERAL_MAX];
  size_t host_len = 0;
  const char * host = ghcli_link_host(u, room, &host_len);
  GNIO_PoolTarget target;
  memset(&target, 0, sizeof target);
  GNIO_Result r =
      gnio_dial_pool_key(u->scheme == GHCLI_SCHEME_HTTPS ? "https" : "http", host,
          host_len, u->port, &o, &target.dial);
  if (r != GNIO_OK) {
    return r;
  }
  target.partition = &partition;
  target.partition_len = sizeof partition;
  if (route->tunnel) {
    target.max_places = (size_t)client->limits.max_websockets_per_key;
  }
  target.hold_back_ms = route->protocol == GHCLI_PROTOCOL_HTTP1 ? 0 : HOLD_BACK_MS;

  (void)GCU_MUTEX_LOCK(client->lock);
  GHCLI_Lane * lane = client->lanes;
  while (lane != NULL && lane->loop != loop) {
    lane = lane->next;
  }
  (void)GCU_MUTEX_UNLOCK(client->lock);
  // Only this thread makes or removes the lane of this loop.
  if (lane == NULL) {
    r = make(client, loop, &lane);
    if (r != GNIO_OK) {
      return r;
    }
  }
  r = gnio_pool_acquire(
      lane->pool, &target, client->timeouts.pool_wait_ms, use, fn, user, out_wait);
  // One that was made for nothing would never hear that it is empty.
  if (r != GNIO_OK && gnio_pool_destroy(lane->pool) == GNIO_OK) {
    forget(lane);
  }
  return r;
}

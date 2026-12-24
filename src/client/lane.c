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
  GHCLI_Settings * set; // one lane for each loop and set
  GCU_Loop * loop;
  GNIO_Pool * pool;
  GCU_Loop_Op drain;
  // Under the client's lock.
  GHCLI_Lane * next;
  int draining; // `drain` is to drain the pool, else to close what is idle
  int posted; // `drain` is in flight
  int gone;   // off the list; freed by the last of the two
};

static void free_lane(GHCLI_Lane * lane) {
  GHCLI_Client * c = lane->client;
  ghcli_settings_release(lane->set);
  gcu_allocator_free(c->alloc, lane);
  (void)gcu_atomic_size_fetch_sub(&c->connections, 1);
}

// What a pool counts since it was made, which stays when it goes.
static void count_past(const GNIO_PoolStats * pool, GHCLI_ClientStats * to) {
  to->connections_opened += pool->opened;
  to->connections_failed += pool->failed;
  to->connections_reused += pool->reused;
}

void ghcli_lanes_stats(const GHCLI_Client * client, GHCLI_ClientStats * to) {
  for (const GHCLI_Lane * lane = client->lanes; lane != NULL; lane = lane->next) {
    GNIO_PoolStats pool;
    if (gnio_pool_stats(lane->pool, &pool) != GNIO_OK) {
      continue;
    }
    count_past(&pool, to);
    to->connections_open += pool.open;
    to->connections_idle += pool.idle;
    to->connecting += pool.connecting;
    to->waiting += pool.waiting;
  }
}

// Destroy its pool and take it off the list, if nothing is in the pool. Under the lock
// throughout, so that nobody who reads the list finds a pool that is gone.
static void retire(GHCLI_Lane * lane) {
  GHCLI_Client * c = lane->client;
  (void)GCU_MUTEX_LOCK(c->lock);
  GNIO_PoolStats pool;
  const int counted = gnio_pool_stats(lane->pool, &pool) == GNIO_OK;
  if (gnio_pool_destroy(lane->pool) != GNIO_OK) {
    (void)GCU_MUTEX_UNLOCK(c->lock);
    return;
  }
  if (counted) {
    count_past(&pool, &c->stats);
  }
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
  retire(user);
}

static GNIO_Result on_connect(void * user, GNIO_PoolPlace * place,
    const GNIO_PoolTarget * target, void * wait_user) {
  (void)target; // It was made from the route.
  GHCLI_Lane * lane = user;
  const GNIO_Result r = ghcli_link_open(lane->set, lane->loop, place, wait_user);
  if (r == GNIO_OK) {
    ((GHCLI_Link *)gnio_pool_place_data(place))->pool = lane->pool;
  }
  return r;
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
  const int all = lane->draining;
  (void)GCU_MUTEX_UNLOCK(lane->client->lock);
  if (gone) {
    free_lane(lane);
  } else if (op->result.status == GCU_LOOP_OK) {
    (void)(all ? gnio_pool_drain(lane->pool) : gnio_pool_close_idle(lane->pool));
  }
}

int ghcli_lanes_drain(GHCLI_Client * client) {
  (void)GCU_MUTEX_LOCK(client->lock);
  const int none = client->lanes == NULL;
  for (GHCLI_Lane * lane = client->lanes; lane != NULL; lane = lane->next) {
    // Refused by a loop that is being destroyed, which drains the pool too.
    lane->draining = 1;
    if (!lane->posted) {
      lane->posted = gcu_loop_post(lane->loop, &lane->drain) == GCU_LOOP_OK;
    }
  }
  (void)GCU_MUTEX_UNLOCK(client->lock);
  return none;
}

void ghcli_lanes_close_old(GHCLI_Client * client) {
  (void)GCU_MUTEX_LOCK(client->lock);
  for (GHCLI_Lane * lane = client->lanes; lane != NULL; lane = lane->next) {
    if (lane->set != client->now && !lane->posted) {
      lane->posted = gcu_loop_post(lane->loop, &lane->drain) == GCU_LOOP_OK;
    }
  }
  (void)GCU_MUTEX_UNLOCK(client->lock);
}

static GNIO_Result make(GHCLI_Settings * set, GCU_Loop * loop, GHCLI_Lane ** out_lane) {
  GHCLI_Client * c = set->client;
  GHCLI_Lane * lane = gcu_allocator_calloc(c->alloc, 1, sizeof *lane);
  if (lane == NULL) {
    return GNIO_ERR_OOM;
  }
  lane->client = c;
  lane->set = ghcli_settings_ref(set);
  lane->loop = loop;
  gcu_loop_op_init(&lane->drain, on_drain, lane);
  GNIO_PoolConfig config;
  gnio_pool_config_default(&config);
  config.allocator = c->alloc;
  config.loop = loop;
  config.total = c->total;
  config.max_per_key = (size_t)set->limits.max_connections_per_key;
  config.idle_ms = set->timeouts.pool_idle_ms;
  config.life_ms = set->timeouts.connection_life_ms;
  config.connect = on_connect;
  config.close = on_close;
  config.gone = on_gone;
  config.on_empty = on_empty;
  config.user = lane;
  const GNIO_Result r = gnio_pool_create(&config, &lane->pool);
  if (r != GNIO_OK) {
    ghcli_settings_release(lane->set);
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

GNIO_Result ghcli_lane_acquire(GHCLI_Settings * set, GCU_Loop * loop,
    const GHCLI_Route * route, GNIO_PoolUse use, GNIO_PoolReadyFn fn, void * user,
    GNIO_PoolWait ** out_wait) {
  GHCLI_Client * client = set->client;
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
  (void)ghcli_link_options(set, route, &o);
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
    target.max_places = (size_t)set->limits.max_websockets_per_key;
  }
  target.hold_back_ms = route->protocol == GHCLI_PROTOCOL_HTTP1 ? 0 : HOLD_BACK_MS;

  (void)GCU_MUTEX_LOCK(client->lock);
  GHCLI_Lane * lane = client->lanes;
  while (lane != NULL && (lane->loop != loop || lane->set != set)) {
    lane = lane->next;
  }
  (void)GCU_MUTEX_UNLOCK(client->lock);
  // Only this thread makes or removes the lane of this loop.
  if (lane == NULL) {
    r = make(set, loop, &lane);
    if (r != GNIO_OK) {
      return r;
    }
  }
  r = gnio_pool_acquire(
      lane->pool, &target, set->timeouts.pool_wait_ms, use, fn, user, out_wait);
  // One that was made for nothing would never hear that it is empty.
  if (r != GNIO_OK) {
    retire(lane);
  }
  return r;
}

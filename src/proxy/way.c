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
 * A chain as one client goes by it (proxy.h).
 *
 * `net` tells connections by their routes, and routes with exchanges of ours in them by
 * the address of what those are given. So a chain has one way in a client, which is found
 * again by the chain's address, and holds the chain so that no other has that address.
 *
 * **Counts.** The client's list, a request, and a connection use a way. When none does
 * any more it lets go of its routes, and each exchange in them holds it until the last of
 * `net` has let go of those too.
 */

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/net/conn.h>

#include <string.h>

#include "../client/link.h"
#include "connect.h"
#include "proxy.h"

typedef struct Hop {
  GHCLI_Way * way;
  const GHCLI_ChainProxy * proxy;
} Hop;

struct GHCLI_Way {
  GHCLI_Way * next; // the last used first; under the client's lock
  GHCLI_Client * client;
  GHCLI_Settings * set; // whose it is; a connection that goes this way holds it
  GHCLI_ProxyChain * chain;
  GNIO_Route * route;
  GNIO_Route * to_last;
  GCU_Atomic_Int uses;
  GCU_Atomic_Int refs; // the uses are one
  Hop hops[GHCLI_PROXIES_MAX];
};

static void unref(GHCLI_Way * w) {
  if (gcu_atomic_int_fetch_sub(&w->refs, 1) == 1) {
    ghcli_proxy_chain_release(w->chain);
    gcu_allocator_free(w->client->alloc, w);
  }
}

void ghcli_way_release(GHCLI_Way * w) {
  if (w != NULL && gcu_atomic_int_fetch_sub(&w->uses, 1) == 1) {
    gnio_route_release(w->route);
    gnio_route_release(w->to_last);
    unref(w);
  }
}

GHCLI_Way * ghcli_way_ref(GHCLI_Way * w) {
  if (w != NULL) {
    (void)gcu_atomic_int_fetch_add(&w->uses, 1);
  }
  return w;
}

const GHCLI_ProxyChain * ghcli_way_chain(const GHCLI_Way * w) {
  return w->chain;
}

const GNIO_Route * ghcli_way_route(const GHCLI_Way * w) {
  return w->route;
}

const GNIO_Route * ghcli_way_route_to_last(const GHCLI_Way * w) {
  return w->to_last;
}

// ---- The exchange -----------------------------------------------------------------------------

static GNIO_HopStep write_out(GHCLI_Connect * c, GNIO_Conn * hop) {
  size_t len = 0;
  const uint8_t * out = ghcli_connect_output(c, &len);
  const GNIO_Result r = len > 0 ? gnio_conn_write(hop, out, len) : GNIO_OK;
  ghcli_connect_sent(c);
  return r == GNIO_OK      ? GNIO_HOP_MORE
      : r == GNIO_ERR_OOM ? GNIO_HOP_OOM
                          : GNIO_HOP_BROKEN;
}

static GNIO_HopStep begin(void * ctx, GNIO_Conn * hop, const char * host, uint16_t port,
    void ** out_state) {
  const Hop * h = ctx;
  const GHCLI_Client * client = h->way->client;
  const GHCLI_Settings * set = h->way->set;
  const GHCLI_ConnectAsk ask = {.allocator = client->alloc,
      .proxy = h->proxy->url,
      .store = h->proxy->store,
      .user_agent = set->user_agent,
      .host = host,
      .port = port};
  GHCLI_Connect * c = NULL;
  const GHCLI_Result r = ghcli_connect_create(&ask, &c);
  if (r != GHCLI_OK) {
    return r == GHCLI_ERR_OOM ? GNIO_HOP_OOM : GNIO_HOP_BROKEN;
  }
  *out_state = c;
  return write_out(c, hop);
}

static GNIO_HopStep feed(void * state, GNIO_Conn * hop, const uint8_t * data, size_t len,
    size_t * out_used) {
  const GNIO_HopStep step = ghcli_connect_feed(state, data, len, out_used);
  return step == GNIO_HOP_MORE ? write_out(state, hop) : step;
}

static void end(void * state) {
  ghcli_connect_destroy(state);
}

static void release(void * ctx) {
  unref(((Hop *)ctx)->way);
}

GNIO_TlsEndpoint * ghcli_way_tls(const GHCLI_Settings * c, const GHCLI_Url * url) {
  // The identities of `tls` are for servers.
  const GHCLI_Tls * t = c->proxy_tls ? c->proxy_tls : c->tls;
  return ghcli_tls_endpoint(
      t, ghcli_tls_choose(t, c->proxy_tls ? url : NULL, GHCLI_PROTOCOL_HTTP1));
}

// ---- Making one ---------------------------------------------------------------------------------

static void set_hop(
    GHCLI_Way * w, size_t i, char room[GHCLI_LITERAL_MAX], GNIO_Hop * to) {
  const GHCLI_ChainProxy * p = ghcli_proxy_chain_at(w->chain, i);
  const GHCLI_Settings * c = w->set;
  w->hops[i] = (Hop){w, p};
  to->host = ghcli_link_host(p->url, room, &to->host_len);
  to->port = p->url->port;
  if (p->kind == GHCLI_PROXY_HTTPS) {
    to->tls = ghcli_way_tls(c, p->url);
  }
  if (p->kind == GHCLI_PROXY_SOCKS5) {
    to->kind = GNIO_HOP_SOCKS5;
    to->username = p->username;
    to->username_len = p->username ? strlen(p->username) : 0;
    to->password = p->password;
    to->password_len = p->password ? strlen(p->password) : 0;
  } else {
    to->kind = GNIO_HOP_EXCHANGE;
    to->exchange = (GNIO_HopExchange){&w->hops[i], begin, feed, end, release};
  }
}

// Each exchange of a route that was made holds the way.
static GHCLI_Result make_route(
    GHCLI_Way * w, const GNIO_Hop * hops, size_t count, GNIO_Route ** out) {
  const GNIO_Result r = gnio_route_create(w->client->alloc, hops, count, out);
  for (size_t i = 0; r == GNIO_OK && i < count; i++) {
    if (hops[i].kind == GNIO_HOP_EXCHANGE) {
      (void)gcu_atomic_int_fetch_add(&w->refs, 1);
    }
  }
  return r == GNIO_OK ? GHCLI_OK : r == GNIO_ERR_OOM ? GHCLI_ERR_OOM : GHCLI_ERR_INTERNAL;
}

static GHCLI_Result make(
    GHCLI_Settings * s, const GHCLI_ProxyChain * chain, GHCLI_Way ** out_way) {
  GHCLI_Client * c = s->client;
  GHCLI_Way * w = gcu_allocator_calloc(c->alloc, 1, sizeof *w);
  if (w == NULL) {
    return GHCLI_ERR_OOM;
  }
  w->client = c;
  w->set = s;
  w->chain = ghcli_proxy_chain_ref(chain);
  gcu_atomic_int_init(&w->uses, 1);
  gcu_atomic_int_init(&w->refs, 1);
  GNIO_Hop hops[GHCLI_PROXIES_MAX];
  char rooms[GHCLI_PROXIES_MAX][GHCLI_LITERAL_MAX];
  memset(hops, 0, sizeof hops);
  const size_t count = ghcli_proxy_chain_count(chain);
  for (size_t i = 0; i < count; i++) {
    set_hop(w, i, rooms[i], &hops[i]);
  }
  GHCLI_Result r = make_route(w, hops, count, &w->route);
  if (r == GHCLI_OK && count > 1) {
    r = make_route(w, hops, count - 1, &w->to_last);
  }
  if (r != GHCLI_OK) {
    ghcli_way_release(w);
    return r;
  }
  *out_way = w;
  return GHCLI_OK;
}

// ---- A client's ----------------------------------------------------------------------------------

// The one of a chain, in front of the others and used once more; or NULL. With the lock.
static GHCLI_Way * find(GHCLI_Settings * c, const GHCLI_ProxyChain * chain) {
  for (GHCLI_Way ** at = &c->ways; *at != NULL; at = &(*at)->next) {
    GHCLI_Way * w = *at;
    if (w->chain == chain) {
      *at = w->next;
      w->next = c->ways;
      c->ways = w;
      return ghcli_way_ref(w);
    }
  }
  return NULL;
}

GHCLI_Result ghcli_way_get(
    GHCLI_Settings * c, const GHCLI_ProxyChain * chain, GHCLI_Way ** out_way) {
  GHCLI_Client * client = c->client;
  (void)GCU_MUTEX_LOCK(client->lock);
  GHCLI_Way * w = find(c, chain);
  (void)GCU_MUTEX_UNLOCK(client->lock);
  if (w != NULL) {
    *out_way = w;
    return GHCLI_OK;
  }
  if (ghcli_proxy_chain_needs_tls(chain) && c->proxy_tls == NULL && c->tls == NULL) {
    return GHCLI_ERR_UNSUPPORTED;
  }
  GHCLI_Way * made = NULL;
  const GHCLI_Result r = make(c, chain, &made);
  if (r != GHCLI_OK) {
    return r;
  }
  GHCLI_Way * old = NULL;
  (void)GCU_MUTEX_LOCK(client->lock);
  w = find(c, chain); // another loop may have made it meanwhile
  if (w != NULL) {
    old = made;
  } else {
    w = ghcli_way_ref(made);
    w->next = c->ways;
    c->ways = w;
    if (++c->way_count > GHCLI_WAYS_MAX) {
      GHCLI_Way ** at = &c->ways;
      while ((*at)->next != NULL) {
        at = &(*at)->next;
      }
      old = *at;
      *at = NULL;
      c->way_count--;
    }
  }
  (void)GCU_MUTEX_UNLOCK(client->lock);
  ghcli_way_release(old);
  *out_way = w;
  return GHCLI_OK;
}

void ghcli_ways_clear(GHCLI_Settings * c) {
  while (c->ways != NULL) {
    GHCLI_Way * w = c->ways;
    c->ways = w->next;
    ghcli_way_release(w);
  }
  c->way_count = 0;
}

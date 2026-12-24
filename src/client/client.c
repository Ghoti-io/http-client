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
 * The client: its settings, its budget and its dialer (client.h).
 */

#include <ghoti.io/security/random.h>
#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/client.h>

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/http/rules.h>

#include <string.h>

#include "../cache/object.h"
#include "../auth/auth.h"
#include "../decode/decode.h"
#include "../proxy/proxy.h"
#include "../state/state.h"
#include "internal.h"
#include "link.h"

uint64_t ghcli_now_ms(void) {
  const GNIO_Clock * c = gnio_clock_system();
  return c->monotonic_ms(c->ctx);
}

void ghcli_client_config_default(GHCLI_ClientConfig * config) {
  if (config != NULL) {
    memset(config, 0, sizeof *config);
    ghcli_limits_default(&config->limits);
    ghcli_timeouts_default(&config->timeouts);
    ghcli_retry_policy_default(&config->retry);
    ghcli_redirect_policy_default(&config->redirect);
    ghcli_tls_settings_default(&config->tls);
    config->protocol = GHCLI_PROTOCOL_ANY;
  }
}

// What is not NULL is released; the client itself is last. Says whether all of it was.
GHCLI_Result ghcli_client_stats(
    GHCLI_Client * client, GHCLI_ClientStats * out_stats) {
  if (client == NULL || out_stats == NULL) {
    return GHCLI_ERR_INVALID;
  }
  (void)GCU_MUTEX_LOCK(client->lock);
  *out_stats = client->stats; // with the pools that are gone
  ghcli_lanes_stats(client, out_stats);
  (void)GCU_MUTEX_UNLOCK(client->lock);
  return GHCLI_OK;
}

size_t ghcli_client_outstanding(GHCLI_Client * client) {
  return client == NULL ? 0 : gcu_atomic_size_load(&client->request_count);
}

static int take_apart(GHCLI_Client * c) {
  if (!ghcli_settings_clear(c)) {
    return 0;
  }
  ghcli_origins_clear(c);
  ghcli_credentials_release(c->credentials);
  c->credentials = NULL;
  ghcli_cookies_release(c->cookies);
  c->cookies = NULL;
  ghcli_hsts_release(c->hsts);
  c->hsts = NULL;
  ghcli_cache_release(c->cache);
  c->cache = NULL;
  if (c->codings != NULL) {
    gcomp_registry_destroy(c->codings);
    c->codings = NULL;
  }
  if (c->total != NULL && gnio_pool_total_destroy(c->total) != GNIO_OK) {
    return 0;
  }
  c->total = NULL;
  // Refused while a socket that is still closing has memory of it.
  if (c->budget != NULL && gnio_budget_destroy(c->budget) != GNIO_OK) {
    return 0;
  }
  (void)GCU_MUTEX_DESTROY(c->lock);
  gcu_allocator_free(c->base, c);
  return 1;
}

GHCLI_Result ghcli_client_create(const GHCLI_ClientConfig * config,
    GHCLI_Client ** out_client, const char ** out_problem) {
  const char * unread;
  const char ** why = out_problem ? out_problem : &unread;
  *why = NULL;
  GHCLI_ClientConfig defaults;
  if (config == NULL) {
    ghcli_client_config_default(&defaults);
    config = &defaults;
  }
  if (out_client == NULL || ghcli_settings_check(config, why) != GHCLI_OK) {
    return GHCLI_ERR_INVALID;
  }
  const GHCLI_Allocator * base =
      config->allocator ? config->allocator : ghcli_allocator_default();
  GHCLI_Client * c = gcu_allocator_calloc(base, 1, sizeof *c);
  if (c == NULL) {
    return GHCLI_ERR_OOM;
  }
  if (GCU_MUTEX_CREATE(c->lock) != 0) {
    gcu_allocator_free(base, c);
    return GHCLI_ERR_OOM;
  }
  c->base = base;
  gcu_atomic_size_init(&c->request_count, 0);
  gcu_atomic_size_init(&c->connections, 0);
  c->resolver = config->resolver;
  c->max_memory = config->limits.max_memory_bytes;
  c->max_connections = config->limits.max_connections;
  c->max_waiting = config->limits.max_waiting;
  c->given_hsts = config->hsts;
  c->without_hsts = config->without_hsts != 0;
  c->credentials = ghcli_credentials_ref(config->credentials);
  c->cookies = ghcli_cookies_ref(config->cookies);
  c->hsts = ghcli_hsts_ref(config->hsts);
  c->cache = ghcli_cache_ref(config->cache);
  GHCLI_Result result = GHCLI_ERR_OOM;
  if (gnio_budget_create(base, c->max_memory, &c->budget) == GNIO_OK) {
    c->alloc = gnio_budget_allocator(c->budget);
    if (gnio_pool_total_create(c->alloc, (size_t)c->max_connections,
            (size_t)c->max_waiting, &c->total) == GNIO_OK) {
      result = ghcli_codings_create(c->alloc, &c->codings);
    }
    if (result == GHCLI_OK && c->hsts == NULL && !config->without_hsts) {
      result = ghcli_hsts_create(c->alloc, 0, &c->hsts);
    }
    if (result == GHCLI_OK) {
      result = ghcli_settings_first(c, config, why);
    }
  }
  if (result != GHCLI_OK) {
    (void)take_apart(c);
    return result;
  }
  *out_client = c;
  return GHCLI_OK;
}

GHCLI_Result ghcli_client_destroy(GHCLI_Client * client) {
  if (client == NULL) {
    return GHCLI_OK;
  }
  ghcli_cached_cancel_checks(client); // which are nobody else's to cancel
  if (gcu_atomic_size_load(&client->request_count) != 0) {
    return GHCLI_ERR_REFUSED;
  }
  if (!ghcli_lanes_drain(client) ||
      gcu_atomic_size_load(&client->connections) != 0 || !take_apart(client)) {
    return GHCLI_ERR_REFUSED;
  }
  return GHCLI_OK;
}

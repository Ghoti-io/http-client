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

// A product name is a token (RFC 9110 section 10.1.5). No version: it would tell a
// server which defects this program has.
#define DEFAULT_USER_AGENT "ghoti.io-http-client"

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
static int take_apart(GHCLI_Client * c) {
  if (c->dialer != NULL) {
    if (gnio_dialer_destroy(c->dialer, NULL) != GNIO_OK) {
      return 0;
    }
    c->dialer = NULL;
  }
  ghcli_ways_clear(c); // which hold endpoints
  ghcli_proxy_chain_release(c->proxy);
  c->proxy = NULL;
  if (!ghcli_tls_destroy(c->proxy_tls)) {
    return 0;
  }
  c->proxy_tls = NULL;
  if (!ghcli_tls_destroy(c->tls)) {
    return 0;
  }
  c->tls = NULL;
  ghcli_origins_clear(c);
  ghcli_credentials_release(c->credentials);
  c->credentials = NULL;
  ghcli_cookies_release(c->cookies);
  c->cookies = NULL;
  ghcli_hsts_release(c->hsts);
  c->hsts = NULL;
  ghcli_cache_release(c->cache);
  c->cache = NULL;
  while (c->cleartext_count > 0) {
    ghcli_url_free(c->cleartext[--c->cleartext_count]);
  }
  if (c->cleartext != NULL) {
    gcu_allocator_free(c->alloc, c->cleartext);
    c->cleartext = NULL;
  }
  if (c->codings != NULL) {
    gcomp_registry_destroy(c->codings);
    c->codings = NULL;
  }
  if (gnio_pool_total_destroy(c->total) != GNIO_OK) {
    return 0;
  }
  c->total = NULL;
  if (c->user_agent != NULL) {
    gcu_allocator_free(c->alloc, c->user_agent);
    c->user_agent = NULL;
  }
  // Refused while a socket that is still closing has memory of it.
  if (c->budget != NULL && gnio_budget_destroy(c->budget) != GNIO_OK) {
    return 0;
  }
  (void)GCU_MUTEX_DESTROY(c->lock);
  gcu_allocator_free(c->base, c);
  return 1;
}

static GHCLI_Result make_dialer(GHCLI_Client * c, const GHCLI_ClientConfig * config) {
  GNIO_DialerConfig d;
  gnio_dialer_config_default(&d);
  d.resolver = config->resolver;
  d.budget = c->budget;
  d.clock = gnio_clock_system();
  d.timeouts.dial_ms = c->timeouts.connect_ms;
  d.timeouts.handshake_ms = c->timeouts.handshake_ms;
  d.timeouts.hop_ms = c->timeouts.connect_ms; // a proxy may take all there is
  if (d.timeouts.resolution_delay_ms > d.timeouts.dial_ms) {
    d.timeouts.resolution_delay_ms = d.timeouts.dial_ms;
  }
  const GNIO_Result r = gnio_dialer_create(&d, &c->dialer);
  return r == GNIO_OK ? GHCLI_OK
      : r == GNIO_ERR_OOM ? GHCLI_ERR_OOM
      : r == GNIO_ERR_UNSUPPORTED ? GHCLI_ERR_UNSUPPORTED
                                  : GHCLI_ERR_INTERNAL;
}

static GHCLI_Result make_cleartext(
    GHCLI_Client * c, const GHCLI_ClientConfig * config, const char ** why) {
  const size_t count = config->cleartext_origin_count;
  if (count == 0) {
    return GHCLI_OK;
  }
  if (config->cleartext_origins == NULL || count > SIZE_MAX / sizeof *c->cleartext) {
    *why = "cleartext_origins is missing";
    return GHCLI_ERR_INVALID;
  }
  c->cleartext = gcu_allocator_calloc(c->alloc, count, sizeof *c->cleartext);
  if (c->cleartext == NULL) {
    return GHCLI_ERR_OOM;
  }
  for (size_t i = 0; i < count; i++) {
    const char * text = config->cleartext_origins[i];
    GHCLI_Url * u = NULL;
    const GHCLI_Result r = text == NULL
        ? GHCLI_ERR_INVALID
        : ghcli_url_parse(text, strlen(text), c->alloc, &u);
    if (r == GHCLI_ERR_OOM) {
      return r;
    }
    if (r == GHCLI_OK) {
      c->cleartext[c->cleartext_count++] = u;
    }
    if (r != GHCLI_OK || u->scheme != GHCLI_SCHEME_HTTP) {
      *why = "cleartext_origins has something that is no http: URL";
      return GHCLI_ERR_INVALID;
    }
  }
  return GHCLI_OK;
}

static GHCLI_Result make_tls(
    GHCLI_Client * c, const GHCLI_ClientConfig * config, const char ** why) {
  const GHCLI_TlsMaking with = {.base = c->base,
      .budget = c->budget,
      .resolver = config->resolver,
      .handshake_ms = c->timeouts.handshake_ms};
  GHCLI_Result r = ghcli_tls_create(&config->tls, &with, &c->tls, why);
  if (r == GHCLI_OK && config->proxy_tls != NULL) {
    r = ghcli_tls_create(config->proxy_tls, &with, &c->proxy_tls, why);
    if (r == GHCLI_OK && c->proxy_tls == NULL) {
      *why = "proxy_tls says that there is no TLS";
      return GHCLI_ERR_INVALID;
    }
  }
  if (r == GHCLI_OK && c->proxy != NULL && ghcli_proxy_chain_needs_tls(c->proxy) &&
      c->tls == NULL && c->proxy_tls == NULL) {
    *why = "the proxy needs TLS, and there is none";
    return GHCLI_ERR_INVALID;
  }
  return r;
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
  const char * agent = config->user_agent ? config->user_agent : DEFAULT_USER_AGENT;
  const size_t agent_len = strlen(agent);
  if (out_client == NULL ||
      ghcli_limits_validate(&config->limits, why) != GHCLI_OK ||
      ghcli_timeouts_validate(&config->timeouts, why) != GHCLI_OK ||
      ghcli_retry_policy_validate(&config->retry, why) != GHCLI_OK ||
      ghcli_redirect_policy_validate(&config->redirect, why) != GHCLI_OK) {
    return GHCLI_ERR_INVALID;
  }
  if ((unsigned)config->protocol > GHCLI_PROTOCOL_HTTP2) {
    *why = "protocol is none of its values";
    return GHCLI_ERR_INVALID;
  }
  if (config->hsts != NULL && config->without_hsts) {
    *why = "hsts and without_hsts are both there";
    return GHCLI_ERR_INVALID;
  }
  if (!ghttp_field_is_sendable("User-Agent", 10, agent, agent_len)) {
    *why = "user_agent is no field value";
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
  c->limits = config->limits;
  c->timeouts = config->timeouts;
  c->retry = config->retry;
  c->redirect = config->redirect;
  c->protocol = config->protocol;
  if (config->address_rule != NULL) {
    c->ruled = 1;
    c->rule = *config->address_rule;
  }
  c->credentials = ghcli_credentials_ref(config->credentials);
  c->cookies = ghcli_cookies_ref(config->cookies);
  c->hsts = ghcli_hsts_ref(config->hsts);
  c->cache = ghcli_cache_ref(config->cache);
  c->proxy = ghcli_proxy_chain_ref(config->proxy);
  c->choose_proxy = config->choose_proxy;
  c->choose_proxy_user = config->choose_proxy_user;
  c->proxy_past_rule = config->proxy_past_rule != 0;
  c->allow = config->allow;
  c->allow_user = config->allow_user;
  GHCLI_Result result = GHCLI_ERR_OOM;
  if (gnio_budget_create(base, c->limits.max_memory_bytes, &c->budget) == GNIO_OK) {
    c->alloc = gnio_budget_allocator(c->budget);
    c->user_agent = gcu_allocator_malloc(c->alloc, agent_len + 1);
    if (c->user_agent != NULL &&
        gnio_pool_total_create(c->alloc, (size_t)c->limits.max_connections,
            (size_t)c->limits.max_waiting, &c->total) == GNIO_OK) {
      memcpy(c->user_agent, agent, agent_len + 1);
      result = make_dialer(c, config);
    }
    if (result == GHCLI_OK) {
      result = ghcli_codings_create(c->alloc, &c->codings);
    }
    if (result == GHCLI_OK) {
      result = make_cleartext(c, config, why);
    }
    if (result == GHCLI_OK && c->hsts == NULL && !config->without_hsts) {
      result = ghcli_hsts_create(c->alloc, 0, &c->hsts);
    }
    if (result == GHCLI_OK) {
      result = make_tls(c, config, why);
    }
    if (result == GHCLI_OK && c->cache != NULL &&
        (c->credentials != NULL || config->tls.identity_count > 0 ||
            config->tls.choose_identity != NULL)) {
      // What it is told may be for it alone.
      if (gsec_random_bytes(&c->cache_partition, sizeof c->cache_partition, NULL) !=
          GSEC_OK) {
        result = GHCLI_ERR_IO;
      }
      c->cache_partition |= 1;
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

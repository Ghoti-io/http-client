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
 * What a client can be given anew while it runs (client.h, ghcli_client_configure()).
 *
 * Each set is made whole, then put in place. The one before it is kept until no request,
 * lane or connection holds it, and freed by whoever next comes to look: never from inside a
 * callback of what it owns.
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

static GHCLI_Result make_dialer(GHCLI_Settings * s, const GHCLI_ClientConfig * config) {
  GHCLI_Client * c = s->client;
  GNIO_DialerConfig d;
  gnio_dialer_config_default(&d);
  d.resolver = config->resolver;
  d.budget = c->budget;
  d.clock = gnio_clock_system();
  d.timeouts.dial_ms = s->timeouts.connect_ms;
  d.timeouts.handshake_ms = s->timeouts.handshake_ms;
  d.timeouts.hop_ms = s->timeouts.connect_ms; // a proxy may take all there is
  if (d.timeouts.resolution_delay_ms > d.timeouts.dial_ms) {
    d.timeouts.resolution_delay_ms = d.timeouts.dial_ms;
  }
  const GNIO_Result r = gnio_dialer_create(&d, &s->dialer);
  return r == GNIO_OK ? GHCLI_OK
      : r == GNIO_ERR_OOM ? GHCLI_ERR_OOM
      : r == GNIO_ERR_UNSUPPORTED ? GHCLI_ERR_UNSUPPORTED
                                  : GHCLI_ERR_INTERNAL;
}

static GHCLI_Result make_cleartext(
    GHCLI_Settings * s, const GHCLI_ClientConfig * config, const char ** why) {
  GHCLI_Client * c = s->client;
  const size_t count = config->cleartext_origin_count;
  if (count == 0) {
    return GHCLI_OK;
  }
  if (config->cleartext_origins == NULL || count > SIZE_MAX / sizeof *s->cleartext) {
    *why = "cleartext_origins is missing";
    return GHCLI_ERR_INVALID;
  }
  s->cleartext = gcu_allocator_calloc(c->alloc, count, sizeof *s->cleartext);
  if (s->cleartext == NULL) {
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
      s->cleartext[s->cleartext_count++] = u;
    }
    if (r != GHCLI_OK || u->scheme != GHCLI_SCHEME_HTTP) {
      *why = "cleartext_origins has something that is no http: URL";
      return GHCLI_ERR_INVALID;
    }
  }
  return GHCLI_OK;
}

static GHCLI_Result make_tls(
    GHCLI_Settings * s, const GHCLI_ClientConfig * config, const char ** why) {
  GHCLI_Client * c = s->client;
  const GHCLI_TlsMaking with = {.base = c->base,
      .budget = c->budget,
      .resolver = config->resolver,
      .handshake_ms = s->timeouts.handshake_ms};
  GHCLI_Result r = ghcli_tls_create(&config->tls, &with, &s->tls, why);
  if (r == GHCLI_OK && config->proxy_tls != NULL) {
    r = ghcli_tls_create(config->proxy_tls, &with, &s->proxy_tls, why);
    if (r == GHCLI_OK && s->proxy_tls == NULL) {
      *why = "proxy_tls says that there is no TLS";
      return GHCLI_ERR_INVALID;
    }
  }
  if (r == GHCLI_OK && s->proxy != NULL && ghcli_proxy_chain_needs_tls(s->proxy) &&
      s->tls == NULL && s->proxy_tls == NULL) {
    *why = "the proxy needs TLS, and there is none";
    return GHCLI_ERR_INVALID;
  }
  return r;
}

GHCLI_Settings * ghcli_settings_ref(GHCLI_Settings * s) {
  (void)gcu_atomic_size_fetch_add(&s->refs, 1);
  return s;
}

GHCLI_Settings * ghcli_settings_take(GHCLI_Client * c) {
  (void)GCU_MUTEX_LOCK(c->lock);
  GHCLI_Settings * s = ghcli_settings_ref(c->now);
  (void)GCU_MUTEX_UNLOCK(c->lock);
  return s;
}

void ghcli_settings_release(GHCLI_Settings * s) {
  if (s != NULL) {
    (void)gcu_atomic_size_fetch_sub(&s->refs, 1);
  }
}

// Free one that nothing holds. 0 when part of it cannot be yet, and it is tried again.
static int take_apart(GHCLI_Settings * s) {
  GHCLI_Client * c = s->client;
  if (s->dialer != NULL) {
    if (gnio_dialer_destroy(s->dialer, NULL) != GNIO_OK) {
      return 0;
    }
    s->dialer = NULL;
  }
  ghcli_ways_clear(s); // which hold endpoints
  ghcli_proxy_chain_release(s->proxy);
  s->proxy = NULL;
  if (!ghcli_tls_destroy(s->proxy_tls)) {
    return 0;
  }
  s->proxy_tls = NULL;
  if (!ghcli_tls_destroy(s->tls)) {
    return 0;
  }
  s->tls = NULL;
  while (s->cleartext_count > 0) {
    ghcli_url_free(s->cleartext[--s->cleartext_count]);
  }
  if (s->cleartext != NULL) {
    gcu_allocator_free(c->alloc, s->cleartext);
  }
  if (s->user_agent != NULL) {
    gcu_allocator_free(c->alloc, s->user_agent);
  }
  gcu_allocator_free(c->alloc, s);
  return 1;
}

int ghcli_settings_reap(GHCLI_Client * c) {
  // Off the list first: freeing is not done under the lock.
  (void)GCU_MUTEX_LOCK(c->lock);
  GHCLI_Settings * all = c->replaced;
  c->replaced = NULL;
  (void)GCU_MUTEX_UNLOCK(c->lock);
  GHCLI_Settings * kept = NULL;
  while (all != NULL) {
    GHCLI_Settings * s = all;
    all = s->next;
    if (gcu_atomic_size_load(&s->refs) != 0 || !take_apart(s)) {
      s->next = kept;
      kept = s;
    }
  }
  (void)GCU_MUTEX_LOCK(c->lock);
  while (kept != NULL) {
    GHCLI_Settings * s = kept;
    kept = s->next;
    s->next = c->replaced;
    c->replaced = s;
  }
  const int none = c->replaced == NULL;
  (void)GCU_MUTEX_UNLOCK(c->lock);
  return none;
}

int ghcli_settings_clear(GHCLI_Client * c) {
  if (!ghcli_settings_reap(c)) {
    return 0;
  }
  if (c->now != NULL) {
    if (gcu_atomic_size_load(&c->now->refs) != 0 || !take_apart(c->now)) {
      return 0;
    }
    c->now = NULL;
  }
  return 1;
}

// What of @p config cannot be asked for, whether or not there is a client yet.
static GHCLI_Result validate(const GHCLI_ClientConfig * config, const char ** why) {
  const char * agent = config->user_agent ? config->user_agent : DEFAULT_USER_AGENT;
  if (ghcli_limits_validate(&config->limits, why) != GHCLI_OK ||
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
  if (!ghttp_field_is_sendable("User-Agent", 10, agent, strlen(agent))) {
    *why = "user_agent is no field value";
    return GHCLI_ERR_INVALID;
  }
  return GHCLI_OK;
}

// Make a whole set for @p c from @p config, or none.
static GHCLI_Result make(GHCLI_Client * c, const GHCLI_ClientConfig * config,
    GHCLI_Settings ** out, const char ** why) {
  const char * agent = config->user_agent ? config->user_agent : DEFAULT_USER_AGENT;
  const size_t agent_len = strlen(agent);
  GHCLI_Settings * s = gcu_allocator_calloc(c->alloc, 1, sizeof *s);
  if (s == NULL) {
    return GHCLI_ERR_OOM;
  }
  s->client = c;
  gcu_atomic_size_init(&s->refs, 0);
  gcu_atomic_int_init(&s->is_replaced, 0);
  s->limits = config->limits;
  s->timeouts = config->timeouts;
  s->retry = config->retry;
  s->redirect = config->redirect;
  s->protocol = config->protocol;
  if (config->address_rule != NULL) {
    s->ruled = 1;
    s->rule = *config->address_rule;
  }
  s->proxy = ghcli_proxy_chain_ref(config->proxy);
  s->choose_proxy = config->choose_proxy;
  s->choose_proxy_user = config->choose_proxy_user;
  s->proxy_past_rule = config->proxy_past_rule != 0;
  s->allow = config->allow;
  s->allow_user = config->allow_user;
  GHCLI_Result result = GHCLI_ERR_OOM;
  s->user_agent = gcu_allocator_malloc(c->alloc, agent_len + 1);
  if (s->user_agent != NULL) {
    memcpy(s->user_agent, agent, agent_len + 1);
    result = make_dialer(s, config);
  }
  if (result == GHCLI_OK) {
    result = make_cleartext(s, config, why);
  }
  if (result == GHCLI_OK) {
    result = make_tls(s, config, why);
  }
  if (result == GHCLI_OK && c->cache != NULL &&
      (c->credentials != NULL || config->tls.identity_count > 0 ||
          config->tls.choose_identity != NULL)) {
    // What it is told may be for it alone, and for who it is now.
    if (gsec_random_bytes(&s->cache_partition, sizeof s->cache_partition, NULL) !=
        GSEC_OK) {
      result = GHCLI_ERR_IO;
    }
    s->cache_partition |= 1;
  }
  if (result != GHCLI_OK) {
    (void)take_apart(s); // Nothing has been dialed with it.
    return result;
  }
  *out = s;
  return GHCLI_OK;
}

GHCLI_Result ghcli_settings_first(
    GHCLI_Client * c, const GHCLI_ClientConfig * config, const char ** why) {
  return make(c, config, &c->now, why);
}

GHCLI_Result ghcli_settings_check(
    const GHCLI_ClientConfig * config, const char ** why) {
  return validate(config, why);
}

// What a client keeps for as long as it is there, and @p config asks to be other than it is.
static const char * fixed(const GHCLI_Client * c, const GHCLI_ClientConfig * config) {
  const GHCLI_Allocator * base =
      config->allocator ? config->allocator : ghcli_allocator_default();
  if (base != c->base) {
    return "allocator cannot be changed";
  }
  if (config->resolver != c->resolver) {
    return "resolver cannot be changed";
  }
  if (config->credentials != c->credentials) {
    return "credentials cannot be changed";
  }
  if (config->cache != c->cache) {
    return "cache cannot be changed";
  }
  if (config->cookies != c->cookies) {
    return "cookies cannot be changed";
  }
  if (config->hsts != c->given_hsts) {
    return "hsts cannot be changed";
  }
  if ((config->without_hsts != 0) != c->without_hsts) {
    return "without_hsts cannot be changed";
  }
  if (config->limits.max_memory_bytes != c->max_memory) {
    return "limits.max_memory_bytes cannot be changed";
  }
  if (config->limits.max_connections != c->max_connections) {
    return "limits.max_connections cannot be changed";
  }
  if (config->limits.max_waiting != c->max_waiting) {
    return "limits.max_waiting cannot be changed";
  }
  return NULL;
}

GHCLI_Result ghcli_client_configure(GHCLI_Client * client,
    const GHCLI_ClientConfig * config, const char ** out_problem) {
  const char * unread;
  const char ** why = out_problem ? out_problem : &unread;
  *why = NULL;
  if (client == NULL || config == NULL) {
    return GHCLI_ERR_INVALID;
  }
  if (validate(config, why) != GHCLI_OK) {
    return GHCLI_ERR_INVALID;
  }
  *why = fixed(client, config);
  if (*why != NULL) {
    return GHCLI_ERR_INVALID;
  }
  (void)ghcli_settings_reap(client); // those of an earlier time, which may be done with
  GHCLI_Settings * next = NULL;
  const GHCLI_Result result = make(client, config, &next, why);
  if (result != GHCLI_OK) {
    return result;
  }
  (void)GCU_MUTEX_LOCK(client->lock);
  if (client->draining) {
    next->next = client->replaced;
    client->replaced = next;
    (void)GCU_MUTEX_UNLOCK(client->lock);
    return GHCLI_ERR_REFUSED;
  }
  gcu_atomic_int_store(&client->now->is_replaced, 1);
  client->now->next = client->replaced;
  client->replaced = client->now;
  client->now = next;
  (void)GCU_MUTEX_UNLOCK(client->lock);
  ghcli_lanes_close_old(client);
  (void)ghcli_settings_reap(client);
  return GHCLI_OK;
}

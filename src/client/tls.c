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
 * What TLS connections are made with (tls.h).
 *
 * An endpoint is made for each identity, and for none, with each choice of protocols that
 * can be offered (GHCLI_Protocol), when the client is. An
 * identity is thereby part of the endpoint: a certificate for one origin cannot be shown
 * to another, nor can a session made with it be offered there.
 */

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/tls.h>

#include <ghoti.io/certificate/revocation.h>
#include <ghoti.io/cutil/allocator.h>

#include <string.h>

#include "tls.h"

/** The values of GHCLI_Protocol. */
#define PROTOCOLS 3u

typedef struct Endpoint {
  GTLS_ContextConfig config; // the endpoint's settings point here while it lives
  GNIO_TlsEndpoint * net;
  char * host; // the pattern; NULL for the endpoint without an identity
  uint16_t port;
} Endpoint;

struct GHCLI_Tls {
  const GHCLI_Allocator * alloc;
  GCERT_TrustStore * roots; // the system's, when they are used
  GNIO_TlsRef * trust;
  GCERT_RevocationStore * evidence;
  GNIO_TlsRef * evidence_ref;
  GCFETCH_Fetcher * fetcher;
  GHCLI_Sessions * sessions;
  GHCLI_ChooseIdentityFn choose;
  void * choose_user;
  size_t count; // of all
  Endpoint * endpoints; // PROTOCOLS for each identity; the first have none
};

void ghcli_tls_settings_default(GHCLI_TlsSettings * settings) {
  if (settings != NULL) {
    memset(settings, 0, sizeof *settings);
    settings->versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
    settings->max_sessions = GHCLI_DEFAULT_MAX_SESSIONS;
    gcfetch_settings_default(&settings->revocation_fetch);
  }
}

void ghcli_tls_nist_preset(GHCLI_TlsSettings * settings) {
  if (settings != NULL) {
    GTLS_ContextConfig c;
    gtls_context_config_default(&c);
    c.versions = settings->versions;
    gnio_tls_nist_preset(&c);
    settings->suites = c.suites;
    settings->suite_count = c.suite_count;
    settings->tls12_suites = c.tls12_suites;
    settings->tls12_suite_count = c.tls12_suite_count;
    settings->groups = c.groups;
    settings->group_count = c.group_count;
  }
}

// ---- Making it ------------------------------------------------------------------------

// The pattern in lower case, or NULL.
static char * copy_pattern(const GHCLI_Allocator * a, const char * host) {
  const size_t len = strlen(host);
  char * to = gcu_allocator_malloc(a, len + 1);
  for (size_t i = 0; to != NULL && i <= len; i++) {
    const char c = host[i];
    to[i] = c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
  }
  return to;
}

// Hosts are written many ways, and one that no URL can have would never be matched. What
// follows `*.` or is the whole pattern has to be a host as ghcli_url_parse() leaves it.
static GHCLI_Result check_pattern(const GHCLI_Allocator * a, const char * pattern) {
  const int wild = pattern[0] == '*' && pattern[1] == '.';
  const char * host = wild ? pattern + 2 : pattern;
  const int v6 = strchr(host, ':') != NULL;
  const size_t len = strlen(host);
  if (len == 0 || len > 253) {
    return GHCLI_ERR_INVALID;
  }
  char text[8 + 253 + 3];
  size_t at = 8;
  memcpy(text, "https://", at);
  if (v6) {
    text[at++] = '[';
  }
  memcpy(text + at, host, len);
  at += len;
  if (v6) {
    text[at++] = ']';
  }
  text[at++] = '/';
  GHCLI_Url * u = NULL;
  const GHCLI_Result r = ghcli_url_parse(text, at, a, &u);
  if (r != GHCLI_OK) {
    return r == GHCLI_ERR_OOM ? r : GHCLI_ERR_INVALID;
  }
  const int same = u->host_len == len && memcmp(u->host, host, len) == 0 &&
      (!wild || u->host_kind == GHCLI_HOST_NAME);
  ghcli_url_free(u);
  return same ? GHCLI_OK : GHCLI_ERR_INVALID;
}

static GHCLI_Result from_net(GNIO_Result r) {
  return r == GNIO_OK    ? GHCLI_OK
      : r == GNIO_ERR_OOM ? GHCLI_ERR_OOM
                          : GHCLI_ERR_INVALID;
}

static GHCLI_Result make_trust(GHCLI_Tls * t, const GHCLI_TlsSettings * s,
    const GHCLI_TlsMaking * with, const char ** why) {
  const GCERT_TrustStore * store = s->trust_store;
  if (s->trust == GHCLI_TLS_TRUST_SYSTEM) {
    if (gcert_trust_new(with->base, NULL, &t->roots) != GCERT_OK) {
      return GHCLI_ERR_OOM;
    }
    const GCERT_Result r = gcert_trust_add_system(t->roots, NULL, NULL);
    if (r == GCERT_ERR_OOM) {
      return GHCLI_ERR_OOM;
    }
    if (r != GCERT_OK || gcert_trust_count(t->roots) == 0) {
      *why = "the system has no trusted roots that can be read";
      return GHCLI_ERR_IO;
    }
    store = t->roots;
  } else if (store == NULL || gcert_trust_count(store) == 0) {
    *why = "the trust store given is missing or empty";
    return GHCLI_ERR_INVALID;
  }
  return from_net(gnio_tls_ref_create(
      t->alloc, (void *)(uintptr_t)store, NULL, NULL, &t->trust));
}

static GHCLI_Result make_fetcher(GHCLI_Tls * t, const GHCLI_TlsSettings * s,
    const GHCLI_TlsMaking * with, const char ** why) {
  if (gcfetch_settings_validate(&s->revocation_fetch) != GCFETCH_OK) {
    *why = "revocation_fetch has a value that is out of range";
    return GHCLI_ERR_INVALID;
  }
  if (s->revocation_fetch.fetch_ms >= with->handshake_ms) {
    *why = "revocation_fetch.fetch_ms is not below handshake_ms";
    return GHCLI_ERR_INVALID;
  }
  GCFETCH_Config c;
  gcfetch_config_default(&c);
  c.allocator = t->alloc;
  c.budget = with->budget;
  c.settings = s->revocation_fetch;
  c.address_rule = s->revocation_address_rule;
  c.resolver = with->resolver;
  c.user_agent = "ghoti.io-http-client";
  const GCFETCH_Result r = gcfetch_create(&c, &t->fetcher);
  return r == GCFETCH_OK      ? GHCLI_OK
      : r == GCFETCH_ERR_OOM ? GHCLI_ERR_OOM
                             : GHCLI_ERR_INTERNAL;
}

// As much of a request as is sent before the handshake is over; the session may permit less.
enum { EARLY_MOST = 16 * 1024 };

// @p id is NULL for the endpoint without one.
static GHCLI_Result make_endpoint(GHCLI_Tls * t, const GHCLI_TlsSettings * s,
    const GHCLI_TlsIdentity * id, GHCLI_Protocol protocol, Endpoint * e,
    const char ** why) {
  static const char * const both[] = {"h2", "http/1.1"};
  GTLS_ContextConfig * c = &e->config;
  gtls_context_config_default(c);
  c->versions = s->versions;
  c->max_early_data = EARLY_MOST; // offered where a session permits it, and asked for
  if (s->suites != NULL) {
    c->suites = s->suites;
    c->suite_count = s->suite_count;
  }
  if (s->tls12_suites != NULL) {
    c->tls12_suites = s->tls12_suites;
    c->tls12_suite_count = s->tls12_suite_count;
  }
  if (s->groups != NULL) {
    c->groups = s->groups;
    c->group_count = s->group_count;
  }
  c->revocation_mode = s->revocation;
  c->revocation_crl_issuers = s->revocation_crl_issuers;
  c->revocation_crl_issuer_lens = s->revocation_crl_issuer_lens;
  c->revocation_crl_issuer_count = s->revocation_crl_issuer_count;
  c->peer_policy = s->peer_policy;
  c->peer_policy_user = s->peer_policy_user;
  if (id != NULL) {
    if (id->host == NULL || id->chain == NULL || id->chain_lens == NULL ||
        id->chain_count == 0 || id->key == NULL) {
      *why = "an identity has no host, no chain or no key";
      return GHCLI_ERR_INVALID;
    }
    e->host = copy_pattern(t->alloc, id->host);
    if (e->host == NULL) {
      return GHCLI_ERR_OOM;
    }
    const GHCLI_Result good = check_pattern(t->alloc, e->host);
    if (good != GHCLI_OK) {
      *why = good == GHCLI_ERR_INVALID
          ? "an identity's host is not one that a URL can have"
          : NULL;
      return good;
    }
    e->port = id->port != 0 ? id->port : 443;
    c->chain = id->chain;
    c->chain_lens = id->chain_lens;
    c->chain_count = id->chain_count;
    c->key = id->key;
    // A server may ask once it has seen which resource is wanted. HTTP/1.1 has room for
    // that (RFC 9846 section 4.7.2). HTTP/2 has not, and
    // `tls` ends a connection that asks there (RFC 9113 section 9.2.3): the server
    // says HTTP_1_1_REQUIRED, and gets a connection where it may.
    c->post_handshake_auth = protocol != GHCLI_PROTOCOL_HTTP2 &&
        (s->versions & GTLS_VERSION_TLS13) != 0;
  }
  GNIO_TlsSettings n;
  gnio_tls_settings_default(&n);
  n.config = c;
  n.alpn = protocol == GHCLI_PROTOCOL_HTTP1 ? both + 1 : both;
  n.alpn_count = protocol == GHCLI_PROTOCOL_ANY ? 2 : 1;
  n.trust = t->trust;
  if (t->fetcher != NULL) {
    c->revocation_fetch = GTLS_REVOCATION_FETCH_ON;
    n.fetcher = gcfetch_tls_fetcher(t->fetcher);
  }
  GNIO_TlsEndpointConfig ec;
  memset(&ec, 0, sizeof ec);
  ec.role = GTLS_ROLE_CLIENT;
  ec.settings = &n;
  ec.revocation_store = t->evidence_ref;
  ec.allocator = t->alloc;
  const GNIO_Result r = gnio_tls_endpoint_create(&ec, &e->net);
  if (r != GNIO_OK && r != GNIO_ERR_OOM) {
    *why = gnio_tls_settings_problem(&n, GTLS_ROLE_CLIENT);
    if (*why == NULL) {
      *why = "the TLS settings were refused";
    }
  }
  return from_net(r);
}

static GHCLI_Result make(GHCLI_Tls * t, const GHCLI_TlsSettings * s,
    const GHCLI_TlsMaking * with, const char ** why) {
  if (s->identity_count != 0 && s->identities == NULL) {
    *why = "identities are counted and not given";
    return GHCLI_ERR_INVALID;
  }
  if (s->identity_count >= SIZE_MAX / sizeof(Endpoint) / PROTOCOLS - 1) {
    return GHCLI_ERR_OOM;
  }
  t->choose = s->choose_identity;
  t->choose_user = s->choose_identity_user;
  GHCLI_Result r = make_trust(t, s, with, why);
  if (r != GHCLI_OK) {
    return r;
  }
  if (gcert_revstore_new(NULL, t->alloc, &t->evidence) != GCERT_OK ||
      gnio_tls_ref_create(t->alloc, t->evidence, NULL, NULL, &t->evidence_ref) !=
          GNIO_OK) {
    return GHCLI_ERR_OOM;
  }
  if (s->fetch_revocation) {
    r = make_fetcher(t, s, with, why);
    if (r != GHCLI_OK) {
      return r;
    }
  }
  if (s->max_sessions != 0) {
    t->sessions = ghcli_sessions_create(t->alloc, s->max_sessions);
    if (t->sessions == NULL) {
      return GHCLI_ERR_OOM;
    }
  }
  t->endpoints =
      gcu_allocator_calloc(t->alloc, (s->identity_count + 1) * PROTOCOLS, sizeof *t->endpoints);
  if (t->endpoints == NULL) {
    return GHCLI_ERR_OOM;
  }
  t->count = (s->identity_count + 1) * PROTOCOLS;
  for (size_t i = 0; i < t->count && r == GHCLI_OK; i++) {
    r = make_endpoint(t, s,
        i < PROTOCOLS ? NULL : &s->identities[i / PROTOCOLS - 1],
        (GHCLI_Protocol)(i % PROTOCOLS), &t->endpoints[i], why);
  }
  return r;
}

GHCLI_Result ghcli_tls_create(const GHCLI_TlsSettings * settings,
    const GHCLI_TlsMaking * with, GHCLI_Tls ** out_tls, const char ** out_why) {
  *out_tls = NULL;
  if (settings->trust == GHCLI_TLS_NONE) {
    return GHCLI_OK;
  }
  if (settings->trust != GHCLI_TLS_TRUST_SYSTEM &&
      settings->trust != GHCLI_TLS_TRUST_GIVEN) {
    *out_why = "trust is none of its values";
    return GHCLI_ERR_INVALID;
  }
  const GHCLI_Allocator * alloc = gnio_budget_allocator(with->budget);
  GHCLI_Tls * t = gcu_allocator_calloc(alloc, 1, sizeof *t);
  if (t == NULL) {
    return GHCLI_ERR_OOM;
  }
  t->alloc = alloc;
  const GHCLI_Result r = make(t, settings, with, out_why);
  if (r != GHCLI_OK) {
    (void)ghcli_tls_destroy(t); // Nothing used it, so all of it goes.
    return r;
  }
  *out_tls = t;
  return GHCLI_OK;
}

int ghcli_tls_destroy(GHCLI_Tls * t) {
  if (t == NULL) {
    return 1;
  }
  int whole = 1;
  for (size_t i = 0; i < t->count; i++) {
    Endpoint * e = &t->endpoints[i];
    if (gnio_tls_endpoint_destroy(e->net, NULL) != GNIO_OK) {
      whole = 0;
      continue;
    }
    e->net = NULL;
    gcu_allocator_free(t->alloc, e->host);
    e->host = NULL;
  }
  if (!whole || (t->fetcher != NULL && gcfetch_quiesce(t->fetcher) != 0)) {
    return 0;
  }
  if (gcfetch_destroy(t->fetcher, NULL) != GCFETCH_OK) {
    return 0;
  }
  ghcli_sessions_destroy(t->sessions);
  if (t->evidence_ref != NULL) {
    (void)gnio_tls_ref_release(t->evidence_ref);
  }
  gcert_revstore_free(t->evidence);
  if (t->trust != NULL) {
    (void)gnio_tls_ref_release(t->trust);
  }
  gcert_trust_free(t->roots);
  gcu_allocator_free(t->alloc, t->endpoints);
  gcu_allocator_free(t->alloc, t);
  return 1;
}

// ---- Using it -------------------------------------------------------------------------

static int fits(const Endpoint * e, const GHCLI_Url * url) {
  if (e->port != url->port) {
    return 0;
  }
  const char * host = url->host;
  size_t len = url->host_len;
  if (len > 1 && host[len - 1] == '.' && url->host_kind == GHCLI_HOST_NAME) {
    len--; // the same name, written to its root
  }
  const char * want = e->host;
  if (want[0] == '*') {
    const char * dot = url->host_kind == GHCLI_HOST_NAME ? memchr(host, '.', len) : NULL;
    if (dot == NULL || dot == host) {
      return 0;
    }
    want++;
    len -= (size_t)(dot - host);
    host = dot;
  }
  return strlen(want) == len && memcmp(want, host, len) == 0;
}

size_t ghcli_tls_choose(
    const GHCLI_Tls * t, const GHCLI_Url * url, GHCLI_Protocol protocol) {
  const size_t identities = t->count / PROTOCOLS;
  size_t which = 0;
  if (url == NULL) {
    which = 0;
  } else if (t->choose != NULL) {
    const size_t chosen = t->choose(t->choose_user, url);
    which = chosen < identities - 1 ? chosen + 1 : 0;
  } else {
    for (size_t i = 1; i < identities && which == 0; i++) {
      which = fits(&t->endpoints[i * PROTOCOLS], url) ? i : 0;
    }
  }
  return which * PROTOCOLS + (size_t)protocol;
}

GNIO_TlsEndpoint * ghcli_tls_endpoint(const GHCLI_Tls * t, size_t number) {
  return t->endpoints[number].net;
}

GHCLI_Sessions * ghcli_tls_sessions(const GHCLI_Tls * t) {
  return t->sessions;
}

GHCLI_Cause ghcli_tls_cause(GTLS_Result failure) {
  switch (failure) {
  case GTLS_ERR_OOM:
    return GHCLI_CAUSE_MEMORY;
  case GTLS_ERR_INTERNAL:
    return GHCLI_CAUSE_INTERNAL;
  case GTLS_ERR_CERT_HOST:
    return GHCLI_CAUSE_CERT_NAME;
  case GTLS_ERR_CERT_EXPIRED:
    return GHCLI_CAUSE_CERT_EXPIRED;
  case GTLS_ERR_CERT_NOT_YET_VALID:
    return GHCLI_CAUSE_CERT_NOT_YET_VALID;
  case GTLS_ERR_CERT_ISSUER:
    return GHCLI_CAUSE_CERT_ISSUER;
  case GTLS_ERR_CERT_REVOKED:
    return GHCLI_CAUSE_CERT_REVOKED;
  case GTLS_ERR_CERT_UNCHECKED:
    return GHCLI_CAUSE_CERT_UNCHECKED;
  case GTLS_ERR_CERT_PURPOSE:
  case GTLS_ERR_CERT_INVALID:
  case GTLS_ERR_CERT_STATUS:
    return GHCLI_CAUSE_CERT_INVALID;
  case GTLS_ERR_POLICY:
    return GHCLI_CAUSE_CERT_POLICY;
  default:
    return GHCLI_CAUSE_TLS;
  }
}

void ghcli_tls_report(const GNIO_Conn * conn, GHCLI_TlsReport * out) {
  memset(out, 0, sizeof *out);
  if (!gnio_conn_is_tls(conn)) {
    return;
  }
  out->version = gnio_conn_tls_version(conn);
  out->suite = gnio_conn_tls_suite(conn);
  out->resumed = gnio_conn_tls_resumed(conn);
  (void)gnio_conn_tls_client_auth(conn, &out->client_auth, NULL);
  GTLS_RevocationReport revocation;
  if (gnio_conn_tls_revocation(conn, &revocation) == GTLS_OK) {
    out->revocation = revocation.summary;
  }
  out->failure = gnio_conn_tls_failure(conn);
  out->alert_sent = gnio_conn_tls_alert(conn);
  out->alert_received = gnio_conn_tls_peer_alert(conn);
}

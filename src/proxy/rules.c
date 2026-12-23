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
 * Which proxy, by rules like those of the environment's variables (proxy.h).
 *
 * No standard says what the variables mean. What programs agree on is done here, and
 * where they differ, what sends the least to a place that was not meant.
 */

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/cutil/allocator.h>

#include <stdlib.h>
#include <string.h>

#include "proxy.h"

/** What goes without a proxy. */
typedef struct Exception {
  struct Exception * next;
  uint16_t port;       // 0 for every one
  int is_name;
  // A name, without a last dot;
  size_t len;
  const char * name;
  // or a network.
  int is_ipv4;
  unsigned bits;       // of `address` that say which
  uint8_t address[16];
  char text[];
} Exception;

struct GHCLI_ProxyRules {
  const GHCLI_Allocator * allocator;
  GHCLI_ProxyChain * https;
  GHCLI_ProxyChain * http;
  int everywhere; // the exception
  Exception * exceptions;
};

// ---- Where to -------------------------------------------------------------------------------

typedef struct Place {
  int is_name;
  size_t len; // of the name, without a last dot
  int is_ipv4;
  uint8_t address[16];
} Place;

// An IPv4 address in IPv6's clothes is the IPv4 address.
static Place place_of(const GHCLI_Url * u) {
  static const uint8_t mapped[12] = {[10] = 0xFF, [11] = 0xFF};
  Place p = {.is_name = u->host_kind == GHCLI_HOST_NAME, .len = u->host_len};
  if (p.is_name) {
    p.len -= p.len > 1 && u->host[p.len - 1] == '.';
  } else if (u->host_kind == GHCLI_HOST_IPV4) {
    p.is_ipv4 = 1;
    memcpy(p.address, u->address, 4);
  } else if (memcmp(u->address, mapped, sizeof mapped) == 0) {
    p.is_ipv4 = 1;
    memcpy(p.address, u->address + 12, 4);
  } else {
    memcpy(p.address, u->address, 16);
  }
  return p;
}

static int ends_with(const char * host, size_t len, const char * name, size_t n) {
  return len >= n && memcmp(host + len - n, name, n) == 0 &&
      (len == n || host[len - n - 1] == '.');
}

static int is_here(const GHCLI_Url * u, const Place * p) {
  static const uint8_t loopback[16] = {[15] = 1};
  return p->is_name ? ends_with(u->host, p->len, "localhost", 9)
      : p->is_ipv4  ? p->address[0] == 127
                    : memcmp(p->address, loopback, 16) == 0;
}

static int is_in(const Exception * e, const Place * p) {
  if (e->is_ipv4 != p->is_ipv4) {
    return 0;
  }
  const unsigned whole = e->bits / 8;
  const unsigned rest = e->bits % 8;
  return memcmp(e->address, p->address, whole) == 0 &&
      (rest == 0 ||
          ((e->address[whole] ^ p->address[whole]) >> (8 - rest)) == 0);
}

const GHCLI_ProxyChain * ghcli_proxy_rules_choose(void * rules, const GHCLI_Url * url) {
  const GHCLI_ProxyRules * r = rules;
  if (r == NULL || url == NULL || r->everywhere) {
    return NULL;
  }
  const Place p = place_of(url);
  if (is_here(url, &p)) {
    return NULL;
  }
  for (const Exception * e = r->exceptions; e != NULL; e = e->next) {
    if ((e->port == 0 || e->port == url->port) && e->is_name == p.is_name &&
        (p.is_name ? ends_with(url->host, p.len, e->name, e->len) : is_in(e, &p))) {
      return NULL;
    }
  }
  return url->scheme == GHCLI_SCHEME_HTTPS ? r->https : r->http;
}

// ---- What is excepted -------------------------------------------------------------------------

// A number of at most @p max that is all of the text. 0 when it is none.
static int number(const char * text, size_t len, uint32_t max, uint32_t * out) {
  uint32_t n = 0;
  for (size_t i = 0; i < len; i++) {
    if (text[i] < '0' || text[i] > '9' || n > max) {
      return 0;
    }
    n = n * 10 + (uint32_t)(text[i] - '0');
  }
  *out = n;
  return len > 0 && n <= max;
}

static const char * last(const char * text, size_t len, char c) {
  while (len > 0 && text[len - 1] != c) {
    len--;
  }
  return len > 0 ? text + len - 1 : NULL;
}

// Read one of them. ::GHCLI_ERR_INVALID for what is none.
static GHCLI_Result except(GHCLI_ProxyRules * r, const char * text, size_t len) {
  if (len == 1 && text[0] == '*') {
    r->everywhere = 1;
    return GHCLI_OK;
  }
  uint32_t port = 0;
  uint32_t bits = 0;
  // Two colons and no bracket are an IPv6 address; one is a port's.
  const char * colon = last(text, len, ':');
  const char * bracket = last(text, len, ']');
  if (colon != NULL && (bracket ? colon > bracket : colon == memchr(text, ':', len))) {
    if (!number(colon + 1, len - (size_t)(colon + 1 - text), 65535, &port) ||
        port == 0) {
      return GHCLI_ERR_INVALID;
    }
    len = (size_t)(colon - text);
  }
  const char * slash = memchr(text, '/', len);
  if (slash != NULL) {
    if (!number(slash + 1, len - (size_t)(slash + 1 - text), 128, &bits)) {
      return GHCLI_ERR_INVALID;
    }
    len = (size_t)(slash - text);
  }
  if (len > 1 && text[0] == '*' && text[1] == '.') {
    text++;
    len--;
  }
  if (len > 1 && text[0] == '.') {
    text++;
    len--;
  }
  // The URL reader knows what a host is, and how it is written in ASCII.
  const int bare = len > 0 && text[0] != '[' && memchr(text, ':', len) != NULL;
  if (len == 0 || len > 1024 || memchr(text, '?', len) != NULL ||
      memchr(text, '#', len) != NULL) {
    return GHCLI_ERR_INVALID;
  }
  char url[1024 + 16] = "http://[";
  size_t at = bare ? 8 : 7;
  memcpy(url + at, text, len);
  at += len;
  if (bare) {
    url[at++] = ']';
  }
  url[at++] = '/';
  GHCLI_Url * u = NULL;
  const GHCLI_Result read = ghcli_url_parse(url, at, r->allocator, &u);
  if (read != GHCLI_OK) {
    return read;
  }
  const Place p = place_of(u);
  const unsigned written = u->host_kind == GHCLI_HOST_IPV6 ? 128 : 32;
  const unsigned most = p.is_ipv4 ? 32 : 128;
  if (slash != NULL && (p.is_name || bits > written || bits < written - most)) {
    ghcli_url_free(u);
    return GHCLI_ERR_INVALID;
  }
  Exception * e = gcu_allocator_calloc(r->allocator, 1, sizeof *e + p.len + 1);
  if (e != NULL) {
    e->port = (uint16_t)port;
    e->is_name = p.is_name;
    e->len = p.len;
    memcpy(e->text, u->host, p.len);
    e->name = e->text;
    e->is_ipv4 = p.is_ipv4;
    e->bits = slash ? bits - (written - most) : most;
    memcpy(e->address, p.address, sizeof e->address);
    e->next = r->exceptions;
    r->exceptions = e;
  }
  ghcli_url_free(u);
  return e ? GHCLI_OK : GHCLI_ERR_OOM;
}

static GHCLI_Result except_all(GHCLI_ProxyRules * r, const char * text) {
  static const char between[] = ", \t\r\n";
  for (;;) {
    text += strspn(text, between);
    const size_t len = strcspn(text, between);
    if (len == 0) {
      return GHCLI_OK;
    }
    if (except(r, text, len) == GHCLI_ERR_OOM) {
      return GHCLI_ERR_OOM;
    }
    text += len;
  }
}

// ---- The rules ----------------------------------------------------------------------------------

void ghcli_proxy_rules_free(GHCLI_ProxyRules * r) {
  if (r == NULL) {
    return;
  }
  while (r->exceptions != NULL) {
    Exception * e = r->exceptions;
    r->exceptions = e->next;
    gcu_allocator_free(r->allocator, e);
  }
  ghcli_proxy_chain_release(r->https);
  ghcli_proxy_chain_release(r->http);
  gcu_allocator_free(r->allocator, r);
}

static GHCLI_Result read_chain(
    GHCLI_ProxyRules * r, const char * text, GHCLI_ProxyChain ** out) {
  return text == NULL || text[0] == '\0'
      ? GHCLI_OK
      : ghcli_proxy_chain_parse(text, strlen(text), r->allocator, out);
}

GHCLI_Result ghcli_proxy_rules_create(const GHCLI_Allocator * allocator,
    const GHCLI_ProxyTexts * texts, GHCLI_ProxyRules ** out_rules,
    const char ** out_problem) {
  const char * unread;
  const char ** why = out_problem ? out_problem : &unread;
  *why = NULL;
  if (texts == NULL || out_rules == NULL) {
    return GHCLI_ERR_INVALID;
  }
  const GHCLI_Allocator * a = allocator ? allocator : ghcli_allocator_default();
  GHCLI_ProxyRules * r = gcu_allocator_calloc(a, 1, sizeof *r);
  if (r == NULL) {
    return GHCLI_ERR_OOM;
  }
  r->allocator = a;
  GHCLI_ProxyChain * all = NULL; // read also where nothing needs it, to say it is wrong
  const char * problem = "https";
  GHCLI_Result result = read_chain(r, texts->https, &r->https);
  if (result == GHCLI_OK) {
    problem = "http";
    result = read_chain(r, texts->http, &r->http);
  }
  if (result == GHCLI_OK) {
    problem = "all";
    result = read_chain(r, texts->all, &all);
  }
  if (result == GHCLI_OK) {
    r->https = texts->https ? r->https : ghcli_proxy_chain_ref(all);
    r->http = texts->http ? r->http : ghcli_proxy_chain_ref(all);
    result = texts->none ? except_all(r, texts->none) : GHCLI_OK;
  }
  ghcli_proxy_chain_release(all);
  if (result != GHCLI_OK) {
    *why = result == GHCLI_ERR_OOM ? NULL : problem;
    ghcli_proxy_rules_free(r);
    return result;
  }
  *out_rules = r;
  return GHCLI_OK;
}

static const char * variable(const char * lower, const char * upper) {
  const char * text = getenv(lower);
  return text != NULL ? text : getenv(upper);
}

GHCLI_Result ghcli_proxy_from_env(const GHCLI_Allocator * allocator,
    GHCLI_ProxyRules ** out_rules, const char ** out_problem) {
  const char * unread;
  const char ** why = out_problem ? out_problem : &unread;
  GHCLI_ProxyTexts texts = {.https = variable("https_proxy", "HTTPS_PROXY"),
      .http = getenv("http_proxy"),
      .all = variable("all_proxy", "ALL_PROXY"),
      .none = variable("no_proxy", "NO_PROXY")};
#ifdef _WIN32
  // RFC 3875 section 4.1.12 has it in every CGI program.
  if (getenv("REQUEST_METHOD") != NULL) {
    texts.http = NULL;
  }
#endif
  const GHCLI_Result r = ghcli_proxy_rules_create(allocator, &texts, out_rules, why);
  if (*why != NULL) {
    *why = strcmp(*why, "https") == 0 ? "https_proxy"
        : strcmp(*why, "http") == 0   ? "http_proxy"
                                      : "all_proxy";
  }
  return r;
}

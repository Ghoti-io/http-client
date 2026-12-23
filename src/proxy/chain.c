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
 * A chain of proxies: made, read from a URL, and held (proxy.h).
 */

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/security/secret.h>

#include <stdio.h>
#include <string.h>

#include "../auth/auth.h"
#include "proxy.h"

/** What a URL's host can be, with room for more than there is. */
#define HOST_MAX 1024u

struct GHCLI_ProxyChain {
  const GHCLI_Allocator * allocator;
  GCU_Atomic_Int refs;
  size_t count;
  GHCLI_ChainProxy list[GHCLI_PROXIES_MAX];
};

static void free_secret(const GHCLI_Allocator * a, char * text) {
  if (text != NULL) {
    (void)gsec_wipe(text, strlen(text));
    gcu_allocator_free(a, text);
  }
}

static void free_chain(GHCLI_ProxyChain * c) {
  const GHCLI_Allocator * a = c->allocator;
  for (size_t i = 0; i < c->count; i++) {
    ghcli_url_free(c->list[i].url);
    ghcli_credentials_release(c->list[i].store);
    free_secret(a, c->list[i].username);
    free_secret(a, c->list[i].password);
  }
  gcu_allocator_free(a, c);
}

// A host and a port as a URL, whose reader says what a host may be.
static GHCLI_Result make_url(const GHCLI_Proxy * p, uint16_t port,
    const GHCLI_Allocator * a, GHCLI_Url ** out_url) {
  const size_t len = p->host ? strlen(p->host) : 0;
  if (len == 0 || len > HOST_MAX || strpbrk(p->host, "/\\?#@ ") != NULL) {
    return GHCLI_ERR_INVALID;
  }
  const int bare = p->host[0] != '[' && strchr(p->host, ':') != NULL;
  char text[HOST_MAX + 32];
  const int n = snprintf(text, sizeof text, "%s://%s%s%s:%u/",
      p->kind == GHCLI_PROXY_HTTPS ? "https" : "http", bare ? "[" : "", p->host,
      bare ? "]" : "", (unsigned)port);
  return ghcli_url_parse(text, (size_t)n, a, out_url);
}

static GHCLI_Result copy(const GHCLI_Allocator * a, const char * text, char ** out) {
  const size_t len = strlen(text);
  *out = gcu_allocator_malloc(a, len + 1);
  if (*out == NULL) {
    return GHCLI_ERR_OOM;
  }
  memcpy(*out, text, len + 1);
  return GHCLI_OK;
}

static int fits_socks(const char * text) {
  const size_t len = strlen(text);
  return len >= 1 && len <= 255;
}

static GHCLI_Result add_who(
    const GHCLI_Proxy * p, const GHCLI_Allocator * a, GHCLI_ChainProxy * to) {
  if ((p->username == NULL) != (p->password == NULL)) {
    return GHCLI_ERR_INVALID;
  }
  if (p->kind == GHCLI_PROXY_SOCKS5) {
    if (p->token != NULL ||
        (p->username != NULL &&
            (!fits_socks(p->username) || !fits_socks(p->password)))) {
      return GHCLI_ERR_INVALID;
    }
    const GHCLI_Result r =
        p->username ? copy(a, p->username, &to->username) : GHCLI_OK;
    return r == GHCLI_OK && p->password ? copy(a, p->password, &to->password) : r;
  }
  if (p->username == NULL && p->token == NULL) {
    return GHCLI_OK;
  }
  const GHCLI_Credential c = {.origin = to->url,
      .username = p->username,
      .password = p->password,
      .token = p->token,
      .ahead = p->ahead,
      .allow_old_digest = p->allow_old_digest};
  const GHCLI_Result r = ghcli_credentials_create(a, &to->store);
  return r == GHCLI_OK ? ghcli_credentials_add(to->store, &c) : r;
}

static GHCLI_Result add(GHCLI_ProxyChain * c, const GHCLI_Proxy * p) {
  uint16_t port = p->port;
  switch (p->kind) {
  case GHCLI_PROXY_HTTP:
    port = port ? port : 80;
    break;
  case GHCLI_PROXY_HTTPS:
    port = port ? port : 443;
    break;
  case GHCLI_PROXY_SOCKS5:
    port = port ? port : 1080;
    break;
  default:
    return GHCLI_ERR_INVALID;
  }
  GHCLI_ChainProxy * to = &c->list[c->count++]; // freed with it, however far this comes
  to->kind = p->kind;
  const GHCLI_Result r = make_url(p, port, c->allocator, &to->url);
  return r == GHCLI_OK ? add_who(p, c->allocator, to) : r;
}

GHCLI_Result ghcli_proxy_chain_create(const GHCLI_Allocator * allocator,
    const GHCLI_Proxy * proxies, size_t count, GHCLI_ProxyChain ** out_chain) {
  if (out_chain == NULL || proxies == NULL || count < 1 || count > GHCLI_PROXIES_MAX) {
    return GHCLI_ERR_INVALID;
  }
  const GHCLI_Allocator * a = allocator ? allocator : ghcli_allocator_default();
  GHCLI_ProxyChain * c = gcu_allocator_calloc(a, 1, sizeof *c);
  if (c == NULL) {
    return GHCLI_ERR_OOM;
  }
  c->allocator = a;
  gcu_atomic_int_init(&c->refs, 1);
  for (size_t i = 0; i < count; i++) {
    const GHCLI_Result r = add(c, &proxies[i]);
    if (r != GHCLI_OK) {
      free_chain(c);
      return r;
    }
  }
  *out_chain = c;
  return GHCLI_OK;
}

GHCLI_ProxyChain * ghcli_proxy_chain_ref(const GHCLI_ProxyChain * chain) {
  // It never changes but for its count, which is no part of what it says.
  GHCLI_ProxyChain * c = (GHCLI_ProxyChain *)(uintptr_t)chain;
  if (c != NULL) {
    (void)gcu_atomic_int_fetch_add(&c->refs, 1);
  }
  return c;
}

void ghcli_proxy_chain_release(GHCLI_ProxyChain * c) {
  if (c != NULL && gcu_atomic_int_fetch_sub(&c->refs, 1) == 1) {
    free_chain(c);
  }
}

size_t ghcli_proxy_chain_count(const GHCLI_ProxyChain * c) {
  return c->count;
}

const GHCLI_ChainProxy * ghcli_proxy_chain_at(const GHCLI_ProxyChain * c, size_t i) {
  return &c->list[i];
}

int ghcli_proxy_chain_needs_tls(const GHCLI_ProxyChain * c) {
  for (size_t i = 0; i < c->count; i++) {
    if (c->list[i].kind == GHCLI_PROXY_HTTPS) {
      return 1;
    }
  }
  return 0;
}

// ---- As a URL ------------------------------------------------------------------------------

static int is_letter(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static int nibble(char c) {
  return c >= '0' && c <= '9' ? c - '0'
      : c >= 'a' && c <= 'f'  ? c - 'a' + 10
      : c >= 'A' && c <= 'F'  ? c - 'A' + 10
                              : -1;
}

// Undo percent-encoding into @p out, which has room for as much and a zero. NULL when it is
// malformed or has a zero octet; else where the next text may begin.
static char * decode(const char * text, size_t len, char * out) {
  for (size_t i = 0; i < len; i++) {
    char c = text[i];
    if (c == '%') {
      const int high = len - i > 2 ? nibble(text[i + 1]) : -1;
      const int low = len - i > 2 ? nibble(text[i + 2]) : -1;
      if (high < 0 || low < 0) {
        return NULL;
      }
      c = (char)(high * 16 + low);
      i += 2;
    }
    if (c == '\0') {
      return NULL;
    }
    *out++ = c;
  }
  *out++ = '\0';
  return out;
}

// Which kind the scheme is, whose end is @p len. 0 for none of them.
static int kind_of(const char * scheme, size_t len) {
  static const struct {
    const char * name;
    GHCLI_ProxyKind kind;
  } all[] = {{"http", GHCLI_PROXY_HTTP}, {"https", GHCLI_PROXY_HTTPS},
      {"socks5", GHCLI_PROXY_SOCKS5}, {"socks5h", GHCLI_PROXY_SOCKS5}};
  for (size_t i = 0; i < sizeof all / sizeof *all; i++) {
    size_t n = 0;
    while (n < len && all[i].name[n] != '\0' &&
        (is_letter(scheme[n]) ? (char)(scheme[n] | 0x20) : scheme[n]) ==
            all[i].name[n]) {
      n++;
    }
    if (n == len && all[i].name[n] == '\0') {
      return (int)all[i].kind;
    }
  }
  return 0;
}

// The port after the host, if there is one. 0 when it is no port.
static int take_port(char * host, uint16_t * out_port) {
  char * end = host[0] == '[' ? strchr(host, ']') : NULL;
  char * colon = strchr(end ? end : host, ':');
  if (colon == NULL) {
    return 1;
  }
  uint32_t port = 0;
  const char * p = colon + 1;
  for (; *p >= '0' && *p <= '9' && port <= 65535; p++) {
    port = port * 10 + (uint32_t)(*p - '0');
  }
  *colon = '\0';
  *out_port = (uint16_t)port;
  // A colon with nothing after it says the default (RFC 3986 section 3.2.3).
  return *p == '\0' && port <= 65535 && (port > 0 || p == colon + 1);
}

// @p room is for as much as the text and three zeros.
static GHCLI_Result read_url(const char * at, size_t len, char * room,
    const GHCLI_Allocator * a, GHCLI_ProxyChain ** out_chain) {
  GHCLI_Proxy p = {.kind = GHCLI_PROXY_HTTP};
  for (size_t i = 0; i + 2 < len; i++) {
    if (memcmp(at + i, "://", 3) == 0) {
      const int kind = kind_of(at, i);
      if (kind == 0) {
        return GHCLI_ERR_UNSUPPORTED;
      }
      p.kind = (GHCLI_ProxyKind)kind;
      at += i + 3;
      len -= i + 3;
      break;
    }
    if (!is_letter(at[i]) && !(i > 0 && at[i] >= '0' && at[i] <= '9')) {
      break; // no scheme, and what follows may be a password
    }
  }
  if (len > 0 && at[len - 1] == '/') {
    len--;
  }
  size_t host = len;
  while (host > 0 && at[host - 1] != '@') {
    host--;
  }
  char * next = room;
  if (host > 0) {
    const size_t who = host - 1;
    const char * colon = memchr(at, ':', who);
    const size_t name = colon ? (size_t)(colon - at) : who;
    p.username = next;
    next = memchr(at, '/', who) ? NULL : decode(at, name, next);
    if (next != NULL) {
      p.password = next;
      next = colon ? decode(colon + 1, who - name - 1, next) : decode("", 0, next);
    }
    if (next == NULL) {
      return GHCLI_ERR_INVALID;
    }
  }
  if (memchr(at + host, '\0', len - host) != NULL) {
    return GHCLI_ERR_INVALID;
  }
  memcpy(next, at + host, len - host);
  next[len - host] = '\0';
  p.host = next;
  return take_port(next, &p.port) ? ghcli_proxy_chain_create(a, &p, 1, out_chain)
                                  : GHCLI_ERR_INVALID;
}

GHCLI_Result ghcli_proxy_chain_parse(const char * text, size_t len,
    const GHCLI_Allocator * allocator, GHCLI_ProxyChain ** out_chain) {
  if (text == NULL || len == 0 || len > GHCLI_URL_MAX || out_chain == NULL) {
    return GHCLI_ERR_INVALID;
  }
  const GHCLI_Allocator * a = allocator ? allocator : ghcli_allocator_default();
  const size_t size = len + 3; // no part of the text is copied twice
  char * room = gcu_allocator_calloc(a, 1, size);
  if (room == NULL) {
    return GHCLI_ERR_OOM;
  }
  const GHCLI_Result r = read_url(text, len, room, a, out_chain);
  (void)gsec_wipe(room, size);
  gcu_allocator_free(a, room);
  return r;
}

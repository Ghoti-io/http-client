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
 * Digest computed (RFC 7616 section 3.4). MD5 is here because servers ask for it; it is
 * only used for a credential that allows it.
 */

#include <ghoti.io/http-client/macros.h>

#include "auth.h"

#include <ghoti.io/security/md5.h>
#include <ghoti.io/security/secret.h>
#include <ghoti.io/security/sha256.h>
#include <ghoti.io/security/sha512_256.h>

#include <stdio.h>
#include <string.h>

typedef struct Hash {
  GHCLI_DigestHash which;
  union {
    GSEC_Md5 md5;
    GSEC_Sha256 sha256;
    GSEC_Sha512_256 sha512_256;
  } u;
} Hash;

static void start(Hash * h, GHCLI_DigestHash which) {
  h->which = which;
  switch (which) {
  case GHCLI_DIGEST_MD5:
    (void)gsec_md5_init(&h->u.md5);
    break;
  case GHCLI_DIGEST_SHA256:
    (void)gsec_sha256_init(&h->u.sha256);
    break;
  case GHCLI_DIGEST_SHA512_256:
    (void)gsec_sha512_256_init(&h->u.sha512_256);
    break;
  }
}

static void add(Hash * h, const void * data, size_t len) {
  if (len == 0) {
    return;
  }
  switch (h->which) {
  case GHCLI_DIGEST_MD5:
    (void)gsec_md5_update(&h->u.md5, data, len);
    break;
  case GHCLI_DIGEST_SHA256:
    (void)gsec_sha256_update(&h->u.sha256, data, len);
    break;
  case GHCLI_DIGEST_SHA512_256:
    (void)gsec_sha512_256_update(&h->u.sha512_256, data, len);
    break;
  }
}

static void add_text(Hash * h, const char * text) {
  add(h, text, strlen(text));
}

// A colon, and @p text.
static void add_next(Hash * h, const char * text) {
  add(h, ":", 1);
  add_text(h, text);
}

void ghcli_auth_hex(const uint8_t * data, size_t len, char * out) {
  static const char digits[] = "0123456789abcdef";
  for (size_t i = 0; i < len; i++) {
    out[2 * i] = digits[data[i] >> 4];
    out[2 * i + 1] = digits[data[i] & 15];
  }
  out[2 * len] = '\0';
}

static void end(Hash * h, char out[GHCLI_DIGEST_HEX]) {
  unsigned char raw[32];
  size_t len = sizeof raw;
  switch (h->which) {
  case GHCLI_DIGEST_MD5:
    (void)gsec_md5_final(&h->u.md5, raw);
    len = 16;
    break;
  case GHCLI_DIGEST_SHA256:
    (void)gsec_sha256_final(&h->u.sha256, raw);
    break;
  case GHCLI_DIGEST_SHA512_256:
    (void)gsec_sha512_256_final(&h->u.sha512_256, raw);
    break;
  }
  ghcli_auth_hex(raw, len, out);
  (void)gsec_wipe(raw, sizeof raw);
  (void)gsec_wipe(h, sizeof *h);
}

void ghcli_digest_userhash(GHCLI_DigestHash hash, const char * username,
    const char * realm, char out[GHCLI_DIGEST_HEX]) {
  Hash h;
  start(&h, hash);
  add_text(&h, username);
  add_next(&h, realm);
  end(&h, out);
}

// KD(H(A1), ...) with the A2 that begins with @p method.
static void respond(const GHCLI_DigestFacts * f, const char a1[GHCLI_DIGEST_HEX],
    const char * method, size_t method_len, char out[GHCLI_DIGEST_HEX]) {
  char a2[GHCLI_DIGEST_HEX];
  char body[GHCLI_DIGEST_HEX];
  Hash h;
  if (f->qop == GHCLI_DIGEST_AUTH_INT) {
    start(&h, f->hash);
    add(&h, f->body, f->body_len);
    end(&h, body);
  }
  start(&h, f->hash);
  add(&h, method, method_len);
  add(&h, ":", 1);
  add(&h, f->target, f->target_len);
  if (f->qop == GHCLI_DIGEST_AUTH_INT) {
    add_next(&h, body);
  }
  end(&h, a2);
  start(&h, f->hash);
  add_text(&h, a1);
  add_next(&h, f->nonce);
  if (f->qop != GHCLI_DIGEST_NO_QOP) {
    char nc[9];
    (void)snprintf(nc, sizeof nc, "%08x", (unsigned)f->nc);
    add_next(&h, nc);
    add_next(&h, f->cnonce);
    add_next(&h, f->qop == GHCLI_DIGEST_AUTH_INT ? "auth-int" : "auth");
  }
  add_next(&h, a2);
  end(&h, out);
}

void ghcli_digest_compute(const GHCLI_DigestFacts * f,
    char out_response[GHCLI_DIGEST_HEX], char out_rspauth[GHCLI_DIGEST_HEX]) {
  char a1[GHCLI_DIGEST_HEX];
  Hash h;
  start(&h, f->hash);
  add_text(&h, f->username);
  add_next(&h, f->realm);
  add_next(&h, f->password);
  end(&h, a1);
  if (f->session) {
    start(&h, f->hash);
    add_text(&h, a1);
    add_next(&h, f->nonce);
    add_next(&h, f->cnonce);
    end(&h, a1);
  }
  respond(f, a1, f->method, f->method_len, out_response);
  out_rspauth[0] = '\0';
  if (f->qop != GHCLI_DIGEST_AUTH_INT) {
    respond(f, a1, "", 0, out_rspauth);
  }
  (void)gsec_wipe(a1, sizeof a1);
}

// Whether a comma-separated list has the word.
static int lists(const char * list, const char * word) {
  const size_t len = strlen(word);
  while (*list != '\0') {
    list += strspn(list, ", \t");
    const size_t n = strcspn(list, ", \t");
    if (n == len) {
      size_t i = 0;
      while (i < n && (list[i] | 0x20) == (word[i] | 0x20)) {
        i++;
      }
      if (i == n) {
        return 1;
      }
    }
    list += n;
  }
  return 0;
}

int ghcli_digest_terms(
    const GHCLI_Challenges * c, size_t index, GHCLI_DigestTerms * out) {
  static const struct {
    const char * name;
    GHCLI_DigestHash hash;
    int session;
  } names[] = {{"MD5", GHCLI_DIGEST_MD5, 0}, {"MD5-sess", GHCLI_DIGEST_MD5, 1},
      {"SHA-256", GHCLI_DIGEST_SHA256, 0}, {"SHA-256-sess", GHCLI_DIGEST_SHA256, 1},
      {"SHA-512-256", GHCLI_DIGEST_SHA512_256, 0},
      {"SHA-512-256-sess", GHCLI_DIGEST_SHA512_256, 1}};
  if (strcmp(c->list[index].scheme, "digest") != 0 ||
      ghcli_challenge_param(c, index, "realm") == NULL ||
      ghcli_challenge_param(c, index, "nonce") == NULL) {
    return 0;
  }
  const char * name = ghcli_challenge_param(c, index, "algorithm");
  const char * qop = ghcli_challenge_param(c, index, "qop");
  const char * userhash = ghcli_challenge_param(c, index, "userhash");
  const char * stale = ghcli_challenge_param(c, index, "stale");
  *out = (GHCLI_DigestTerms){.auth = qop != NULL && lists(qop, "auth"),
      .auth_int = qop != NULL && lists(qop, "auth-int"),
      .userhash = userhash != NULL && ghcli_auth_is(userhash, "true"),
      .stale = stale != NULL && ghcli_auth_is(stale, "true")};
  if (qop != NULL && !out->auth && !out->auth_int) {
    return 0;
  }
  for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
    if (ghcli_auth_is(name ? name : "MD5", names[i].name)) {
      out->hash = names[i].hash;
      out->session = names[i].session;
      // A session's key is made of a cnonce, which is sent only with a qop.
      return !out->session || qop != NULL;
    }
  }
  return 0;
}

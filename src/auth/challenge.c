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
 * Challenges read (RFC 9110 section 11.6.1). A field is a list of challenges and each of
 * them a list of parameters, with the same comma for both: what follows one is a
 * parameter when it is a token and an `=`, and a new challenge otherwise.
 */

#include <ghoti.io/http-client/macros.h>

#include "auth.h"

#include <ghoti.io/cutil/allocator.h>

#include <string.h>

static char lower(char c) {
  return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
}

static int is_alnum(char c) {
  return (c >= '0' && c <= '9') || (lower(c) >= 'a' && lower(c) <= 'z');
}

static int is_token(char c) {
  return is_alnum(c) || (c != '\0' && strchr("!#$%&'*+-.^_`|~", c) != NULL);
}

static int is_token68(char c) {
  return is_alnum(c) || (c != '\0' && strchr("-._~+/", c) != NULL);
}

int ghcli_auth_is_token(char c) {
  return is_token(c);
}

int ghcli_auth_is(const char * a, const char * b) {
  size_t i = 0;
  while (a[i] != '\0' && lower(a[i]) == lower(b[i])) {
    i++;
  }
  return lower(a[i]) == lower(b[i]);
}

// Values end with a zero, which is in none of the sets above, so looking at `*at` needs no
// care for the end.
typedef struct Reader {
  const char * at;
  char * to;
  GHCLI_Challenges * out;
} Reader;

static void skip_blank(Reader * r) {
  while (*r->at == ' ' || *r->at == '\t') {
    r->at++;
  }
}

static void skip_commas(Reader * r) {
  while (*r->at == ' ' || *r->at == '\t' || *r->at == ',') {
    r->at++;
  }
}

// What was put, ended.
static const char * ended(Reader * r, char * from) {
  *r->to++ = '\0';
  return from;
}

// NULL when there is none here.
static const char * word(Reader * r, int (*is)(char), int as_lower) {
  char * from = r->to;
  while (is(*r->at)) {
    *r->to++ = as_lower ? lower(*r->at) : *r->at;
    r->at++;
  }
  return r->to == from ? NULL : ended(r, from);
}

static const char * value(Reader * r) {
  if (*r->at != '"') {
    return word(r, is_token, 0);
  }
  char * from = r->to;
  for (r->at++; *r->at != '"'; r->at++) {
    if (*r->at == '\\') {
      r->at++;
    }
    if (*r->at == '\0') {
      return NULL;
    }
    *r->to++ = *r->at;
  }
  r->at++;
  return ended(r, from);
}

// Whether a token and an `=` are next.
static int at_param(const Reader * r) {
  const char * p = r->at;
  while (is_token(*p)) {
    p++;
  }
  if (p == r->at) {
    return 0;
  }
  while (*p == ' ' || *p == '\t') {
    p++;
  }
  return *p == '=';
}

// Read parameters up to the end or the next challenge. 0 when the field is broken, or has
// too many. @p out_twice says that one was there twice.
static int params(Reader * r, GHCLI_ReadChallenge * c, int * out_twice) {
  GHCLI_Challenges * o = r->out;
  *out_twice = 0;
  while (at_param(r)) {
    const char * name = word(r, is_token, 1);
    skip_blank(r);
    r->at++;
    skip_blank(r);
    const char * v = value(r);
    if (v == NULL || o->param_count == GHCLI_CHALLENGE_PARAMS_MAX) {
      return 0;
    }
    for (size_t i = 0; i < c->count; i++) {
      *out_twice = *out_twice || strcmp(o->params[c->first + i].name, name) == 0;
    }
    o->params[o->param_count++] = (GHCLI_AuthParam){name, v};
    c->count++;
    skip_blank(r);
    if (*r->at != ',' && *r->at != '\0') {
      return 0;
    }
    skip_commas(r);
  }
  return 1;
}

// `token68`, if that is what stands here and nothing follows it.
static const char * token68(Reader * r) {
  const char * p = r->at;
  while (is_token68(*p)) {
    p++;
  }
  const size_t len = (size_t)(p - r->at);
  while (*p == '=') {
    p++;
  }
  const char * end = p;
  while (*p == ' ' || *p == '\t') {
    p++;
  }
  if (len == 0 || (*p != ',' && *p != '\0')) {
    return NULL;
  }
  char * from = r->to;
  memcpy(r->to, r->at, (size_t)(end - r->at));
  r->to += end - r->at;
  r->at = p;
  return ended(r, from);
}

static int challenges(Reader * r) {
  GHCLI_Challenges * o = r->out;
  for (skip_commas(r); *r->at != '\0'; skip_commas(r)) {
    if (o->count == GHCLI_CHALLENGES_MAX) {
      return 1;
    }
    GHCLI_ReadChallenge c = {.first = o->param_count};
    int twice = 0;
    c.scheme = word(r, is_token, 1);
    if (c.scheme == NULL) {
      return 0;
    }
    const int blank = *r->at == ' ' || *r->at == '\t';
    skip_blank(r);
    if (*r->at == ',') {
      skip_commas(r); // Parameters may come after some that are empty.
      if (at_param(r) && !params(r, &c, &twice)) {
        return 0;
      }
    } else if (*r->at != '\0') {
      if (!blank) {
        return 0;
      }
      c.token68 = token68(r);
      if (c.token68 == NULL && (!at_param(r) || !params(r, &c, &twice))) {
        return 0;
      }
    }
    if (!twice) {
      o->list[o->count++] = c;
    }
  }
  return 1;
}

static int info(Reader * r) {
  GHCLI_ReadChallenge c = {.scheme = "", .first = r->out->param_count};
  int twice = 0;
  skip_commas(r);
  if (!params(r, &c, &twice) || *r->at != '\0' || twice || c.count == 0) {
    return 0;
  }
  r->out->list[r->out->count++] = c;
  return 1;
}

static GHCLI_Result read_fields(const GHTTP_Headers * fields, const char * name,
    int (*read)(Reader *), size_t most, const GHCLI_Allocator * allocator,
    GHCLI_Challenges * out) {
  out->count = 0;
  out->param_count = 0;
  out->text = NULL;
  out->allocator = allocator;
  GHTTP_Field f;
  size_t len = 0;
  size_t at = 0;
  for (size_t n = 0; n < most &&
       (at = ghttp_headers_find(fields, name, at)) != GHTTP_HEADERS_NPOS;
       n++, at++) {
    len += ghttp_headers_at(fields, at, &f) == GHTTP_OK ? f.value_len + 1 : 0;
  }
  if (len == 0) {
    return GHCLI_OK;
  }
  // Every word put is followed by a character that is not, or by the field's end.
  out->text = gcu_allocator_malloc(allocator, len);
  if (out->text == NULL) {
    return GHCLI_ERR_OOM;
  }
  Reader r = {NULL, out->text, out};
  at = 0;
  for (size_t n = 0; n < most &&
       (at = ghttp_headers_find(fields, name, at)) != GHTTP_HEADERS_NPOS;
       n++, at++) {
    if (ghttp_headers_at(fields, at, &f) != GHTTP_OK) {
      continue;
    }
    const size_t count = out->count;
    const size_t param_count = out->param_count;
    char * to = r.to;
    r.at = f.value;
    if (!read(&r)) {
      out->count = count;
      out->param_count = param_count;
      r.to = to;
    }
  }
  return GHCLI_OK;
}

GHCLI_Result ghcli_challenges_read(const GHTTP_Headers * fields, const char * name,
    const GHCLI_Allocator * allocator, GHCLI_Challenges * out) {
  return read_fields(fields, name, challenges, SIZE_MAX, allocator, out);
}

GHCLI_Result ghcli_auth_info_read(const GHTTP_Headers * fields, const char * name,
    const GHCLI_Allocator * allocator, GHCLI_Challenges * out) {
  return read_fields(fields, name, info, 1, allocator, out);
}

void ghcli_challenges_free(GHCLI_Challenges * c) {
  gcu_allocator_free(c->allocator, c->text);
  c->text = NULL;
  c->count = 0;
}

const char * ghcli_challenge_param(
    const GHCLI_Challenges * c, size_t index, const char * name) {
  const GHCLI_ReadChallenge * one = &c->list[index];
  for (size_t i = 0; i < one->count; i++) {
    if (strcmp(c->params[one->first + i].name, name) == 0) {
      return c->params[one->first + i].value;
    }
  }
  return NULL;
}

size_t ghcli_challenges_tell(
    const GHCLI_Challenges * c, GHCLI_Challenge out[GHCLI_CHALLENGES_MAX]) {
  size_t count = 0;
  for (size_t i = 0; i < c->count; i++) {
    const char * realm = ghcli_challenge_param(c, i, "realm");
    GHCLI_Challenge one = {.realm = realm ? realm : ""};
    GHCLI_DigestTerms terms;
    if (strcmp(c->list[i].scheme, "basic") == 0) {
      one.scheme = GHCLI_AUTH_BASIC;
    } else if (strcmp(c->list[i].scheme, "bearer") == 0) {
      one.scheme = GHCLI_AUTH_BEARER;
      one.scope = ghcli_challenge_param(c, i, "scope");
      one.error = ghcli_challenge_param(c, i, "error");
    } else if (ghcli_digest_terms(c, i, &terms)) {
      one.scheme = GHCLI_AUTH_DIGEST;
      one.old_digest =
          terms.hash == GHCLI_DIGEST_MD5 || (!terms.auth && !terms.auth_int);
    } else {
      continue;
    }
    out[count++] = one;
  }
  return count;
}

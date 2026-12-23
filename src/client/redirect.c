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
 * Redirects (redirect.h). RFC 9110 section 15.4 says what may change on the way, and
 * leaves to the client what is kept from another origin.
 */

#include <ghoti.io/http-client/macros.h>

#include "redirect.h"

#include "../state/state.h"

#include <ghoti.io/cutil/allocator.h>

#include <string.h>

void ghcli_redirect_policy_default(GHCLI_RedirectPolicy * policy) {
  if (policy != NULL) {
    *policy = (GHCLI_RedirectPolicy){.count = 10};
  }
}

GHCLI_Result ghcli_redirect_policy_validate(
    const GHCLI_RedirectPolicy * policy, const char ** out_field) {
  const int good = policy != NULL && policy->count <= GHCLI_REDIRECT_COUNT_MAX;
  if (out_field != NULL) {
    *out_field = policy == NULL || good ? NULL : "redirect.count";
  }
  return good ? GHCLI_OK : GHCLI_ERR_INVALID;
}

const char * ghcli_redirect_stop_string(GHCLI_RedirectStop stop) {
  static const char * const names[] = {
      "none", "count", "location", "downgrade", "content", "declined"};
  _Static_assert(sizeof names / sizeof *names == GHCLI_REDIRECT_STOPS, "a name each");
  return (unsigned)stop < GHCLI_REDIRECT_STOPS ? names[stop] : "unknown";
}

static int is(const char * text, size_t len, const char * word) {
  return len == strlen(word) && memcmp(text, word, len) == 0;
}

static int becomes_get(const GHCLI_RedirectFacts * f) {
  switch (f->status) {
  case 301:
  case 302:
    return is(f->method, f->method_len, "POST") && !f->policy->keep_post;
  case 303:
    return !is(f->method, f->method_len, "GET") &&
        !is(f->method, f->method_len, "HEAD");
  default:
    return 0;
  }
}

GHCLI_Result ghcli_redirect_with_fragment(const GHCLI_Url * to, const GHCLI_Url * from,
    const GHCLI_Allocator * allocator, GHCLI_Url ** out_url) {
  if (from->fragment == NULL) {
    return ghcli_url_resolve(to, "", 0, GHCLI_REFERENCE_STRICT, allocator, out_url);
  }
  char * text = gcu_allocator_malloc(allocator, from->fragment_len + 1);
  if (text == NULL) {
    return GHCLI_ERR_OOM;
  }
  text[0] = '#';
  memcpy(text + 1, from->fragment, from->fragment_len);
  const GHCLI_Result r = ghcli_url_resolve(
      to, text, from->fragment_len + 1, GHCLI_REFERENCE_STRICT, allocator, out_url);
  gcu_allocator_free(allocator, text);
  return r;
}

// Where the one `Location` leads. It has the old fragment if it names none (section
// 10.2.2). NULL with GHCLI_OK when it leads nowhere.
static GHCLI_Result find_place(const GHCLI_RedirectFacts * f,
    const GHCLI_Allocator * allocator, GHCLI_Url ** out_to) {
  *out_to = NULL;
  const size_t at = ghttp_headers_find(f->fields, "location", 0);
  GHTTP_Field place;
  if (at == GHTTP_HEADERS_NPOS ||
      ghttp_headers_find(f->fields, "location", at + 1) != GHTTP_HEADERS_NPOS ||
      ghttp_headers_at(f->fields, at, &place) != GHTTP_OK) {
    return GHCLI_OK;
  }
  GHCLI_Url * to = NULL;
  GHCLI_Result r = ghcli_url_resolve(f->url, place.value, place.value_len,
      GHCLI_REFERENCE_LOCATION, allocator, &to);
  if (r == GHCLI_OK && ghcli_hsts_applies(f->hsts, to)) {
    GHCLI_Url * safe = NULL;
    r = ghcli_hsts_upgrade(to, allocator, &safe);
    ghcli_url_free(to);
    to = safe;
  }
  if (r != GHCLI_OK) {
    return r == GHCLI_ERR_OOM ? r : GHCLI_OK;
  }
  if (to->scheme == GHCLI_SCHEME_HTTPS && !f->secure) {
    ghcli_url_free(to);
    return GHCLI_OK;
  }
  if (to->fragment == NULL && f->url->fragment != NULL) {
    GHCLI_Url * whole = NULL;
    r = ghcli_redirect_with_fragment(to, f->url, allocator, &whole);
    if (r == GHCLI_ERR_OOM) {
      ghcli_url_free(to);
      return r;
    }
    if (r == GHCLI_OK) { // Else it is longer than a URL may be, and goes without.
      ghcli_url_free(to);
      to = whole;
    }
  }
  *out_to = to;
  return GHCLI_OK;
}

GHCLI_Result ghcli_redirect_decide(const GHCLI_RedirectFacts * f,
    const GHCLI_Allocator * allocator, GHCLI_RedirectHow * out_how) {
  *out_how = (GHCLI_RedirectHow){0};
  if (f->status != 301 && f->status != 302 && f->status != 303 && f->status != 307 &&
      f->status != 308) {
    return GHCLI_OK; // 300 offers a choice, and 304 is about what the application has.
  }
  if (f->followed >= f->policy->count) {
    out_how->stop = GHCLI_REDIRECT_COUNT;
    return GHCLI_OK;
  }
  GHCLI_Url * to = NULL;
  const GHCLI_Result r = find_place(f, allocator, &to);
  if (r != GHCLI_OK) {
    return r;
  }
  out_how->becomes_get = becomes_get(f);
  if (to == NULL) {
    out_how->stop = GHCLI_REDIRECT_LOCATION;
  } else if (f->url->scheme == GHCLI_SCHEME_HTTPS &&
      to->scheme != GHCLI_SCHEME_HTTPS && !f->policy->allow_downgrade) {
    out_how->stop = GHCLI_REDIRECT_DOWNGRADE;
  } else if (f->content && !out_how->becomes_get && !f->repeatable) {
    out_how->stop = GHCLI_REDIRECT_CONTENT;
  } else {
    out_how->other_origin = !ghcli_url_origin_equal(f->url, to);
    out_how->to = to;
    return GHCLI_OK;
  }
  ghcli_url_free(to);
  return GHCLI_OK;
}

// ---- What goes along ---------------------------------------------------------------------

// Whether a field's name is one of @p words, or begins with one that ends in `-`.
static int is_among(const GHCLI_EngineField * f, const char * const * words) {
  for (; *words != NULL; words++) {
    const size_t n = strlen(*words);
    if (f->name_len < n || (f->name_len > n && (*words)[n - 1] != '-')) {
      continue;
    }
    size_t i = 0;
    while (i < n) {
      const char c = f->name[i];
      if ((c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c) != (*words)[i]) {
        break;
      }
      i++;
    }
    if (i == n) {
      return 1;
    }
  }
  return 0;
}

size_t ghcli_redirect_keep_fields(
    const GHCLI_RedirectHow * how, GHCLI_EngineField * fields, size_t count) {
  // What says who asks, and from where.
  static const char * const own[] = {"authorization", "proxy-authorization", "cookie",
      "referer", "origin", NULL};
  // What is about the content (section 15.4, and RFC 9530's digests).
  static const char * const content[] = {
      "content-", "digest", "repr-digest", "last-modified", NULL};
  size_t kept = 0;
  for (size_t i = 0; i < count; i++) {
    const GHCLI_EngineField * f = &fields[i];
    if ((how->other_origin && (f->sensitive || is_among(f, own))) ||
        (how->becomes_get && is_among(f, content))) {
      continue;
    }
    fields[kept++] = *f;
  }
  return kept;
}

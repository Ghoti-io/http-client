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
 * URLs (documentation/design.md, "URLs"). A reference is split into its parts
 * first and checked as each part is copied, so no octet reaches the result
 * without having been looked at in the place where it ends up.
 */

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/url.h>
#include <ghoti.io/http-client/websocket.h>

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/cutil/socket.h>
#include <ghoti.io/unicode/idna.h>

#include <string.h>

/** The longest host name, a dot at its end not counted (RFC 1035). */
#define NAME_MAX_OCTETS 253u
#define LABEL_MAX_OCTETS 63u
/** Room for a host: a name and its last dot, or an address as text. */
#define HOST_ROOM (NAME_MAX_OCTETS + 2u)

typedef struct Text {
  const char * s; // NULL when the part is not there
  size_t n;
} Text;

typedef struct Parts {
  Text scheme;
  Text authority;
  Text path;
  Text query;
  Text fragment;
} Parts;

typedef struct Authority {
  GHCLI_HostKind kind;
  char host[HOST_ROOM];
  size_t host_len;
  uint8_t address[16];
  uint16_t port;
} Authority;

static int is_digit(char c) {
  return c >= '0' && c <= '9';
}

static int is_alpha(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static int is_hex(char c) {
  return is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static char lower(char c) {
  return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
}

// RFC 3986 `pchar` without its percent-encoding, and "/".
static int is_path_octet(char c) {
  return is_alpha(c) || is_digit(c) ||
      (c != '\0' && strchr("-._~!$&'()*+,;=:@/", c) != NULL);
}

static uint16_t default_port(GHCLI_Scheme scheme) {
  return scheme == GHCLI_SCHEME_HTTPS ? 443 : 80;
}

// ---- Splitting ---------------------------------------------------------------

// The first of @p stops in @p t, or its end.
static size_t find(Text t, const char * stops) {
  size_t i = 0;
  while (i < t.n && (t.s[i] == '\0' || strchr(stops, t.s[i]) == NULL)) {
    i++;
  }
  return i;
}

static Text take(Text * from, size_t n) {
  const Text t = {from->s, n};
  from->s += n;
  from->n -= n;
  return t;
}

// The parts of a reference, as in RFC 3986 appendix B. Returns 0 when what
// stands before a first ":" is no scheme: a relative path may not have a ":"
// in its first segment (section 4.2).
static int split(Text rest, Parts * out) {
  memset(out, 0, sizeof *out);
  const size_t colon = find(rest, ":/?#");
  if (colon < rest.n && rest.s[colon] == ':') {
    out->scheme = take(&rest, colon);
    (void)take(&rest, 1);
    if (colon == 0 || !is_alpha(out->scheme.s[0])) {
      return 0;
    }
    for (size_t i = 1; i < colon; i++) {
      const char c = out->scheme.s[i];
      if (!is_alpha(c) && !is_digit(c) && c != '+' && c != '-' && c != '.') {
        return 0;
      }
    }
  }
  if (rest.n >= 2 && rest.s[0] == '/' && rest.s[1] == '/') {
    (void)take(&rest, 2);
    out->authority = take(&rest, find(rest, "/?#"));
  }
  out->path = take(&rest, find(rest, "?#"));
  if (rest.n > 0 && rest.s[0] == '?') {
    (void)take(&rest, 1);
    out->query = take(&rest, find(rest, "#"));
  }
  if (rest.n > 0) {
    (void)take(&rest, 1);
    out->fragment = rest;
  }
  return 1;
}

static int text_is(Text t, const char * word) {
  const size_t n = strlen(word);
  if (t.n != n) {
    return 0;
  }
  for (size_t i = 0; i < n; i++) {
    if (lower(t.s[i]) != word[i]) {
      return 0;
    }
  }
  return 1;
}

// ---- The authority -----------------------------------------------------------

// Whether the last label is a number to a resolver: digits, or "0x" and hex
// digits. Such a host is an address in its ordinary form or nothing.
static int ends_in_a_number(const char * s, size_t n) {
  if (n > 0 && s[n - 1] == '.') {
    n--;
  }
  size_t start = n;
  while (start > 0 && s[start - 1] != '.') {
    start--;
  }
  s += start;
  n -= start;
  int digits = n > 0;
  for (size_t i = 0; i < n; i++) {
    digits = digits && is_digit(s[i]);
  }
  if (digits || n < 2 || s[0] != '0' || s[1] != 'x') {
    return digits;
  }
  for (size_t i = 2; i < n; i++) {
    if (!is_hex(s[i])) {
      return 0;
    }
  }
  return 1;
}

// Four numbers without a zero before them, which some systems read as octal.
static int is_plain_ipv4(const char * s) {
  int start = 1;
  for (; *s != '\0'; s++) {
    if (start && s[0] == '0' && is_digit(s[1])) {
      return 0;
    }
    start = *s == '.';
  }
  return 1;
}

static GHCLI_Result read_address(Authority * out, GHCLI_HostKind kind) {
  GCU_Socket_Address a;
  if (gcu_socket_address_parse(&a, out->host, 0) != GCU_SOCKET_OK ||
      a.family !=
          (kind == GHCLI_HOST_IPV6 ? GCU_SOCKET_IPV6 : GCU_SOCKET_IPV4)) {
    return GHCLI_ERR_INVALID;
  }
  out->kind = kind;
  memcpy(out->address, a.bytes, kind == GHCLI_HOST_IPV6 ? 16 : 4);
  if (kind == GHCLI_HOST_IPV6) {
    // One address has many spellings; the usual one goes into `Host`.
    char text[GCU_SOCKET_ADDRESS_STRING_MAX];
    if (gcu_socket_address_format(&a, text, sizeof text) != GCU_SOCKET_OK) {
      return GHCLI_ERR_INTERNAL;
    }
    const char * end = strchr(text, ']');
    if (text[0] != '[' || end == NULL) {
      return GHCLI_ERR_INTERNAL;
    }
    out->host_len = (size_t)(end - text) - 1;
    memcpy(out->host, text + 1, out->host_len);
    out->host[out->host_len] = '\0';
  }
  return GHCLI_OK;
}

static int is_ascii(Text t) {
  for (size_t i = 0; i < t.n; i++) {
    if ((unsigned char)t.s[i] >= 0x80) {
      return 0;
    }
  }
  return 1;
}

static GHCLI_Result read_name(Text host, Authority * out) {
  char ascii[HOST_ROOM];
  if (!is_ascii(host)) {
    // The checks left out are those that names in ASCII are not held to, or
    // that are made below for both. They have to follow the conversion: a
    // character can turn into a slash, or a name into an address.
    if (guni_idna_to_ascii(host.s, host.n,
            GUNI_IDNA_ANY_HYPHENS | GUNI_IDNA_ANY_ASCII |
                GUNI_IDNA_ANY_LENGTH,
            NULL, ascii, sizeof ascii, &host.n) != GUNI_OK) {
      return GHCLI_ERR_INVALID;
    }
    host.s = ascii;
  }
  if (host.n == 0) {
    return GHCLI_ERR_INVALID;
  }
  size_t label = 0;
  for (size_t i = 0; i < host.n; i++) {
    const char c = host.s[i];
    if (c == '.') {
      if (label == 0) {
        return GHCLI_ERR_INVALID;
      }
      label = 0;
      continue;
    }
    if (!is_alpha(c) && !is_digit(c) && c != '-' && c != '_') {
      return GHCLI_ERR_INVALID;
    }
    if (++label > LABEL_MAX_OCTETS) {
      return GHCLI_ERR_INVALID;
    }
  }
  const size_t dot = label == 0 ? 1 : 0;
  if (host.n - dot > NAME_MAX_OCTETS) {
    return GHCLI_ERR_INVALID;
  }
  for (size_t i = 0; i < host.n; i++) {
    out->host[i] = lower(host.s[i]);
  }
  out->host[host.n] = '\0';
  out->host_len = host.n;
  out->kind = GHCLI_HOST_NAME;
  if (!ends_in_a_number(out->host, out->host_len)) {
    return GHCLI_OK;
  }
  return is_plain_ipv4(out->host) ? read_address(out, GHCLI_HOST_IPV4)
                                  : GHCLI_ERR_INVALID;
}

static GHCLI_Result read_authority(
    Text text, GHCLI_Scheme scheme, Authority * out) {
  memset(out, 0, sizeof *out);
  Text host = text;
  if (text.n > 0 && text.s[0] == '[') {
    const size_t end = find(text, "]");
    if (end == text.n || end - 1 >= sizeof out->host) {
      return GHCLI_ERR_INVALID;
    }
    out->host_len = end - 1;
    memcpy(out->host, text.s + 1, out->host_len);
    // A zero inside would end the text early for what reads it next.
    if (memchr(out->host, '\0', out->host_len) != NULL) {
      return GHCLI_ERR_INVALID;
    }
    const GHCLI_Result r = read_address(out, GHCLI_HOST_IPV6);
    if (r != GHCLI_OK) {
      return r;
    }
    (void)take(&text, end + 1);
  } else {
    host = take(&text, find(text, ":"));
    // User information has an "@" after it, here or after the ":" below, and
    // neither place allows one.
    const GHCLI_Result r = read_name(host, out);
    if (r != GHCLI_OK) {
      return r;
    }
  }
  out->port = default_port(scheme);
  if (text.n == 0) {
    return GHCLI_OK;
  }
  if (text.s[0] != ':') {
    return GHCLI_ERR_INVALID;
  }
  uint32_t port = 0;
  for (size_t i = 1; i < text.n; i++) {
    if (!is_digit(text.s[i])) {
      return GHCLI_ERR_INVALID;
    }
    port = port * 10u + (uint32_t)(text.s[i] - '0');
    if (port > UINT16_MAX) {
      return GHCLI_ERR_INVALID;
    }
  }
  if (text.n > 1) {
    if (port == 0) {
      return GHCLI_ERR_INVALID;
    }
    out->port = (uint16_t)port;
  }
  return GHCLI_OK;
}

// ---- Path, query and fragment ------------------------------------------------

// Copies @p t to @p *at, each octet checked, and moves @p *at past it. @p more
// is what may stand there beside a path's octets.
static int copy(char ** at, Text t, const char * more, int lenient) {
  static const char hex[] = "0123456789ABCDEF";
  char * p = *at;
  for (size_t i = 0; i < t.n; i++) {
    const char c = t.s[i];
    if (c == '%') {
      if (t.n - i < 3 || !is_hex(t.s[i + 1]) || !is_hex(t.s[i + 2])) {
        return 0;
      }
    } else if (!is_path_octet(c) && (c == '\0' || strchr(more, c) == NULL)) {
      const unsigned char u = (unsigned char)c;
      if (!lenient || (u != ' ' && u < 0x80)) {
        return 0;
      }
      *p++ = '%';
      *p++ = hex[u >> 4];
      *p++ = hex[u & 15];
      continue;
    }
    *p++ = c;
  }
  *at = p;
  return 1;
}

// How many dots a segment is made of, "%2e" being one (RFC 3986 section
// 6.2.2.2: they are the same URL); 0 when it has anything else in it.
static size_t dots(const char * s, size_t n) {
  size_t count = 0;
  for (size_t i = 0; i < n; count++) {
    if (s[i] == '.') {
      i++;
    } else if (n - i >= 3 && s[i] == '%' && s[i + 1] == '2' &&
        lower(s[i + 2]) == 'e') {
      i += 3;
    } else {
      return 0;
    }
  }
  return count;
}

// RFC 3986 section 5.2.4, in place, on a path that starts with "/". What is
// written never passes what is read. Returns the new length, at least 1.
static size_t remove_dot_segments(char * p, size_t n) {
  size_t out = 0;
  size_t i = 0;
  while (i < n) {
    size_t end = i + 1;
    while (end < n && p[end] != '/') {
      end++;
    }
    const size_t k = dots(p + i + 1, end - i - 1);
    if (k == 1 || k == 2) {
      if (k == 2) {
        while (out > 0 && p[--out] != '/') {
        }
      }
      if (end == n) {
        p[out++] = '/';
      }
    } else {
      memmove(p + out, p + i, end - i);
      out += end - i;
    }
    i = end;
  }
  return out;
}

// ---- Putting it together -----------------------------------------------------

// A URL of these parts. @p before is put in front of the path (the base's
// path up to its last "/"); the query and the fragment may be missing.
static GHCLI_Result make(GHCLI_Scheme scheme, const Authority * authority,
    Text before, const Parts * parts, int lenient,
    const GHCLI_Allocator * allocator, GHCLI_Url ** out_url) {
  if (allocator == NULL) {
    allocator = ghcli_allocator_default();
  }
  // At most three octets for each, a "/" and four zeros. The lengths are
  // bounded by GHCLI_URL_MAX, so the sum cannot wrap.
  const size_t room = sizeof(GHCLI_Url) + authority->host_len + before.n +
      3 * (parts->path.n + parts->query.n + parts->fragment.n) + 5;
  GHCLI_Url * u = gcu_allocator_calloc(allocator, 1, room);
  if (u == NULL) {
    return GHCLI_ERR_OOM;
  }
  u->allocator = allocator;
  u->scheme = scheme;
  u->host_kind = authority->kind;
  u->port = authority->port;
  memcpy(u->address, authority->address, sizeof u->address);
  // Every string is followed by a zero that is already there.
  char * p = (char *)(u + 1);
  u->host = p;
  u->host_len = authority->host_len;
  memcpy(p, authority->host, authority->host_len);
  p += authority->host_len + 1;
  char * path = p;
  if (before.n == 0 && (parts->path.n == 0 || parts->path.s[0] != '/')) {
    *p++ = '/';
  }
  if (!copy(&p, before, "", 0) || !copy(&p, parts->path, "", lenient)) {
    goto invalid;
  }
  u->path = path;
  u->path_len = remove_dot_segments(path, (size_t)(p - path));
  memset(path + u->path_len, 0, (size_t)(p - path) - u->path_len);
  p = path + u->path_len + 1;
  if (parts->query.s != NULL) {
    u->query = p;
    if (!copy(&p, parts->query, "?", lenient)) {
      goto invalid;
    }
    u->query_len = (size_t)(p - u->query);
    p++;
  }
  if (parts->fragment.s != NULL) {
    u->fragment = p;
    if (!copy(&p, parts->fragment, "?", lenient)) {
      goto invalid;
    }
    u->fragment_len = (size_t)(p - u->fragment);
  }
  // Encoding can make it longer than what is read back.
  size_t whole = 0;
  if (ghcli_url_write(u, GHCLI_URL_WHOLE, NULL, 0, &whole) !=
          GHCLI_ERR_LIMIT ||
      whole > GHCLI_URL_MAX) {
    ghcli_url_free(u);
    return GHCLI_ERR_LIMIT;
  }
  *out_url = u;
  return GHCLI_OK;
invalid:
  ghcli_url_free(u);
  return GHCLI_ERR_INVALID;
}

static GHCLI_Result read_scheme(Text text, GHCLI_Scheme * out) {
  if (text_is(text, "http")) {
    *out = GHCLI_SCHEME_HTTP;
  } else if (text_is(text, "https")) {
    *out = GHCLI_SCHEME_HTTPS;
  } else {
    return GHCLI_ERR_UNSUPPORTED;
  }
  return GHCLI_OK;
}

// A reference that has a scheme or an authority of its own.
static GHCLI_Result make_own(GHCLI_Scheme scheme, const Parts * parts,
    int lenient, const GHCLI_Allocator * allocator, GHCLI_Url ** out_url) {
  const Text none = {NULL, 0};
  Authority authority;
  if (parts->authority.s == NULL) {
    return GHCLI_ERR_INVALID;
  }
  const GHCLI_Result r = read_authority(parts->authority, scheme, &authority);
  return r != GHCLI_OK
      ? r
      : make(scheme, &authority, none, parts, lenient, allocator, out_url);
}

// Read a whole URL, or with @p ws that of a WebSocket.
static GHCLI_Result parse(const char * text, size_t len, int ws,
    const GHCLI_Allocator * allocator, GHCLI_Url ** out_url) {
  if (text == NULL || out_url == NULL) {
    return GHCLI_ERR_INVALID;
  }
  if (len > GHCLI_URL_MAX) {
    return GHCLI_ERR_LIMIT;
  }
  Parts parts;
  if (!split((Text){text, len}, &parts) || parts.scheme.s == NULL ||
      (ws && parts.fragment.s != NULL)) {
    return GHCLI_ERR_INVALID;
  }
  GHCLI_Scheme scheme = GHCLI_SCHEME_HTTP;
  if (ws && text_is(parts.scheme, "wss")) {
    scheme = GHCLI_SCHEME_HTTPS;
  } else if (!ws || !text_is(parts.scheme, "ws")) {
    const GHCLI_Result r = read_scheme(parts.scheme, &scheme);
    if (r != GHCLI_OK) {
      return r;
    }
  }
  return make_own(scheme, &parts, 0, allocator, out_url);
}

GHCLI_Result ghcli_url_parse(const char * text, size_t len,
    const GHCLI_Allocator * allocator, GHCLI_Url ** out_url) {
  return parse(text, len, 0, allocator, out_url);
}

GHCLI_Result ghcli_ws_url_parse(const char * text, size_t len,
    const GHCLI_Allocator * allocator, GHCLI_Url ** out_url) {
  return parse(text, len, 1, allocator, out_url);
}

GHCLI_Result ghcli_url_resolve(const GHCLI_Url * base, const char * reference,
    size_t len, GHCLI_ReferenceMode mode, const GHCLI_Allocator * allocator,
    GHCLI_Url ** out_url) {
  if (base == NULL || reference == NULL || out_url == NULL ||
      (mode != GHCLI_REFERENCE_STRICT && mode != GHCLI_REFERENCE_LOCATION)) {
    return GHCLI_ERR_INVALID;
  }
  if (len > GHCLI_URL_MAX) {
    return GHCLI_ERR_LIMIT;
  }
  const int lenient = mode == GHCLI_REFERENCE_LOCATION;
  Parts parts;
  if (!split((Text){reference, len}, &parts)) {
    return GHCLI_ERR_INVALID;
  }
  GHCLI_Scheme scheme = base->scheme;
  if (parts.scheme.s != NULL) {
    const GHCLI_Result r = read_scheme(parts.scheme, &scheme);
    if (r != GHCLI_OK) {
      return r;
    }
  }
  if (parts.scheme.s != NULL || parts.authority.s != NULL) {
    return make_own(scheme, &parts, lenient, allocator, out_url);
  }
  Authority authority;
  memset(&authority, 0, sizeof authority);
  authority.kind = base->host_kind;
  authority.port = base->port;
  authority.host_len = base->host_len;
  memcpy(authority.host, base->host, base->host_len);
  memcpy(authority.address, base->address, sizeof authority.address);
  Text before = {NULL, 0};
  if (parts.path.n == 0) {
    before = (Text){base->path, base->path_len};
    if (parts.query.s == NULL) {
      parts.query = (Text){base->query, base->query_len};
    }
  } else if (parts.path.s[0] != '/') {
    size_t n = base->path_len;
    while (base->path[n - 1] != '/') {
      n--;
    }
    before = (Text){base->path, n};
  }
  return make(scheme, &authority, before, &parts, lenient, allocator, out_url);
}

void ghcli_url_free(GHCLI_Url * url) {
  if (url != NULL) {
    gcu_allocator_free(url->allocator, url);
  }
}

int ghcli_url_origin_equal(const GHCLI_Url * a, const GHCLI_Url * b) {
  return a != NULL && b != NULL && a->scheme == b->scheme &&
      a->port == b->port && a->host_kind == b->host_kind &&
      a->host_len == b->host_len && memcmp(a->host, b->host, a->host_len) == 0;
}

// ---- Writing -----------------------------------------------------------------

typedef struct Out {
  char * at;
  size_t size;
  size_t len; // what the whole text takes, whether or not it fits
} Out;

static void put(Out * o, const char * s, size_t n) {
  if (o->len < o->size && n < o->size - o->len) {
    memcpy(o->at + o->len, s, n);
  }
  o->len += n;
}

static void put_host(Out * o, const GHCLI_Url * u) {
  const int brackets = u->host_kind == GHCLI_HOST_IPV6;
  put(o, "[", brackets ? 1 : 0);
  put(o, u->host, u->host_len);
  put(o, "]", brackets ? 1 : 0);
  if (u->port != default_port(u->scheme)) {
    char text[6];
    size_t at = sizeof text;
    for (unsigned v = u->port; v != 0; v /= 10u) {
      text[--at] = (char)('0' + v % 10u);
    }
    text[--at] = ':';
    put(o, text + at, sizeof text - at);
  }
}

static GHCLI_Result finish(const Out * o, size_t * out_len) {
  const int fits = o->len < o->size;
  if (o->size > 0) {
    o->at[fits ? o->len : 0] = '\0';
  }
  if (out_len != NULL) {
    *out_len = o->len;
  }
  return fits ? GHCLI_OK : GHCLI_ERR_LIMIT;
}

GHCLI_Result ghcli_url_write(const GHCLI_Url * url, unsigned without,
    char * buffer, size_t size, size_t * out_len) {
  if (url == NULL || (buffer == NULL && size > 0) ||
      (without & ~(unsigned)(GHCLI_URL_NO_FRAGMENT | GHCLI_URL_NO_QUERY)) != 0) {
    return GHCLI_ERR_INVALID;
  }
  Out o = {buffer, size, 0};
  if (url->scheme == GHCLI_SCHEME_HTTPS) {
    put(&o, "https://", 8);
  } else {
    put(&o, "http://", 7);
  }
  put_host(&o, url);
  put(&o, url->path, url->path_len);
  if (url->query != NULL && (without & GHCLI_URL_NO_QUERY) == 0) {
    put(&o, "?", 1);
    put(&o, url->query, url->query_len);
  }
  if (url->fragment != NULL && without == 0) {
    put(&o, "#", 1);
    put(&o, url->fragment, url->fragment_len);
  }
  return finish(&o, out_len);
}

GHCLI_Result ghcli_url_write_host(
    const GHCLI_Url * url, char * buffer, size_t size, size_t * out_len) {
  if (url == NULL || (buffer == NULL && size > 0)) {
    return GHCLI_ERR_INVALID;
  }
  Out o = {buffer, size, 0};
  put_host(&o, url);
  return finish(&o, out_len);
}

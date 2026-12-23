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
 * What a client remembers between requests: public suffixes, cookies and which hosts want
 * TLS. What the stores share, and what the client calls of them.
 */

#ifndef GHOTI_IO_GHCLI_SRC_STATE_STATE_H
#define GHOTI_IO_GHCLI_SRC_STATE_STATE_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/cookies.h>
#include <ghoti.io/http-client/hsts.h>
#include <ghoti.io/http-client/suffixes.h>

#include <ghoti.io/http/headers.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** One more reference; NULL gives NULL. */
GHCLI_Suffixes * ghcli_suffixes_ref(GHCLI_Suffixes * list);
GHCLI_Cookies * ghcli_cookies_ref(GHCLI_Cookies * jar);
GHCLI_Hsts * ghcli_hsts_ref(GHCLI_Hsts * store);

/** Now, in seconds since 1970. The functions below are told, so that tests can say. */
int64_t ghcli_state_now(void);

/** As ghcli_cookies_receive(). */
GHCLI_Result ghcli_cookies_receive_at(GHCLI_Cookies * jar, const GHCLI_Url * url,
    const char * text, size_t len, const GHCLI_CookieUse * use, int64_t now_s);

/** The `Cookie` field for a request, or NULL when it has none. Overwrite it, all of its
 *  length, before it is freed with @p allocator. */
GHCLI_Result ghcli_cookies_say(GHCLI_Cookies * jar, const GHCLI_Url * url,
    const GHCLI_CookieUse * use, int64_t now_s, const GHCLI_Allocator * allocator,
    char ** out_value, size_t * out_len);

GHCLI_Result ghcli_cookies_load_at(GHCLI_Cookies * jar, const char * text, size_t len,
    size_t * out_line, int64_t now_s);

/** As ghcli_hsts_receive(). */
GHCLI_Result ghcli_hsts_receive_at(GHCLI_Hsts * store, const GHCLI_Url * url,
    const char * text, size_t len, int64_t now_s);
GHCLI_Result ghcli_hsts_add_at(GHCLI_Hsts * store, const char * host, uint64_t seconds,
    int subdomains, int64_t now_s);
int ghcli_hsts_covers_at(GHCLI_Hsts * store, const GHCLI_Url * url, int64_t now_s);
GHCLI_Result ghcli_hsts_load_at(GHCLI_Hsts * store, const char * text, size_t len,
    size_t * out_line, int64_t now_s);

/** Whether a URL has to be `https:` and is not; 0 without a store. */
int ghcli_hsts_applies(GHCLI_Hsts * store, const GHCLI_Url * url);
/** What a URL becomes that has to be `https:` (RFC 6797 section 8.3): port 80 is 443, and
 *  any other stays. */
GHCLI_Result ghcli_hsts_upgrade(const GHCLI_Url * url,
    const GHCLI_Allocator * allocator, GHCLI_Url ** out_url);

// ---- Names (names.c) ------------------------------------------------------------------

/** Something that is found by a host's name. It is part of what it finds. */
typedef struct GHCLI_Name {
  struct GHCLI_Name * next;
  const char * text;
  size_t len;
  uint32_t hash;
} GHCLI_Name;

/** The names of a store, none twice. Zero but for the allocator is empty. */
typedef struct GHCLI_Names {
  const GHCLI_Allocator * allocator;
  GHCLI_Name ** buckets;
  size_t room; ///< How many buckets: a power of two, or 0.
  size_t count;
} GHCLI_Names;

GHCLI_Name * ghcli_names_find(const GHCLI_Names * names, const char * text, size_t len);
/** Add one whose `text` and `len` are set and that is not there. 0 without memory. */
int ghcli_names_add(GHCLI_Names * names, GHCLI_Name * name);
void ghcli_names_remove(GHCLI_Names * names, GHCLI_Name * name);
/** Free the table, and none of the names. */
void ghcli_names_free(GHCLI_Names * names);

// ---- Text (text.c) --------------------------------------------------------------------

/** Text that grows, and is overwritten when it moves or goes. Zero is empty. */
typedef struct GHCLI_StateText {
  const GHCLI_Allocator * allocator;
  char * data;
  size_t len;
  size_t room;
  int failed; ///< There was no memory; what is added since is lost.
} GHCLI_StateText;

void ghcli_state_add(GHCLI_StateText * to, const char * data, size_t len);
/** The same, with `%` and tabs written as `%25` and `%09`. */
void ghcli_state_add_escaped(GHCLI_StateText * to, const char * data, size_t len);
void ghcli_state_add_number(GHCLI_StateText * to, uint64_t n);
void ghcli_state_free(GHCLI_StateText * text);
/** Give it to @p save and free it. */
GHCLI_Result ghcli_state_save(GHCLI_StateText * text, GHCLI_SaveFn save, void * user);

/** Reads saved text, a line at a time and of each the parts between tabs. */
typedef struct GHCLI_StateReader {
  const char * at;
  const char * line_end;
  const char * end;
  size_t line; ///< Its number, 1 for the first.
} GHCLI_StateReader;

/** Begin with text whose first line is @p title and " 1", the version that is known.
 *  ::GHCLI_ERR_UNSUPPORTED for another version, ::GHCLI_ERR_INVALID for anything else. */
GHCLI_Result ghcli_state_open(GHCLI_StateReader * r, const char * text, size_t len,
    const char * title);
/** Go to the next line. 0 when there is none; every line ends with a line feed. */
int ghcli_state_next(GHCLI_StateReader * r);
/** Whether the text ended where a line did. */
int ghcli_state_is_whole(const GHCLI_StateReader * r);
/** The next part. 0 when the line has no more. */
int ghcli_state_part(GHCLI_StateReader * r, const char ** out, size_t * out_len);
/** The next part, which has to be a number no larger than @p most. */
int ghcli_state_number(GHCLI_StateReader * r, uint64_t most, uint64_t * out);
/** The length of @p text once it is not escaped any more, written to @p to unless that is
 *  NULL. GHCLI_SUFFIXES_NONE when it is not as it is written here. */
size_t ghcli_state_unescape(const char * text, size_t len, char * to);

/** Whether @p host is as ::GHCLI_Url.host has them, as far as its characters go. */
int ghcli_state_is_host(const char * host, size_t len);
/** Whether @p text, whatever its case, is @p word, which is in lower case. */
int ghcli_state_is_word(const char * text, size_t len, const char * word);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_SRC_STATE_STATE_H

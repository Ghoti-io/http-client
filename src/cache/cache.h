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
 * What a private cache may do with a response (RFC 9111): keep it, use it again, or ask the
 * server whether it still holds. All of it is told the time and changes nothing.
 */

#ifndef GHOTI_IO_GHCLI_SRC_CACHE_CACHE_H
#define GHOTI_IO_GHCLI_SRC_CACHE_CACHE_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/allocator.h>
#include <ghoti.io/http-client/core.h>

#include <ghoti.io/http/headers.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The most a number of seconds is; what is more is this (section 1.2.2). */
#define GHCLI_CACHE_SECONDS_MAX INT64_C(2147483648)

/** Directives of `Cache-Control` (section 5.2) that are there. */
enum {
  GHCLI_CACHE_NO_STORE = 1u << 0,
  GHCLI_CACHE_NO_CACHE = 1u << 1, ///< Also one that names fields (section 5.2.2.4).
  GHCLI_CACHE_PUBLIC = 1u << 2,
  GHCLI_CACHE_PRIVATE = 1u << 3,
  GHCLI_CACHE_MUST_REVALIDATE = 1u << 4,
  GHCLI_CACHE_MUST_UNDERSTAND = 1u << 5,
  GHCLI_CACHE_IMMUTABLE = 1u << 6, ///< RFC 8246
  GHCLI_CACHE_ONLY_IF_CACHED = 1u << 7,
  GHCLI_CACHE_MAX_AGE = 1u << 8,
  GHCLI_CACHE_MAX_STALE = 1u << 9,
  GHCLI_CACHE_MIN_FRESH = 1u << 10,
  GHCLI_CACHE_WHILE_REVALIDATE = 1u << 11, ///< `stale-while-revalidate`, RFC 5861
  GHCLI_CACHE_IF_ERROR = 1u << 12          ///< `stale-if-error`, RFC 5861
};

/** What a message says to caches. A number is 0 without its directive. */
typedef struct GHCLI_CacheSays {
  unsigned has;
  int64_t max_age; ///< 0 too if it is no number (section 4.2.1);
  int64_t max_stale; ///< without a number, the most there is.
  int64_t min_fresh;
  int64_t while_revalidate;
  int64_t if_error;
} GHCLI_CacheSays;

/** Read `Cache-Control`. Of a directive that is there twice, the first counts. */
void ghcli_cache_says(const GHTTP_Headers * fields, GHCLI_CacheSays * out);
/** The same of a request, where `Pragma: no-cache` counts if there is no `Cache-Control`. */
void ghcli_cache_asks(const GHTTP_Headers * fields, GHCLI_CacheSays * out);

/** For how long a response is fresh, and since when. Seconds; the times since 1970. */
typedef struct GHCLI_CacheLife {
  int64_t lifetime;
  int64_t age;    ///< When it arrived.
  int64_t at;     ///< When that was.
  int heuristic;  ///< The server did not say, so `lifetime` is a guess.
} GHCLI_CacheLife;

/** Sections 4.2.1 to 4.2.3. @p asked_at is when its request was sent. */
void ghcli_cache_life(int status, const GHTTP_Headers * fields,
    const GHCLI_CacheSays * says, int64_t asked_at, int64_t got_at,
    GHCLI_CacheLife * out);

/** How old it is now. The most there is if the clock was set back since. */
int64_t ghcli_cache_age(const GHCLI_CacheLife * life, int64_t now_s);

/** Whether a whole response to a GET may be kept (section 3), and could be of any use. */
int ghcli_cache_may_store(int status, const GHTTP_Headers * fields,
    const GHCLI_CacheSays * asked, const GHCLI_CacheSays * says,
    const GHCLI_CacheLife * life);

/** What to do with a stored response that is the one for a request. */
typedef enum GHCLI_CacheUse {
  GHCLI_CACHE_USE_CHECK = 0, ///< Ask the server first (section 4.3).
  GHCLI_CACHE_USE_FRESH,     ///< Use it.
  GHCLI_CACHE_USE_STALE,     ///< Use it: the request takes a stale one.
  GHCLI_CACHE_USE_BEHIND     ///< Use it, and ask the server meanwhile (RFC 5861 section 3).
} GHCLI_CacheUse;

GHCLI_CacheUse ghcli_cache_use(const GHCLI_CacheSays * asked,
    const GHCLI_CacheSays * says, const GHCLI_CacheLife * life, int64_t now_s);

/** Whether it may be used although it is stale, when asking failed (RFC 5861 section 4). */
int ghcli_cache_covers_error(const GHCLI_CacheSays * asked,
    const GHCLI_CacheSays * says, const GHCLI_CacheLife * life, int64_t now_s);
/** Whether a response counts as such a failure. */
int ghcli_cache_is_error(int status);

/** Whether it can be asked about: it has an entity tag or a date of its last change. */
int ghcli_cache_can_check(const GHTTP_Headers * fields);
/** Whether a 304 is about the stored response (section 4.3.4). */
int ghcli_cache_confirms(const GHTTP_Headers * stored, const GHTTP_Headers * fields);
/** Whether a 200 to a HEAD is about the stored response (section 4.3.5). */
int ghcli_cache_agrees(const GHTTP_Headers * stored, const GHTTP_Headers * fields);

/** The fields of a response that are kept (section 3.1). */
GHCLI_Result ghcli_cache_keep(const GHCLI_Allocator * allocator,
    const GHTTP_Headers * fields, GHTTP_Headers ** out);
/** The stored fields with those of a newer response in their place (section 3.2). */
GHCLI_Result ghcli_cache_freshen(const GHCLI_Allocator * allocator,
    const GHTTP_Headers * stored, const GHTTP_Headers * fields, GHTTP_Headers ** out);

/** Whether `Vary` is as no request can match (section 4.1): it has a `*`. */
int ghcli_cache_varies_always(const GHTTP_Headers * fields);
/** Whether the response's `Vary` names a field, in any case of its letters. */
int ghcli_cache_names(const GHTTP_Headers * fields, const char * name, size_t len);
/** Whether two requests are the same in all that the response's `Vary` names. */
int ghcli_cache_matches(const GHTTP_Headers * fields, const GHTTP_Headers * asked_then,
    const GHTTP_Headers * asked_now);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_SRC_CACHE_CACHE_H

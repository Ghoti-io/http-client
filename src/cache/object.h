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
 * The cache itself (object.c).
 */

#ifndef GHOTI_IO_GHCLI_SRC_CACHE_OBJECT_H
#define GHOTI_IO_GHCLI_SRC_CACHE_OBJECT_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/cache.h>
#include <ghoti.io/http-client/request.h>

#include <ghoti.io/http/headers.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** What a response is filed under. */
typedef struct GHCLI_CacheKey {
  uint8_t data[32];
} GHCLI_CacheKey;

/** What is written about a stored response. */
typedef struct GHCLI_CacheRecord {
  int status;
  GHCLI_Protocol protocol;
  int64_t asked_at; ///< When its request was sent, seconds since 1970.
  int64_t got_at;
  GHTTP_Headers * fields; ///< Those that are kept.
  GHTTP_Headers * asked;  ///< Of the request, those that `Vary` names.
} GHCLI_CacheRecord;

/** One more reference; NULL gives NULL. */
GHCLI_Cache * ghcli_cache_ref(GHCLI_Cache * cache);
const GHCLI_CacheStore * ghcli_cache_store(const GHCLI_Cache * cache);
uint64_t ghcli_cache_max_entry(const GHCLI_Cache * cache);

/** The key of a URL. */
void ghcli_cache_key(const char * scheme, const char * authority, size_t authority_len,
    const char * target, size_t target_len, GHCLI_CacheKey * out);

/** @p out_data is from @p allocator. ::GHCLI_ERR_LIMIT for too many fields. */
GHCLI_Result ghcli_cache_record_write(const GHCLI_Allocator * allocator,
    const GHCLI_CacheRecord * record, uint8_t ** out_data, size_t * out_len);
/** ::GHCLI_ERR_INVALID for what record_write did not write. Clear it after ::GHCLI_OK. */
GHCLI_Result ghcli_cache_record_read(const GHCLI_Allocator * allocator,
    const uint8_t * data, size_t len, GHCLI_CacheRecord * out);
void ghcli_cache_record_clear(GHCLI_CacheRecord * record);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_SRC_CACHE_OBJECT_H

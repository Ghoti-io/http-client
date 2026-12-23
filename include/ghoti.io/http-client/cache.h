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
 * @file cache.h
 *
 * Responses that are kept and used again (RFC 9111).
 *
 * A client has no cache unless it is given one (::GHCLI_ClientConfig.cache). The cache is a
 * private one: it is for one user, or for clients that may see the same things, and it keeps
 * what is marked `private`. What needs `Authorization` is kept for that value of it only.
 *
 * Responses to GET are kept, when they are whole, as they were received: still coded. A
 * stored response is told to a request as one from the server is, and ::GHCLI_End says that
 * it was. Its cookies and `Strict-Transport-Security` do not count again.
 *
 * **Where.** In memory, unless the cache is given a store (::GHCLI_CacheStore), which may be
 * a disk and may answer later. What a store is given can hold anything that a server sent
 * to the user, and the fields of the request that the response depends on.
 */

#ifndef GHOTI_IO_GHCLI_CACHE_H
#define GHOTI_IO_GHCLI_CACHE_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/allocator.h>
#include <ghoti.io/http-client/core.h>

#include <ghoti.io/cutil/loop.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The most a cache in memory holds if nothing else is said. */
#define GHCLI_CACHE_BYTES_DEFAULT (UINT64_C(64) << 20)
/** The most one response takes if nothing else is said. */
#define GHCLI_CACHE_ENTRY_BYTES_DEFAULT (UINT64_C(8) << 20)

/** @brief A cache. Clients of any thread may share one. */
typedef struct GHCLI_Cache GHCLI_Cache;

/** @brief One response that a store has, as it was given to it. */
typedef struct GHCLI_CacheEntry {
  uint64_t id;           ///< The store's name for it. None is used twice.
  const uint8_t * about; ///< What the cache wrote about it.
  size_t about_len;
  uint64_t content_len;
} GHCLI_CacheEntry;

/**
 * @brief Something a store was asked.
 *
 * It is the cache's, and stays where it is until it is answered or taken back. The store may
 * use `store_data` as it likes in between.
 */
typedef struct GHCLI_CacheAsk GHCLI_CacheAsk;
struct GHCLI_CacheAsk {
  GCU_Loop * loop; ///< Where it is to be answered.
  /**
   * The answer to `find`. Everything it is given is read before it returns. Called once, on
   * the thread of `loop`, and it may be before `find` returns. @p count is 0 for nothing,
   * and for a store that failed.
   */
  void (*found)(GHCLI_CacheAsk * ask, const GHCLI_CacheEntry * entries, size_t count);
  /**
   * The answer to `read`, in the same way. NULL for @p data when it is not to be had, for
   * the response was removed; else at least one octet and no more than were asked for.
   */
  void (*got)(GHCLI_CacheAsk * ask, const uint8_t * data, size_t len);
  void * user;       ///< The cache's.
  void * store_data; ///< The store's.
};

/** @brief A response that is being written to a store. The store's own. */
typedef struct GHCLI_CacheWrite GHCLI_CacheWrite;

/**
 * @brief Where a cache keeps responses. Every entry must be set but for `destroy`.
 *
 * Any thread may call any of them, more than one at once. None may call back into the
 * cache, or into a client, but for the answers of ::GHCLI_CacheAsk.
 *
 * A store forgets what it likes when it likes. A response that is found may be gone when it
 * is read; one that was committed may never be found.
 */
typedef struct GHCLI_CacheStore {
  void * user; ///< Given to each.
  /** Find the responses that were written under @p key, at most @p most: the newest. */
  void (*find)(void * user, const uint8_t * key, size_t key_len, size_t most,
      GHCLI_CacheAsk * ask);
  /** Read content of response @p id from @p at on, up to @p most octets. There is at least
   *  one. */
  void (*read)(void * user, uint64_t id, uint64_t at, size_t most, GHCLI_CacheAsk * ask);
  /** Take back what was asked and is not answered. It is not answered after this returns.
   *  On the thread of its loop. */
  void (*take_back)(void * user, GHCLI_CacheAsk * ask);
  /** Begin to write a response under @p key; NULL if it cannot be. */
  GHCLI_CacheWrite * (*begin)(void * user, const uint8_t * key, size_t key_len);
  /** Add content. 0 when it cannot be; what is written so far is dropped by `drop`. */
  int (*append)(void * user, GHCLI_CacheWrite * write, const uint8_t * data, size_t len);
  /** It is whole, and can be found from now on. Response @p instead_of, if it is there
   *  still, goes; 0 is none. The write is over whatever comes of it. */
  void (*commit)(void * user, GHCLI_CacheWrite * write, const uint8_t * about,
      size_t about_len, uint64_t instead_of);
  /** Forget what was written. */
  void (*drop)(void * user, GHCLI_CacheWrite * write);
  /** Write something else about response @p id, if it is there still. */
  void (*update)(void * user, uint64_t id, const uint8_t * about, size_t about_len);
  /** Forget all responses under @p key. One being written there is not found later. */
  void (*remove)(void * user, const uint8_t * key, size_t key_len);
  /** Forget everything, in the same way. */
  void (*clear)(void * user);
  /** The cache is gone, and with it all it asked for; NULL for nothing to do. */
  void (*destroy)(void * user);
} GHCLI_CacheStore;

/** @brief What a cache is made with. Zero is the default of each. */
typedef struct GHCLI_CacheConfig {
  uint64_t max_bytes; ///< All it holds in memory; not for a `store`.
  /** The most one response takes, its fields included. A larger one is not kept. */
  uint64_t max_entry_bytes;
  const GHCLI_CacheStore * store; ///< Copied; NULL for memory.
} GHCLI_CacheConfig;

/**
 * @brief Make a cache, empty but for what its store has.
 *
 * @param allocator Where it is, with all it holds in memory; NULL for the default. It must be
 *        safe from any thread, and outlive the cache.
 * @param config NULL for the defaults. Copied.
 * @param out_cache Receives it; ghcli_cache_release() it. Clients that were given it keep it
 *        for as long as they need it.
 * @return ::GHCLI_OK; ::GHCLI_ERR_INVALID, and then `destroy` of the store is not called; or
 *         ::GHCLI_ERR_OOM, the same.
 */
GHCLI_API GHCLI_Result ghcli_cache_create(const GHCLI_Allocator * allocator,
    const GHCLI_CacheConfig * config, GHCLI_Cache ** out_cache);

/** @brief Let go of a cache; NULL does nothing. */
GHCLI_API void ghcli_cache_release(GHCLI_Cache * cache);

/** @brief Forget every response. One that is being read by a request may be told to its
 *         end. */
GHCLI_API void ghcli_cache_clear(GHCLI_Cache * cache);

/** @brief The octets it holds in memory, its own upkeep included; 0 with a `store`. */
GHCLI_API uint64_t ghcli_cache_bytes(GHCLI_Cache * cache);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_CACHE_H

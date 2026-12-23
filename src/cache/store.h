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
 * The store in memory (store.c).
 */

#ifndef GHOTI_IO_GHCLI_SRC_CACHE_STORE_H
#define GHOTI_IO_GHCLI_SRC_CACHE_STORE_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/cache.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Make one. Its `destroy` frees it, when nothing is being written. */
GHCLI_Result ghcli_cache_memory(const GHCLI_Allocator * allocator, uint64_t max_bytes,
    uint64_t max_entry, GHCLI_CacheStore * out_store);
/** The octets it holds. */
uint64_t ghcli_cache_memory_bytes(const GHCLI_CacheStore * store);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_SRC_CACHE_STORE_H

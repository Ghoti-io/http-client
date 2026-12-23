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
 * @file hsts.h
 *
 * The hosts that want TLS (HTTP Strict Transport Security, RFC 6797).
 *
 * A host says so in a `Strict-Transport-Security` field over TLS, for some time, and maybe
 * for all the names below it. An `http:` URL of such a host is an `https:` one from then on,
 * in a redirect too, before anything is looked up or sent.
 *
 * **Every client does this**, and remembers for as long as it lives. To remember longer, or
 * to share it among clients, give them a store of your own (::GHCLI_ClientConfig.hsts), and
 * save it. The first request to a host is the weak one: add the hosts that are known to want
 * TLS with ghcli_hsts_add().
 */

#ifndef GHOTI_IO_GHCLI_HSTS_H
#define GHOTI_IO_GHCLI_HSTS_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/allocator.h>
#include <ghoti.io/http-client/cookies.h>
#include <ghoti.io/http-client/core.h>
#include <ghoti.io/http-client/url.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** How many hosts a store has room for if nothing else is said. */
#define GHCLI_HSTS_HOSTS_DEFAULT 10000u

/** @brief Hosts that want TLS. Any thread may use a store. */
typedef struct GHCLI_Hsts GHCLI_Hsts;

/**
 * @brief Make a store, empty.
 *
 * @param allocator Where it is; NULL for the default. It must be safe from any thread, and
 *        outlive the store.
 * @param max_hosts How many it has room for; 0 is ::GHCLI_HSTS_HOSTS_DEFAULT. When there are
 *        more, the one goes that said so the longest ago.
 * @param out_store Receives it; ghcli_hsts_release() it. Clients that were given it keep it
 *        for as long as they need it.
 * @return ::GHCLI_OK, ::GHCLI_ERR_INVALID or ::GHCLI_ERR_OOM.
 */
GHCLI_API GHCLI_Result ghcli_hsts_create(
    const GHCLI_Allocator * allocator, size_t max_hosts, GHCLI_Hsts ** out_store);

/** @brief Let go of a store; NULL does nothing. */
GHCLI_API void ghcli_hsts_release(GHCLI_Hsts * store);

/**
 * @brief Take what a `Strict-Transport-Security` field says.
 *
 * @param store The store.
 * @param url Whose response it is.
 * @param text The field's value.
 * @param len Its length.
 * @return ::GHCLI_OK; ::GHCLI_ERR_REFUSED for an `http:` URL, an address, or a field that is
 *         not as section 6.1 has it, all of which change nothing; ::GHCLI_ERR_INVALID; or
 *         ::GHCLI_ERR_OOM.
 */
GHCLI_API GHCLI_Result ghcli_hsts_receive(
    GHCLI_Hsts * store, const GHCLI_Url * url, const char * text, size_t len);

/**
 * @brief Say of a host that it wants TLS.
 *
 * @param store The store.
 * @param host Its name in ASCII and lower case, zero-ended, as ::GHCLI_Url.host has it.
 * @param seconds For how long. 0 says that it does not.
 * @param subdomains All the names below it do too.
 * @return ::GHCLI_OK, ::GHCLI_ERR_INVALID or ::GHCLI_ERR_OOM.
 */
GHCLI_API GHCLI_Result ghcli_hsts_add(
    GHCLI_Hsts * store, const char * host, uint64_t seconds, int subdomains);

/** @brief Whether the host of @p url wants TLS. */
GHCLI_API int ghcli_hsts_covers(GHCLI_Hsts * store, const GHCLI_Url * url);

/** @brief How many hosts it has. */
GHCLI_API size_t ghcli_hsts_count(GHCLI_Hsts * store);

/** @brief Forget all of them. */
GHCLI_API void ghcli_hsts_clear(GHCLI_Hsts * store);

/**
 * @brief Save a store as text. It tells which hosts were visited.
 *
 * @param store The store.
 * @param save Is given the text, and may use the store.
 * @param user Passed to @p save.
 * @return As ghcli_cookies_save().
 */
GHCLI_API GHCLI_Result ghcli_hsts_save(GHCLI_Hsts * store, GHCLI_SaveFn save, void * user);

/**
 * @brief Add what ghcli_hsts_save() saved, but for the hosts that the store has already.
 *
 * @param store The store.
 * @param text The text.
 * @param len Its length.
 * @param out_line As for ghcli_cookies_load().
 * @return As ghcli_cookies_load(), but after ::GHCLI_ERR_OOM some may have been added.
 */
GHCLI_API GHCLI_Result ghcli_hsts_load(
    GHCLI_Hsts * store, const char * text, size_t len, size_t * out_line);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_HSTS_H

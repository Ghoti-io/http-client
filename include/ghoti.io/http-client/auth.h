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
 * Authentication: Basic (RFC 7617), Bearer (RFC 6750) and Digest (RFC 7616).
 *
 * **Credentials are kept in a store**, each for an origin and, if wished, a realm. A
 * client has one for all its requests, or a request its own: a program that asks for
 * several people gives each person's requests that person's store. Without a store,
 * GHCLI_RequestHandler::on_challenge can answer for one request.
 *
 * **They are sent when they are asked for**: a 401 is answered with the strongest scheme
 * it offers that the store has something for, once, and if that is refused the 401 is the
 * response. The order is Digest with SHA-512-256, Digest with SHA-256, Bearer, Basic, and
 * Digest with MD5, which comes before Basic without TLS. What was accepted is sent
 * without being asked to where the server's challenge said it belongs. A request that has
 * an `Authorization` field of its own is left alone.
 *
 * **A redirect to another origin ends it** for the request: nothing of the store is sent
 * from then on, also if it is led back.
 *
 * **Secrets need TLS** (RFC 10095 section 3.2). A request with an `Authorization`
 * or a field marked `sensitive`, or that something of a store would go with, fails with ::GHCLI_CAUSE_INSECURE for an `http:` URL, before anything is sent.
 * Excepted are this machine, `127.0.0.0/8`, `::1` and `localhost`, when no proxy is on the
 * way, and the origins in
 * GHCLI_ClientConfig::cleartext_origins.
 *
 * What a store has is overwritten when it is freed.
 */

#ifndef GHOTI_IO_GHCLI_AUTH_H
#define GHOTI_IO_GHCLI_AUTH_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/allocator.h>
#include <ghoti.io/http-client/core.h>
#include <ghoti.io/http-client/url.h>

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** How many credentials a store can have. */
#define GHCLI_CREDENTIALS_MAX 1000u

/** @brief A way to say who asks. */
typedef enum GHCLI_AuthScheme {
  GHCLI_AUTH_NONE = 0, ///< None.
  GHCLI_AUTH_BASIC,    ///< Name and password as they are.
  GHCLI_AUTH_BEARER,   ///< A token as it is.
  GHCLI_AUTH_DIGEST,   ///< Proof that the password is known, for one request.
  GHCLI_AUTH_SCHEMES   ///< Number of these; not itself one.
} GHCLI_AuthScheme;

/** @brief A short name for @p scheme; never NULL. */
GHCLI_API const char * ghcli_auth_scheme_string(GHCLI_AuthScheme scheme);

/** @brief Who asks: a name and a password, a token, or both, of which the server's
 *         challenge chooses. The strings end with a zero, and are copied. */
typedef struct GHCLI_Credential {
  /** The origin it is for: the scheme, host and port of a URL. */
  const GHCLI_Url * origin;
  /** The realm it is for, as the server spells it. NULL is every realm that has no
   *  credential of its own. */
  const char * realm;
  /** In UTF-8, without control characters. With a colon it is for Digest only. */
  const char * username;
  const char * password; ///< The same; needed with a `username`.
  const char * token;    ///< For Bearer: letters, digits and `-._~+/`, then `=`.
  /** Send it to all of the origin without being asked: the token if there is one, else
   *  the name and password as Basic. Digest cannot do that before the first challenge. */
  int ahead;
  /** Answer Digest with MD5, and without `qop`, which is what RFC 2069 had. Whoever sees
   *  such an answer can find a password that is not very good. */
  int allow_old_digest;
} GHCLI_Credential;

/** @brief Credentials. Any thread may use one. */
typedef struct GHCLI_Credentials GHCLI_Credentials;

/**
 * @brief Make a store, empty.
 *
 * @param allocator Where it is; NULL for the default. It must be safe from any thread,
 *        and outlive the store.
 * @param out_store Receives it; ghcli_credentials_release() it. Clients and requests that
 *        were given it keep it for as long as they need it.
 * @return ::GHCLI_OK, ::GHCLI_ERR_INVALID or ::GHCLI_ERR_OOM.
 */
GHCLI_API GHCLI_Result ghcli_credentials_create(
    const GHCLI_Allocator * allocator, GHCLI_Credentials ** out_store);

/** @brief Let go of a store; NULL does nothing. */
GHCLI_API void ghcli_credentials_release(GHCLI_Credentials * store);

/**
 * @brief Add a credential, in place of the one for the same origin and realm.
 *
 * @param store The store.
 * @param credential What to add; copied.
 * @return ::GHCLI_OK; ::GHCLI_ERR_INVALID without an origin, with neither a name nor a
 *         token, with a name and no password, or for a string that is not as its field
 *         says; ::GHCLI_ERR_LIMIT past ::GHCLI_CREDENTIALS_MAX; or ::GHCLI_ERR_OOM. On a
 *         failure the store is as it was.
 */
GHCLI_API GHCLI_Result ghcli_credentials_add(
    GHCLI_Credentials * store, const GHCLI_Credential * credential);

/**
 * @brief Remove a credential, and what servers said about it.
 *
 * @param store The store.
 * @param origin Its origin; NULL removes all there are.
 * @param realm Its realm, or NULL for the one that has none.
 * @return How many were removed.
 */
GHCLI_API size_t ghcli_credentials_remove(
    GHCLI_Credentials * store, const GHCLI_Url * origin, const char * realm);

/** @brief One way that a server offers. Its strings end with a zero. */
typedef struct GHCLI_Challenge {
  GHCLI_AuthScheme scheme; ///< Never ::GHCLI_AUTH_NONE: others are left out.
  const char * realm;      ///< What to show a person; empty when there is none.
  const char * scope;      ///< Of Bearer: which rights a token needs; or NULL.
  const char * error;      ///< Of Bearer: what is wrong with the one sent; or NULL.
  int old_digest; ///< It needs ::GHCLI_Credential.allow_old_digest.
} GHCLI_Challenge;

/** @brief A 401 that nothing in a store answers. Valid during the call. */
typedef struct GHCLI_Challenged {
  const GHCLI_Url * url;               ///< Who asks.
  const GHCLI_Challenge * challenges;  ///< What it offers, in its order.
  size_t challenge_count;              ///< How many; at least one.
  GHCLI_AuthScheme refused; ///< What was sent, and refused; or ::GHCLI_AUTH_NONE.
} GHCLI_Challenged;

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_AUTH_H

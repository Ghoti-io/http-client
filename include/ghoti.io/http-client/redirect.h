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
 * @file redirect.h
 *
 * What a request does with a response that names another place for it (RFC 9110 section
 * 15.4). It follows by default, up to ten times: 301, 302, 303, 307 and 308. The
 * application is told of the last response only, and its handler may judge each step
 * (::GHCLI_RequestHandler.on_redirect).
 *
 * **What a place was trusted with stays with it.** When a redirect leads to another
 * origin, another port included, these are dropped for the rest of the request, also if
 * it is led back: `Authorization`, `Proxy-Authorization`, `Cookie`, `Referer`, `Origin`,
 * every field marked `sensitive`, and the client's certificate. The address rule and the
 * client's `allow` judge each place anew.
 */

#ifndef GHOTI_IO_GHCLI_REDIRECT_H
#define GHOTI_IO_GHCLI_REDIRECT_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/core.h>
#include <ghoti.io/http-client/url.h>

#include <ghoti.io/http/headers.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The most ::GHCLI_RedirectPolicy.count. */
#define GHCLI_REDIRECT_COUNT_MAX 100u

/** @brief Whether redirects are followed, and which. */
typedef struct GHCLI_RedirectPolicy {
  /** How many for one request; 0 follows none. The response past the last is told, so a
   *  loop ends. */
  uint32_t count;
  /** After 301 and 302, send a POST as a POST again. The specification lets it become a
   *  GET, which is the default and what browsers do. */
  int keep_post;
  /** Follow from `https:` to `http:`, where anyone on the way can read and change what is
   *  sent. */
  int allow_downgrade;
} GHCLI_RedirectPolicy;

/** @brief Set @p policy to its defaults: ten, a POST becomes a GET, and never from
 *         `https:` to `http:`. NULL does nothing. */
GHCLI_API void ghcli_redirect_policy_default(GHCLI_RedirectPolicy * policy);

/**
 * @brief Whether a policy can be used.
 *
 * @param policy What to check.
 * @param out_field Set to the name of the field that is refused, or to NULL when there is
 *        none. A static string. May be NULL.
 * @return ::GHCLI_OK; ::GHCLI_ERR_INVALID for a count above ::GHCLI_REDIRECT_COUNT_MAX,
 *         or NULL.
 */
GHCLI_API GHCLI_Result ghcli_redirect_policy_validate(
    const GHCLI_RedirectPolicy * policy, const char ** out_field);

/** @brief Why a redirect was told to the application and not followed. */
typedef enum GHCLI_RedirectStop {
  GHCLI_REDIRECT_NONE = 0, ///< The last response was no redirect.
  GHCLI_REDIRECT_COUNT,    ///< ::GHCLI_RedirectPolicy.count was reached, or is 0.
  /** `Location` is missing, is there more than once, or names nothing that this client
   *  can ask. */
  GHCLI_REDIRECT_LOCATION,
  GHCLI_REDIRECT_DOWNGRADE, ///< From `https:` to `http:`.
  GHCLI_REDIRECT_CONTENT,   ///< The content is wanted again and cannot be repeated.
  GHCLI_REDIRECT_DECLINED,  ///< `on_redirect` said no.
  GHCLI_REDIRECT_STOPS      ///< Number of these; not itself one.
} GHCLI_RedirectStop;

/** @brief A short name for @p stop; never NULL. */
GHCLI_API const char * ghcli_redirect_stop_string(GHCLI_RedirectStop stop);

/** @brief One redirect, about to be followed. Valid during the call. */
typedef struct GHCLI_Redirect {
  int status;                   ///< Of the response.
  const GHTTP_Headers * fields; ///< Its fields.
  const GHCLI_Url * from;       ///< What was asked.
  const GHCLI_Url * to;         ///< What will be.
  const char * method;          ///< With which method; zero-ended.
  int other_origin; ///< It is another origin: what the first was trusted with is dropped.
  uint32_t number;  ///< Of this redirect; the first is 1.
} GHCLI_Redirect;

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_REDIRECT_H

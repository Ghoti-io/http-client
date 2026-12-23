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
 * @file cookies.h
 *
 * Cookies, by draft-ietf-httpbis-rfc6265bis-22, which is to replace RFC 6265.
 *
 * **There are none until a client is given a jar** (::GHCLI_ClientConfig.cookies). It then
 * keeps what the `Set-Cookie` fields of every final response say, those of redirects and
 * failures too, and adds a `Cookie` field to each request that has cookies. A request with a
 * `Cookie` field of its own is sent with that one alone. Several clients may share a jar.
 *
 * **A jar needs a list of public suffixes** (suffixes.h), or `co.uk` could set a cookie for
 * every company below it. Without one, which has to be said, a cookie goes back to the very
 * host that set it and to no other.
 *
 * **Who caused a request** is up to the application, and matters for `SameSite`: see
 * ::GHCLI_CookieUse. If it says nothing, a request is as one that a person typed in.
 *
 * What a cookie says is as good as a password. It is overwritten when it is dropped, is in no
 * report, and leaves the library only in requests and by the functions below.
 */

#ifndef GHOTI_IO_GHCLI_COOKIES_H
#define GHOTI_IO_GHCLI_COOKIES_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/allocator.h>
#include <ghoti.io/http-client/core.h>
#include <ghoti.io/http-client/suffixes.h>
#include <ghoti.io/http-client/url.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The longest that a cookie is kept, in seconds: 400 days (section 5.5). */
#define GHCLI_COOKIE_AGE_MAX ((uint64_t)400 * 24 * 60 * 60)

/** The longest name and value of a cookie, together. */
#define GHCLI_COOKIE_SIZE_MAX 4096u

/** @brief Cookies. Any thread may use one. */
typedef struct GHCLI_Cookies GHCLI_Cookies;

/** @brief A jar's settings. Set the defaults with ghcli_cookie_config_default(). */
typedef struct GHCLI_CookieConfig {
  /** Where the jar is; NULL for the default. It must be safe from any thread, and outlive
   *  the jar. */
  const GHCLI_Allocator * allocator;
  GHCLI_Suffixes * suffixes; ///< The public suffixes. Required, or the next.
  int without_suffixes;      ///< There is no list, and `suffixes` is NULL.
  size_t max_cookies;        ///< How many in all; 3000 by default.
  size_t max_per_domain;     ///< How many of one `Domain`, or one host; 50 by default.
  uint64_t max_age_s; ///< The longest that one is kept; at most ::GHCLI_COOKIE_AGE_MAX.
  /** This machine, `localhost`, `127.0.0.0/8` and `::1`, may set and get `Secure` cookies
   *  over `http:` too. */
  int local_is_secure;
} GHCLI_CookieConfig;

/** @brief Set every field of @p config to its default; NULL does nothing. */
GHCLI_API void ghcli_cookie_config_default(GHCLI_CookieConfig * config);

/**
 * @brief Make a jar, empty.
 *
 * When there are more cookies than there is room for, those go first that a domain has too
 * many of, and of these the ones without `Secure`; and of each kind the longest unused.
 *
 * @param config The settings.
 * @param out_jar Receives it; ghcli_cookies_release() it. Clients that were given it keep it
 *        for as long as they need it.
 * @return ::GHCLI_OK; ::GHCLI_ERR_INVALID for neither a list nor `without_suffixes`, for
 *         both, or for a limit of 0 or an age over ::GHCLI_COOKIE_AGE_MAX; or
 *         ::GHCLI_ERR_OOM.
 */
GHCLI_API GHCLI_Result ghcli_cookies_create(
    const GHCLI_CookieConfig * config, GHCLI_Cookies ** out_jar);

/** @brief Let go of a jar; NULL does nothing. */
GHCLI_API void ghcli_cookies_release(GHCLI_Cookies * jar);

/** @brief What a request is about, as far as it matters for cookies. All zero is a GET that
 *         a person asked for. */
typedef struct GHCLI_CookieUse {
  /** The page or the program that caused it: only the site of this URL matters (section
   *  5.2). A cookie with `SameSite=Strict`, `Lax` or none said does not go with a request
   *  that another site caused, and is not taken from its response. NULL is nobody but the
   *  user. */
  const GHCLI_Url * site;
  /** It opens a page of its own, as a link does that was followed. Then a cookie that is not
   *  `Strict` goes with a safe method all the same, and any may be set. */
  int navigation;
  const char * method; ///< The method, zero-ended; NULL is GET.
  /** It is no request, but a script that asks. It neither gets nor sets nor replaces a
   *  cookie with `HttpOnly`. */
  int script;
} GHCLI_CookieUse;

/**
 * @brief Take a cookie as if it had come in a `Set-Cookie` field.
 *
 * @param jar The jar.
 * @param url Whose response it is, or whose script.
 * @param text The field's value.
 * @param len Its length.
 * @param use What the request was about; NULL is all zero.
 * @return ::GHCLI_OK, also when it says that a cookie is to go; ::GHCLI_ERR_REFUSED when the
 *         rules refuse it; ::GHCLI_ERR_INVALID; or ::GHCLI_ERR_OOM.
 */
GHCLI_API GHCLI_Result ghcli_cookies_receive(GHCLI_Cookies * jar, const GHCLI_Url * url,
    const char * text, size_t len, const GHCLI_CookieUse * use);

/**
 * @brief Write what a request's `Cookie` field would say, which is empty for no cookies.
 *
 * @param jar The jar.
 * @param url Where the request goes.
 * @param use What it is about; NULL is all zero.
 * @param buffer Receives the text and a zero; may be NULL when @p size is 0.
 * @param size The size of @p buffer.
 * @param out_len Receives the length of the text without its zero, also when it did not
 *        fit; may be NULL.
 * @return ::GHCLI_OK; ::GHCLI_ERR_LIMIT when it does not fit, with an empty string in
 *         @p buffer; ::GHCLI_ERR_INVALID; or ::GHCLI_ERR_OOM.
 */
GHCLI_API GHCLI_Result ghcli_cookies_write(GHCLI_Cookies * jar, const GHCLI_Url * url,
    const GHCLI_CookieUse * use, char * buffer, size_t size, size_t * out_len);

/** @brief Which requests of other sites a cookie goes with. */
typedef enum GHCLI_SameSite {
  GHCLI_SAME_SITE_DEFAULT = 0, ///< It says nothing; as `Lax`.
  GHCLI_SAME_SITE_NONE,        ///< All.
  GHCLI_SAME_SITE_LAX,         ///< Those that open a page, with a safe method.
  GHCLI_SAME_SITE_STRICT       ///< None.
} GHCLI_SameSite;

/** @brief A cookie, as it is kept. The strings end with a zero. */
typedef struct GHCLI_Cookie {
  const char * name;   ///< Its name, which may be empty.
  const char * value;  ///< What it says.
  const char * domain; ///< The host that set it, or its `Domain`.
  const char * path;   ///< The path it is for.
  /** It goes to `domain` alone, and not to the names below it. */
  int host_only;
  int secure;               ///< It goes over TLS only.
  int http_only;            ///< No script gets it.
  GHCLI_SameSite same_site; ///< Which other sites' requests it goes with.
  int session;              ///< It has no end of its own.
  int64_t expires;          ///< Its end, in seconds since 1970; not for `session`.
} GHCLI_Cookie;

/** @brief What is to become of a cookie. */
typedef enum GHCLI_CookieFate {
  GHCLI_COOKIE_KEEP = 0, ///< It stays.
  GHCLI_COOKIE_DROP      ///< It goes.
} GHCLI_CookieFate;

/**
 * @brief Look at every cookie, and drop some.
 *
 * @param jar The jar.
 * @param judge Is given each, and says what becomes of it. The jar is locked meanwhile: call
 *        nothing with it, nor with a client that has it.
 * @param user Passed to @p judge.
 * @return How many there are left.
 */
GHCLI_API size_t ghcli_cookies_each(GHCLI_Cookies * jar,
    GHCLI_CookieFate (*judge)(void * user, const GHCLI_Cookie * cookie), void * user);

/** @brief Drop every cookie that has no end of its own, as closing a browser does. The
 *         library does not know when a session is over. */
GHCLI_API void ghcli_cookies_end_session(GHCLI_Cookies * jar);

/** @brief Given what is to be kept, all of it at once. @return Nonzero when that went well.
 */
typedef int (*GHCLI_SaveFn)(void * user, const void * data, size_t len);

/**
 * @brief Save a jar as text, which says every cookie in full: keep it where nobody else can
 *        read it.
 *
 * @param jar The jar.
 * @param with_session Save the cookies too that have no end of their own.
 * @param save Is given the text, and may use the jar.
 * @param user Passed to @p save.
 * @return ::GHCLI_OK; ::GHCLI_ERR_IO when @p save says so; ::GHCLI_ERR_INVALID; or
 *         ::GHCLI_ERR_OOM.
 */
GHCLI_API GHCLI_Result ghcli_cookies_save(
    GHCLI_Cookies * jar, int with_session, GHCLI_SaveFn save, void * user);

/**
 * @brief Add what ghcli_cookies_save() saved. A cookie that the jar has already stays as it
 *        is, and those that have ended meanwhile, or that the list of suffixes now refuses,
 *        are left out.
 *
 * @param jar The jar.
 * @param text The text.
 * @param len Its length.
 * @param out_line Receives the number of the line that is not as it was written, 1 for the
 *        first, or 0; may be NULL.
 * @return ::GHCLI_OK; ::GHCLI_ERR_INVALID or ::GHCLI_ERR_OOM, and then the jar is as it was;
 *         ::GHCLI_ERR_UNSUPPORTED for text of a later version.
 */
GHCLI_API GHCLI_Result ghcli_cookies_load(
    GHCLI_Cookies * jar, const char * text, size_t len, size_t * out_line);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_COOKIES_H

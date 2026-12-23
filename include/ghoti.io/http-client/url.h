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
 * @file url.h
 *
 * Absolute `http:` and `https:` URLs: reading, resolving a reference, comparing
 * origins and writing.
 */

#ifndef GHOTI_IO_GHCLI_URL_H
#define GHOTI_IO_GHCLI_URL_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/allocator.h>
#include <ghoti.io/http-client/core.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The longest URL or reference that is read, in bytes. */
#define GHCLI_URL_MAX 65536u

/** The schemes this library speaks. */
typedef enum {
  GHCLI_SCHEME_HTTP = 0, ///< `http:`, port 80.
  GHCLI_SCHEME_HTTPS     ///< `https:`, port 443.
} GHCLI_Scheme;

/** What the host of a URL is. */
typedef enum {
  GHCLI_HOST_NAME = 0, ///< A name, to be looked up.
  GHCLI_HOST_IPV4,     ///< An IPv4 address.
  GHCLI_HOST_IPV6      ///< An IPv6 address.
} GHCLI_HostKind;

/** How strictly ghcli_url_resolve() reads a reference. */
typedef enum {
  /** RFC 3986 as written. */
  GHCLI_REFERENCE_STRICT = 0,
  /**
   * As a `Location` field needs: spaces and octets that are not ASCII, which
   * servers send unencoded, are percent-encoded in the path, the query and the
   * fragment. Everything else is as strict.
   */
  GHCLI_REFERENCE_LOCATION
} GHCLI_ReferenceMode;

/** What ghcli_url_write() leaves out. */
typedef enum {
  GHCLI_URL_WHOLE = 0,       ///< Nothing.
  GHCLI_URL_NO_FRAGMENT = 1, ///< The fragment.
  /** The query, which often holds secrets, and the fragment: for reports. */
  GHCLI_URL_NO_QUERY = 2
} GHCLI_UrlPart;

/**
 * @brief A URL that has been read.
 *
 * Made by ghcli_url_parse() or ghcli_url_resolve() and released with
 * ghcli_url_free(). It is only to be read: the strings end with a zero and
 * live as long as it does.
 */
typedef struct GHCLI_Url {
  GHCLI_Scheme scheme;      ///< The scheme.
  GHCLI_HostKind host_kind; ///< What the host is.
  /** The host in lower case and in ASCII, as the DNS and `Host` have it; an
   *  IPv6 address in its usual short form and without its brackets. Never
   *  empty. */
  const char * host;
  size_t host_len;     ///< The length of `host`.
  uint8_t address[16]; ///< An address in network order; IPv4 uses four.
  uint16_t port;       ///< The port, the scheme's own when none was written.
  /** The path. It starts with `/` and has no `.` or `..` segments. */
  const char * path;
  size_t path_len;       ///< The length of `path`.
  const char * query;    ///< After the `?`; NULL when there is no `?`.
  size_t query_len;      ///< The length of `query`.
  const char * fragment; ///< After the `#`; NULL when there is no `#`.
  size_t fragment_len;   ///< The length of `fragment`.
  const GHCLI_Allocator * allocator; ///< The library's: what frees it.
} GHCLI_Url;

/**
 * @brief Read an absolute URL.
 *
 * RFC 3986, strictly. Refused as ::GHCLI_ERR_INVALID: user information
 * (RFC 9110 section 4.2.4); an empty host; a percent sign, or anything but
 * letters, digits, `-`, `.` and `_`, in a host name; a label of more than 63
 * octets or a name of more than 253; a host that some resolvers read as an
 * address and that is not one in its ordinary form (`127.1`, `0x7f.1`); port 0
 * and ports above 65535; and any octet that RFC 3986 does not allow where it
 * stands, spaces, controls and backslashes among them.
 *
 * A host in Unicode, as UTF-8, becomes its ASCII form by UTS #46, and what
 * comes out is held to the same rules: `http://Bücher.example/` has the host
 * `xn--bcher-kva.example`. A name that is ASCII is not converted, so an `xn--`
 * label in one is not checked.
 *
 * @param text The URL; it needs no zero at its end.
 * @param len The length of @p text.
 * @param allocator Where the URL is allocated; NULL for the default.
 * @param out_url Receives the URL; written only on success.
 * @return ::GHCLI_OK; ::GHCLI_ERR_INVALID; ::GHCLI_ERR_UNSUPPORTED for another
 *         scheme; ::GHCLI_ERR_LIMIT past ::GHCLI_URL_MAX; or ::GHCLI_ERR_OOM.
 */
GHCLI_API GHCLI_Result ghcli_url_parse(const char * text, size_t len,
    const GHCLI_Allocator * allocator, GHCLI_Url ** out_url);

/**
 * @brief Resolve a reference against a URL (RFC 3986 section 5.2).
 *
 * @param base What the reference is relative to.
 * @param reference The reference: a whole URL, or part of one.
 * @param len The length of @p reference.
 * @param mode How strictly to read it.
 * @param allocator Where the URL is allocated; NULL for the default.
 * @param out_url Receives the URL; written only on success.
 * @return As ghcli_url_parse(). The fragment is the reference's own: @p base's
 *         is not kept.
 */
GHCLI_API GHCLI_Result ghcli_url_resolve(const GHCLI_Url * base,
    const char * reference, size_t len, GHCLI_ReferenceMode mode,
    const GHCLI_Allocator * allocator, GHCLI_Url ** out_url);

/**
 * @brief Release a URL.
 *
 * @param url The URL; NULL does nothing.
 */
GHCLI_API void ghcli_url_free(GHCLI_Url * url);

/**
 * @brief Whether two URLs have one origin: scheme, host and port.
 *
 * Hosts are compared as they are written, in lower case, and addresses by
 * their octets. `example.com.` is not `example.com`.
 *
 * @param a A URL.
 * @param b Another.
 * @return Nonzero when they do; 0 when they do not or one is NULL.
 */
GHCLI_API int ghcli_url_origin_equal(const GHCLI_Url * a, const GHCLI_Url * b);

/**
 * @brief Write a URL as text.
 *
 * A port that is the scheme's own is left out.
 *
 * @param url The URL.
 * @param without What to leave out: ::GHCLI_UrlPart values, or'ed together.
 * @param buffer Receives the text and a zero; may be NULL when @p size is 0.
 * @param size The size of @p buffer.
 * @param out_len Receives the length of the text without its zero, also when
 *        it did not fit; may be NULL.
 * @return ::GHCLI_OK; ::GHCLI_ERR_LIMIT when it does not fit, with an empty
 *         string in @p buffer; or ::GHCLI_ERR_INVALID.
 */
GHCLI_API GHCLI_Result ghcli_url_write(const GHCLI_Url * url, unsigned without,
    char * buffer, size_t size, size_t * out_len);

/**
 * @brief Write the host and port as a `Host` field has them.
 *
 * An IPv6 address is in brackets, and a port that is the scheme's own is left
 * out.
 *
 * @param url The URL.
 * @param buffer As for ghcli_url_write().
 * @param size As for ghcli_url_write().
 * @param out_len As for ghcli_url_write().
 * @return As ghcli_url_write().
 */
GHCLI_API GHCLI_Result ghcli_url_write_host(
    const GHCLI_Url * url, char * buffer, size_t size, size_t * out_len);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_URL_H

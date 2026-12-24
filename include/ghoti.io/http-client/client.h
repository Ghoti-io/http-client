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
 * @file client.h
 *
 * The client: the settings requests are made with, and what they share.
 *
 * A client may be used from any thread, by requests on any number of event loops.
 */

#ifndef GHOTI_IO_GHCLI_CLIENT_H
#define GHOTI_IO_GHCLI_CLIENT_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/allocator.h>
#include <ghoti.io/http-client/cache.h>
#include <ghoti.io/http-client/cookies.h>
#include <ghoti.io/http-client/core.h>
#include <ghoti.io/http-client/hsts.h>
#include <ghoti.io/http-client/limits.h>
#include <ghoti.io/http-client/proxy.h>
#include <ghoti.io/http-client/redirect.h>
#include <ghoti.io/http-client/request.h>
#include <ghoti.io/http-client/retry.h>
#include <ghoti.io/http-client/tls.h>
#include <ghoti.io/http-client/url.h>

#include <ghoti.io/net/address.h>
#include <ghoti.io/net/resolve.h>

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Whether a request may go to @p url.
 *
 * Called on the request's loop, from several loops at once, before the host is looked
 * up. It sees the host's text and cannot judge where a name leads: that is what
 * ::GHCLI_ClientConfig.address_rule is for. It is asked again for each redirect.
 *
 * @return Nonzero to go on; 0 ends the request with ::GHCLI_CAUSE_POLICY.
 */
typedef int (*GHCLI_AllowFn)(void * user, const GHCLI_Url * url);

/** @brief A client's settings. Set the defaults with ghcli_client_config_default(). */
typedef struct GHCLI_ClientConfig {
  /** Where everything is allocated, up to ::GHCLI_Limits.max_memory_bytes; NULL for
   *  the default. It must be safe from any thread, and outlive the client. */
  const GHCLI_Allocator * allocator;
  GHCLI_Limits limits;     ///< How much.
  GHCLI_Timeouts timeouts; ///< How long.
  /**
   * Where requests may go; copied. NULL, the default, allows every address, private
   * ones too. **A program that fetches URLs others chose sets a rule of zero**, which
   * allows public addresses only: such a URL can otherwise reach the program's own
   * machine and network. Each address a name leads to is judged, and the connection
   * goes to one that was; one refused address refuses the name. Through a proxy that
   * cannot be known: see `proxy_past_rule`.
   */
  const GNIO_AddressRule * address_rule;
  GHCLI_AllowFn allow;     ///< Judges the URL itself; NULL allows every one.
  void * allow_user;       ///< Passed to `allow`.
  /** The `User-Agent` of requests that set none; copied. NULL is this library's name,
   *  without a version; an empty string sends no such field. */
  const char * user_agent;
  /** Looks names up; NULL for the system's. Borrowed for the client's life, and
   *  called on every loop that requests are started on. */
  const GNIO_Resolver * resolver;
  /** When a request is sent again because of its response's status; never, by default
   *  (retry.h). */
  GHCLI_RetryPolicy retry;
  /** Which redirects are followed, for requests that do not say (redirect.h). */
  GHCLI_RedirectPolicy redirect;
  /** Which version of HTTP requests go in that do not say. */
  GHCLI_Protocol protocol;
  /** Who asks, where servers want to know; NULL for nobody (auth.h). */
  GHCLI_Credentials * credentials;
  /**
   * Where responses are kept to be used again; NULL, the default, for none (cache.h). A
   * private cache: share one only among clients whose users may see each other's responses.
   * A client with credentials or a certificate of its own uses only what it stored itself.
   */
  GHCLI_Cache * cache;
  /** Where cookies are kept; NULL, the default, for none (cookies.h). */
  GHCLI_Cookies * cookies;
  /** Which hosts want TLS; NULL for a store of the client's own (hsts.h). */
  GHCLI_Hsts * hsts;
  int without_hsts; ///< Remember none, and `hsts` is NULL.
  /** The `http:` origins that secrets may go to all the same, as URLs: anyone on the way
   *  can read them (RFC 10095 section 3.3). Copied. */
  const char * const * cleartext_origins;
  size_t cleartext_origin_count; ///< How many.
  GHCLI_TlsSettings tls; ///< How `https:` origins are trusted (tls.h).
  const GHCLI_ProxyChain * proxy; ///< What requests go through (proxy.h); NULL for none.
  /** Says it for each URL instead; NULL for none. */
  GHCLI_ChooseProxyFn choose_proxy;
  void * choose_proxy_user; ///< Passed to `choose_proxy`.
  /** How proxies are trusted that are spoken with over TLS, and what they are shown. NULL
   *  is as in `tls`, with no certificate of the client's. Not kept. */
  const GHCLI_TlsSettings * proxy_tls;
  /**
   * Let requests with an address rule go through a proxy. **The rule then judges only
   * addresses in URLs**, and `localhost`: the proxy looks names up, and goes where they
   * lead. Without this, such a request ends with ::GHCLI_CAUSE_POLICY when a proxy is
   * chosen for it. The proxies' own addresses are never judged.
   */
  int proxy_past_rule;
} GHCLI_ClientConfig;

/** @brief Set every field of @p config to its default; NULL does nothing. */
GHCLI_API void ghcli_client_config_default(GHCLI_ClientConfig * config);

/**
 * @brief Make a client.
 *
 * @param config The settings; NULL for the defaults.
 * @param out_client Receives the client; destroy it with ghcli_client_destroy().
 * @param out_problem Receives what was wrong with the settings, a static string: the
 *        field of ::GHCLI_Limits, ::GHCLI_Timeouts, ::GHCLI_RedirectPolicy or
 *        ::GHCLI_RetryPolicy, or a sentence; NULL when that is not why. May be NULL.
 * @return ::GHCLI_OK; ::GHCLI_ERR_INVALID for settings that cannot be used;
 *         ::GHCLI_ERR_IO when the system's trusted roots are wanted and none could be
 *         read; ::GHCLI_ERR_OOM.
 */
GHCLI_API GHCLI_Result ghcli_client_create(const GHCLI_ClientConfig * config,
    GHCLI_Client ** out_client, const char ** out_problem);

/**
 * @brief Give a client that is running other settings. From any thread.
 *
 * Checked whole, and applied whole or not at all. Requests created afterwards go by the new
 * ones; one that was created before keeps what it was created with, retries and redirects
 * included, and so does its connection. A new request takes no connection that the old
 * settings made, and those are closed as they fall idle. TLS sessions are not carried over.
 *
 * What a client is made with and keeps cannot differ from what it was created with:
 * `allocator`, `resolver`, `credentials`, `cache`, `cookies`, `hsts`, `without_hsts`, and the
 * limits `max_memory_bytes`, `max_connections` and `max_waiting`. So the configuration to
 * give is the one it was created with, changed.
 *
 * @param client The client.
 * @param config All of its settings; what it points at is copied or borrowed as
 *               ghcli_client_create() does.
 * @param out_problem As for ghcli_client_create().
 * @return ::GHCLI_OK; what ghcli_client_create() returns for the same fault; or
 *         ::GHCLI_ERR_REFUSED for a client that is being drained.
 */
GHCLI_API GHCLI_Result ghcli_client_configure(GHCLI_Client * client,
    const GHCLI_ClientConfig * config, const char ** out_problem);

/**
 * @brief Finish what the client is doing, and take nothing more on. From any thread.
 *
 * A request that waits, for a connection, a turn or the delay before it is sent again, ends at
 * once, and so does every one that a loop takes up afterwards: each with ::GHCLI_ERR_REFUSED
 * and ::GHCLI_CAUSE_DRAINING. One that has been sent goes on for up to @p within_ms, and is
 * then canceled with the same cause. A WebSocket is closed with 1001 (RFC 6455 section
 * 7.4.1). When the last request is over, the connections are closed, HTTP/2 ones with
 * GOAWAY (RFC 9113 section 6.8), and @p done is called, once. The client can then be
 * destroyed; it is not usable for anything else.
 *
 * @param client The client.
 * @param within_ms How long what has been sent may take; 0 cancels it.
 * @param done Called on the loop thread of the request that ended last, after its `on_end`;
 *             from inside this call when no request is under way. NULL for none. Do not
 *             destroy the client from inside it.
 * @param user Given to @p done.
 * @return ::GHCLI_OK; ::GHCLI_ERR_INVALID for no client; ::GHCLI_ERR_REFUSED when it is
 *         being drained already.
 */
GHCLI_API GHCLI_Result ghcli_client_drain(GHCLI_Client * client, uint64_t within_ms,
    void (*done)(void * user), void * user);

/**
 * @brief Destroy a client that nothing uses any more.
 *
 * Release every request first. This then lets the connections go that were kept, each
 * on its loop, which has to run for it; or destroy the loops first, which does the
 * same. A connection or a lookup that is
 * being given up holds the client a little longer than its request, and one whose TLS
 * failed for up to two seconds, while the server is told why. What the cache asks behind a
 * stale response is canceled.
 *
 * @param client The client; NULL does nothing. No request is made with it from the
 *        first call on.
 * @return ::GHCLI_OK; ::GHCLI_ERR_REFUSED while something is left: run the loops
 *         and call this again.
 */
GHCLI_API GHCLI_Result ghcli_client_destroy(GHCLI_Client * client);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_CLIENT_H

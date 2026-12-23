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
 * Proxies: which requests go through one, and how it is spoken with.
 *
 * **A chain** is one proxy or several, each reached through the ones before it. A client
 * has one for all its requests (::GHCLI_ClientConfig.proxy), or a function that says for
 * each URL (::GHCLI_ClientConfig.choose_proxy). ghcli_proxy_rules_choose() is such a
 * function, for rules like those of the environment's variables. **The environment is not
 * read unless asked**, with ghcli_proxy_from_env().
 *
 * **How a request goes.** For an `https:` URL the proxies carry a tunnel, made with
 * `CONNECT` or by SOCKS5, in which TLS runs with the server: a proxy sees its name and
 * port, and nothing of the request. An `http:` URL goes the same way when the last proxy
 * is a SOCKS5 one or the request is for HTTP/2 only. Otherwise it is sent to that proxy,
 * which passes it on (RFC 9112 section 3.2.2), reads it, and may answer in the server's
 * place: a 403 or a 502 may be its own.
 *
 * **Names are not looked up here**, but for the first proxy's: the last one is given the
 * server's as it is.
 *
 * **What fails.** A proxy that refuses or cannot be spoken with ends the request with
 * ::GHCLI_CAUSE_PROXY, ::GHCLI_CAUSE_PROXY_REFUSED or ::GHCLI_CAUSE_PROXY_AUTH, and
 * ::GHCLI_End.proxy says which one and why. What it said is never given as the server's
 * response. No request goes past a proxy that was chosen for it.
 *
 * **Who asks** is told to the proxy that it is for, when it asks with a 407, by the rules
 * of auth.h. A server never sees it, and a proxy sees nothing of what is for the server
 * but in a request that it passes on. A password for a ::GHCLI_PROXY_HTTP or a
 * ::GHCLI_PROXY_SOCKS5 proxy can be read on the way there.
 */

#ifndef GHOTI_IO_GHCLI_PROXY_H
#define GHOTI_IO_GHCLI_PROXY_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/allocator.h>
#include <ghoti.io/http-client/core.h>
#include <ghoti.io/http-client/url.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The most proxies in a chain. */
#define GHCLI_PROXIES_MAX 4u

/** How much of what a proxy says with a refusal is kept, in bytes. */
#define GHCLI_PROXY_CONTENT_MAX 65536u

/** @brief How a proxy is spoken with. */
typedef enum GHCLI_ProxyKind {
  GHCLI_PROXY_HTTP = 1, ///< HTTP/1.1.
  GHCLI_PROXY_HTTPS,    ///< The same inside TLS.
  GHCLI_PROXY_SOCKS5    ///< SOCKS version 5 (RFC 1928).
} GHCLI_ProxyKind;

/** @brief One proxy. The strings end with a zero, and are copied. */
typedef struct GHCLI_Proxy {
  GHCLI_ProxyKind kind; ///< How it is spoken with.
  const char * host;    ///< Its name or address, as in a URL.
  uint16_t port;        ///< Its port; 0 is 80, 443 or 1080, by its kind.
  /** Who asks, or NULL: as in ::GHCLI_Credential. SOCKS5 takes 1 to 255 octets of each,
   *  and sends them unprotected (RFC 1929). */
  const char * username;
  const char * password; ///< Needed with a `username`.
  const char * token;    ///< For Bearer; not for SOCKS5.
  int ahead;             ///< As in ::GHCLI_Credential.
  int allow_old_digest;  ///< The same.
} GHCLI_Proxy;

/** @brief The proxies on a way, the first one first. It never changes, and any thread may
 *         use it. */
typedef struct GHCLI_ProxyChain GHCLI_ProxyChain;

/**
 * @brief Make a chain. Requests share connections when they go by the same one: not by
 *        another that is like it.
 *
 * @param allocator Where it is; NULL for the default. It must be safe from any thread,
 *        and outlive the chain.
 * @param proxies The proxies, the first one first.
 * @param count How many, 1 to ::GHCLI_PROXIES_MAX.
 * @param out_chain Receives it; ghcli_proxy_chain_release() it. A client keeps what it was
 *        given for as long as it needs it.
 * @return ::GHCLI_OK; ::GHCLI_ERR_INVALID for what no proxy can be; ::GHCLI_ERR_OOM.
 */
GHCLI_API GHCLI_Result ghcli_proxy_chain_create(const GHCLI_Allocator * allocator,
    const GHCLI_Proxy * proxies, size_t count, GHCLI_ProxyChain ** out_chain);

/**
 * @brief Make a chain of the one proxy that a URL names, as programs' settings have it.
 *
 * `http:`, `https:`, and `socks5:` or `socks5h:`, which are the same here; without a
 * scheme, `http:`. A user name and a password may be before the host, percent-encoded.
 * After it there is nothing but a `/`.
 *
 * @param text The URL; it needs no zero at its end.
 * @param len Its length.
 * @param allocator As for ghcli_proxy_chain_create().
 * @param out_chain The same.
 * @return As ghcli_proxy_chain_create(); ::GHCLI_ERR_UNSUPPORTED for another scheme.
 */
GHCLI_API GHCLI_Result ghcli_proxy_chain_parse(const char * text, size_t len,
    const GHCLI_Allocator * allocator, GHCLI_ProxyChain ** out_chain);

/** @brief Let go of a chain; NULL does nothing. Its passwords are overwritten when the
 *         last has. */
GHCLI_API void ghcli_proxy_chain_release(GHCLI_ProxyChain * chain);

/**
 * @brief Choose the proxies for a request.
 *
 * Called on the request's loop, from several loops at once, when it begins and for each
 * redirect.
 *
 * @param user ::GHCLI_ClientConfig.choose_proxy_user.
 * @param url Where it goes.
 * @return The chain, which has to be there until the client is destroyed; or NULL to go
 *         without one.
 */
typedef const GHCLI_ProxyChain * (*GHCLI_ChooseProxyFn)(
    void * user, const GHCLI_Url * url);

// ---- Rules -----------------------------------------------------------------------------

/** @brief Rules as text. NULL for what is not said. */
typedef struct GHCLI_ProxyTexts {
  /** The proxy for `https:` URLs, as ghcli_proxy_chain_parse() reads it; empty for none. */
  const char * https;
  const char * http; ///< The one for `http:` URLs.
  const char * all;  ///< The one for whichever of the two is not said.
  /**
   * Where no proxy is used, separated by commas or spaces. `*` is everywhere. A name is
   * that host and all under it, also written `.name` or `*.name`. An address is itself,
   * and `address/bits` a network. After each may be `:port`, for which an IPv6 address
   * needs its brackets. What is none of these is passed over.
   */
  const char * none;
} GHCLI_ProxyTexts;

/** @brief Rules that were read. They never change, and any thread may use them. */
typedef struct GHCLI_ProxyRules GHCLI_ProxyRules;

/**
 * @brief Read rules.
 *
 * @param allocator Where they are; NULL for the default.
 * @param texts What they say.
 * @param out_rules Receives them; ghcli_proxy_rules_free() them.
 * @param out_problem Receives the name of the text that is wrong, a static string, or
 *        NULL. May be NULL.
 * @return ::GHCLI_OK; ::GHCLI_ERR_INVALID or ::GHCLI_ERR_UNSUPPORTED for a proxy that
 *         cannot be read; ::GHCLI_ERR_OOM.
 */
GHCLI_API GHCLI_Result ghcli_proxy_rules_create(const GHCLI_Allocator * allocator,
    const GHCLI_ProxyTexts * texts, GHCLI_ProxyRules ** out_rules,
    const char ** out_problem);

/**
 * @brief Read the rules in the environment, now and never again.
 *
 * `https_proxy`, `http_proxy`, `all_proxy` and `no_proxy`, or their names in upper case
 * where those are not set. **`HTTP_PROXY` is not read**: in a CGI program it is what a
 * request's `Proxy` field said, and whoever sent that would choose the proxy. Where the
 * system takes the two names for one, `http_proxy` is not read in a CGI program. The
 * environment must not be changed meanwhile.
 *
 * @param allocator As for ghcli_proxy_rules_create().
 * @param out_rules The same. With nothing set they choose no proxy.
 * @param out_problem Receives the variable, in lower case.
 * @return As ghcli_proxy_rules_create().
 */
GHCLI_API GHCLI_Result ghcli_proxy_from_env(const GHCLI_Allocator * allocator,
    GHCLI_ProxyRules ** out_rules, const char ** out_problem);

/**
 * @brief What the rules say for a URL: a ::GHCLI_ChooseProxyFn, whose `user` are the
 *        rules.
 *
 * This machine is never reached by a proxy: `localhost` and what is under it,
 * `127.0.0.0/8` and `::1`.
 */
GHCLI_API const GHCLI_ProxyChain * ghcli_proxy_rules_choose(
    void * rules, const GHCLI_Url * url);

/** @brief Free rules, and let go of their chains. NULL does nothing. */
GHCLI_API void ghcli_proxy_rules_free(GHCLI_ProxyRules * rules);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_PROXY_H

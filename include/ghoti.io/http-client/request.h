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
 * @file request.h
 *
 * One request: what is asked for, what is told of the answer, and how it ends.
 *
 * A request is made with ghcli_request_create() and started on an event loop with
 * ghcli_request_start(). Its callbacks run on that loop's thread, in this order:
 * interim heads, the final head, content, trailers, and **exactly one end**,
 * whatever happens. None is called from inside ghcli_request_start(), _cancel() or
 * _release().
 *
 * **Connections** are kept and used again, by one request at a time in HTTP/1.1. A
 * request waits for one when as many are open as ::GHCLI_Limits allows.
 *
 * **A request may be sent more than once** for one start, and the application is told
 * only of the last time. It happens unasked where it can do no harm:
 *
 * - The server certainly did nothing with it: any request.
 * - A connection that was kept from before ended with no response: once, and only an
 *   idempotent request, since the server may have acted on it (RFC 9110 section 9.2.2).
 *   So for a 408 on such a connection.
 * - A 421 is asked again once on another connection (section 15.5.20), and a 417 once
 *   without `Expect` (section 10.1.1).
 *
 * That is three times at most. ::GHCLI_ClientConfig.retry adds statuses such as 503.
 * Content the application has begun to send is repeated only if it says that it can
 * start over (`on_rewind`). ::GHCLI_RequestOptions.once rules all of it out.
 *
 * **A redirect is followed**, ten times at most unless ::GHCLI_RedirectPolicy says
 * otherwise, and only the last response is told. What is not sent to another origin is in
 * redirect.h.
 *
 * **Content comes decoded.** `gzip`, `deflate`, `br` and `zstd` are asked for and undone,
 * within ::GHCLI_Limits.max_content_bytes and ::GHCLI_Limits.max_decoded_ratio, as fast as
 * the application reads. ::GHCLI_Head.decoded says so. Content of any other coding, or of
 * more than two, is told as it came, and so is that of a request that has its own
 * `Accept-Encoding`, or a `Range`, or ::GHCLI_RequestOptions.as_sent.
 *
 * **Threads.** ghcli_request_cancel() and ghcli_request_release() may be called
 * from any thread. Everything else is for the loop's thread, once the request is
 * started, and may be called from inside a callback, for the same request or
 * another.
 *
 * **A loop is not destroyed under a request.** Cancel what is on it, and run it until
 * each has ended and what they left has been put away: until ghcli_client_destroy()
 * takes the client, say, or a turn or two after the last end.
 */

#ifndef GHOTI_IO_GHCLI_REQUEST_H
#define GHOTI_IO_GHCLI_REQUEST_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/auth.h>
#include <ghoti.io/http-client/core.h>
#include <ghoti.io/http-client/redirect.h>
#include <ghoti.io/http-client/tls.h>
#include <ghoti.io/http-client/url.h>

#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/cutil/socket.h>
#include <ghoti.io/http/headers.h>
#include <ghoti.io/net/address.h>
#include <ghoti.io/net/dial.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief What requests are made with; client.h. */
typedef struct GHCLI_Client GHCLI_Client;
/** @brief A request. */
typedef struct GHCLI_Request GHCLI_Request;

// ---- What is asked for ------------------------------------------------------------

/** @brief A field of a request. */
typedef struct GHCLI_Field {
  const char * name;  ///< Its name.
  size_t name_len;    ///< Its length.
  const char * value; ///< Its value.
  size_t value_len;   ///< Its length.
  int sensitive;      ///< Never put into a compression table (RFC 7541 section 7.1.3).
} GHCLI_Field;

/** @brief The content of a request. */
typedef enum GHCLI_ContentKind {
  GHCLI_CONTENT_NONE = 0, ///< None.
  /** ::GHCLI_RequestOptions.content, which is copied. */
  GHCLI_CONTENT_BYTES,
  /** Sent with ghcli_request_send(), as much as
   *  ::GHCLI_RequestOptions.content_length says. */
  GHCLI_CONTENT_LENGTH,
  /** Sent with ghcli_request_send(), of a length not known; trailers may follow. */
  GHCLI_CONTENT_STREAMED
} GHCLI_ContentKind;

/**
 * @brief Whether a request may be sent before the TLS handshake is over, as early data
 * (RFC 8446 section 2.3).
 *
 * It saves a round trip on a new connection to a server that was asked before and offered
 * it. **Whoever records such a request can send it to the server again**, so it is done
 * only when asked, and only for a method that is safe (RFC 9110 section 9.2.1: GET, HEAD,
 * OPTIONS, TRACE) without content, to an `https:` server that is not reached by handing
 * the request to a proxy. Otherwise, and where the server or the session does not permit
 * it, the request goes after the handshake as usual. One that the server answers with 425
 * (Too Early) is sent again after the handshake (RFC 8470 section 5.2), and so is one that
 * cannot be sent again as it was written.
 */
typedef enum GHCLI_EarlyData {
  GHCLI_EARLY_NEVER = 0, ///< After the handshake.
  /** Early, unless it says who is asking: with `Authorization`, `Cookie` or
   *  `Proxy-Authorization`, or on a session of a client with a certificate. */
  GHCLI_EARLY_ANONYMOUS,
  GHCLI_EARLY_ALWAYS, ///< Early, whoever it says is asking.
} GHCLI_EarlyData;

/** @brief Which version of HTTP a request may go in. */
typedef enum GHCLI_Protocol {
  /** In a request, what its client says. In a client, HTTP/2 where an `https:` server
   *  takes it, else HTTP/1.1 (RFC 9113 section 3.2). A server that then asks for HTTP/1.1
   *  gets it, and is remembered. */
  GHCLI_PROTOCOL_ANY = 0,
  GHCLI_PROTOCOL_HTTP1, ///< HTTP/1.1 only.
  /** HTTP/2 only: a server that does not take it fails the request. To an `http:` URL it is
   *  spoken without asking, which needs a server known to take it (section 3.3). */
  GHCLI_PROTOCOL_HTTP2
} GHCLI_Protocol;

/** @brief The head of a response, interim or final. */
typedef struct GHCLI_Head {
  unsigned major;      ///< The version: 1 or 2.
  unsigned minor;      ///< Its second number.
  int status;          ///< The status code.
  const char * reason; ///< As received; not zero-ended, never interpreted.
  size_t reason_len;   ///< Its length.
  const GHTTP_Headers * fields; ///< The fields, valid during the call.
  /** No more of the request's content is wanted: ghcli_request_send() refuses it
   *  from now on. The response still arrives whole. */
  int content_stopped;
  /** The content is told without the codings in `Content-Encoding`. `Content-Length`,
   *  `ETag` and digests are still those of the coded form. */
  int decoded;
} GHCLI_Head;

/** @brief What a client's cache had to do with a response (cache.h). */
typedef enum GHCLI_CacheOutcome {
  GHCLI_CACHE_UNUSED = 0, ///< Nothing: there is none, or it stood aside.
  GHCLI_CACHE_MISS,       ///< The server sent it.
  GHCLI_CACHE_HIT,        ///< It was stored and fresh.
  GHCLI_CACHE_STALE,      ///< It was stored and no longer fresh.
  GHCLI_CACHE_VALIDATED,  ///< It was stored, and the server said that it still holds.
  GHCLI_CACHE_UNAVAILABLE, ///< `only-if-cached` and nothing stored: the 504 was made here.
  GHCLI_CACHE_OUTCOME_COUNT ///< Number of outcomes; not itself one.
} GHCLI_CacheOutcome;

// ---- How it ends -------------------------------------------------------------------

/** @brief Why a request ended without a whole response. A 4xx or a 5xx is a
 *         response. */
typedef enum GHCLI_Cause {
  GHCLI_CAUSE_NONE = 0, ///< It has a whole response.
  /** An address rule or the client's `allow` refused the place, or there is a rule and a
   *  proxy, and no ::GHCLI_ClientConfig.proxy_past_rule. */
  GHCLI_CAUSE_POLICY,
  /** A secret would have gone to an `http:` server; auth.h. Or the host wants TLS and the
   *  client has ::GHCLI_TLS_NONE; hsts.h. */
  GHCLI_CAUSE_INSECURE,
  GHCLI_CAUSE_RESOLVE,  ///< The name has no address, or could not be looked up.
  GHCLI_CAUSE_CONNECT,  ///< No address could be connected to.
  /** TLS failed for a reason that is not the server's certificate: `tls` says which,
   *  and its `alert_received` that the server refused, a client certificate perhaps. */
  GHCLI_CAUSE_TLS,
  GHCLI_CAUSE_CERT_NAME,          ///< The server's certificate is for other names.
  GHCLI_CAUSE_CERT_EXPIRED,       ///< It, or one above it, has expired.
  GHCLI_CAUSE_CERT_NOT_YET_VALID, ///< It, or one above it, is not valid yet.
  GHCLI_CAUSE_CERT_ISSUER,        ///< It does not lead to a trusted root.
  GHCLI_CAUSE_CERT_REVOKED,       ///< It, or one above it, is revoked.
  /** Nothing said whether it is revoked, and ::GTLS_REVOCATION_HARD wants to know. */
  GHCLI_CAUSE_CERT_UNCHECKED,
  GHCLI_CAUSE_CERT_INVALID, ///< It is malformed, or not for this use.
  GHCLI_CAUSE_CERT_POLICY,  ///< ::GHCLI_TlsSettings.peer_policy refused it.
  GHCLI_CAUSE_PROTOCOL, ///< The server broke the protocol.
  GHCLI_CAUSE_CONTENT,  ///< Content is not of the coding it is said to be, or ends early.
  GHCLI_CAUSE_CUT,      ///< The connection ended inside the response, or before it.
  GHCLI_CAUSE_LIMIT,    ///< A limit was passed; `setting` says which.
  GHCLI_CAUSE_TIMEOUT,  ///< A time limit; `setting` says which.
  GHCLI_CAUSE_REFUSED,  ///< The server refused or reset the stream.
  /** A proxy could not be spoken with; ::GHCLI_ProxyReport.cause says why, as it would of
   *  a server. */
  GHCLI_CAUSE_PROXY,
  GHCLI_CAUSE_PROXY_REFUSED, ///< A proxy would not go on to the next place.
  GHCLI_CAUSE_PROXY_AUTH,    ///< It wants to know who asks, or did not take what it was told.
  GHCLI_CAUSE_CANCELED, ///< Canceled by the application.
  GHCLI_CAUSE_MEMORY,   ///< An allocation failed.
  GHCLI_CAUSE_INTERNAL, ///< A defect of this library.
  GHCLI_CAUSE_DRAINING, ///< The client is being drained; client.h.
  GHCLI_CAUSE_COUNT     ///< Number of causes; not itself one.
} GHCLI_Cause;

/** @brief A short name for @p cause; never NULL. */
GHCLI_API const char * ghcli_cause_string(GHCLI_Cause cause);

/** @brief How far a request had come. */
typedef enum GHCLI_Phase {
  GHCLI_PHASE_STARTING = 0, ///< Nothing was done yet.
  /** It waited for a connection to come free, or for the time to send it again. */
  GHCLI_PHASE_QUEUED,
  GHCLI_PHASE_CONNECTING,   ///< The name was looked up and its addresses tried.
  GHCLI_PHASE_SECURING,     ///< The TLS handshake was under way.
  GHCLI_PHASE_SENDING,      ///< Its content was not all given over.
  GHCLI_PHASE_WAITING,      ///< It was sent, and no final head had come.
  GHCLI_PHASE_RECEIVING,    ///< The final head had come.
  GHCLI_PHASE_COUNT         ///< Number of phases; not itself one.
} GHCLI_Phase;

/** @brief A short name for @p phase; never NULL. */
GHCLI_API const char * ghcli_phase_string(GHCLI_Phase phase);

/** @brief Whether the server acted on a request, as far as can be known. */
typedef enum GHCLI_Processed {
  /** It did not: nothing was sent, or it said so. Any request can be repeated. */
  GHCLI_PROCESSED_NO = 0,
  /** It may have. Only an idempotent request can be repeated. */
  GHCLI_PROCESSED_MAYBE,
  /** It did: some of a response arrived. */
  GHCLI_PROCESSED_YES
} GHCLI_Processed;

/** @brief What is known of the proxies on a request's way. All zero without. */
typedef struct GHCLI_ProxyReport {
  size_t count;      ///< How many there were.
  size_t failed;     ///< The one that ended the request, 1 for the first; 0 for none.
  GHCLI_Cause cause; ///< With ::GHCLI_CAUSE_PROXY, why.
  /** The status that an HTTP proxy refused with; 0 when it did not. */
  int status;
  /** What came with it, or NULL. These are there until the request is released. */
  const GHTTP_Headers * fields;
  const uint8_t * content; ///< Its content, as it came; at most 64 KiB.
  size_t content_len;      ///< The length of that.
  int content_cut;         ///< There was more of it, or was to be.
  int socks_reply; ///< What a SOCKS5 proxy refused with (RFC 1928 section 6), or 0.
  /** What the library said who asks with, to that proxy or the one that passes the request
   *  on. */
  GHCLI_AuthScheme auth;
  GHCLI_TlsReport tls; ///< Of TLS with that same one, as far as it is known.
} GHCLI_ProxyReport;

/** @brief The end of a request. */
/**
 * @brief When the steps of a request happened, in milliseconds.
 *
 * `queued_ms`, `first_byte_ms` and `total_ms` count from when the loop first took the request
 * up, over all it did since. The others are of one connection, and 0 when the request used one
 * that was open.
 */
typedef struct GHCLI_Timing {
  uint64_t queued_ms;     ///< Until it last had a connection, or was given up waiting for one.
  uint64_t dial_ms;       ///< Looking the name up and connecting, proxies included.
  uint64_t tls_ms;        ///< Then the TLS handshake.
  uint64_t first_byte_ms; ///< Until the first head of the last response came; 0 for none.
  uint64_t total_ms;      ///< Until now.
} GHCLI_Timing;

/**
 * @brief One time a request was sent, or failed to be.
 *
 * A request that is sent again, for a failure, a status, a challenge or a redirect, has one
 * of these for each.
 */
typedef struct GHCLI_Attempt {
  uint32_t number;      ///< Which time it was sent, from 1; 0 for one that never was.
  GHCLI_Cause cause;    ///< Why it ended; ::GHCLI_CAUSE_NONE for a whole response.
  GHCLI_Processed processed; ///< Whether a server may have acted on it.
  int status;           ///< The status that came; 0 for none.
  int reused;           ///< On a connection that had been used before.
  GHCLI_Timing timing;
  int early; ///< Some of it was sent as early data, whether or not that was accepted.
} GHCLI_Attempt;

/**
 * @brief The trace that a request is part of, for the fields of W3C Trace Context.
 *
 * NULL in both is none. What they point at is read before the next thing that the request is
 * told, or its end, and copied; a string literal or storage of `user` will do.
 */
typedef struct GHCLI_Trace {
  const char * parent; ///< The `traceparent` field's value.
  const char * state;  ///< The `tracestate` field's value.
} GHCLI_Trace;

typedef struct GHCLI_End {
  GHCLI_Result result; ///< ::GHCLI_OK only for a whole response.
  GHCLI_Cause cause;   ///< Why not.
  GHCLI_Phase phase;   ///< How far it had come.
  /** Whether the server acted on it, any of the times it was sent. */
  GHCLI_Processed processed;
  /** For ::GHCLI_CAUSE_TIMEOUT, the field of ::GHCLI_Timeouts; for
   *  ::GHCLI_CAUSE_LIMIT, that of ::GHCLI_Limits, or `max_bytes` for ghcli_fetch().
   *  A static string; or NULL. */
  const char * setting;
  uint32_t code;       ///< The HTTP/2 error code of a reset stream, else 0.
  uint32_t attempts;   ///< How often it was sent; 0 when it never had a connection.
  uint32_t redirects;  ///< How many were followed; ghcli_request_url() says where to.
  /** For a last response that was a redirect, why it was not followed. */
  GHCLI_RedirectStop redirect_stop;
  GHCLI_AuthScheme auth; ///< What the library said who asks with, the last time.
  int reused;          ///< The last time, on a connection that had been used before.
  /** What `net` said of making the connection it had last: the failure, the system's
   *  error, how many attempts, how long, and the address. All zero without one. */
  GNIO_DialReport dial;
  GHCLI_TlsReport tls; ///< Of the connection. All zero without TLS.
  GHCLI_ProxyReport proxy; ///< Of the proxies (proxy.h).
  GHCLI_CacheOutcome cache; ///< Of the last place it went to.
  uint64_t age; ///< For a stored response, how old it was, in seconds.
  GHCLI_Timing timing; ///< Of all of it, the connection of the last attempt.
  uint64_t content_sent;     ///< Octets of request content that were taken, all attempts.
  uint64_t content_received; ///< Octets of response content as they came.
  uint64_t content_told;     ///< Octets of it given to the application, decoded.
} GHCLI_End;

// ---- The callbacks -----------------------------------------------------------------

/** @brief Who is told what happens to a request. `on_end` is required; the others may
 *         be NULL. */
typedef struct GHCLI_RequestHandler {
  /** A 1xx. */
  void (*on_interim)(void * user, GHCLI_Request * request, const GHCLI_Head * head);
  /** The final head. */
  void (*on_head)(void * user, GHCLI_Request * request, const GHCLI_Head * head);
  /**
   * Content, never empty, valid during the call. What is not given back with
   * ghcli_request_consume() counts against
   * ::GHCLI_Limits.max_stream_buffered_bytes, and at that many the server is made to
   * wait. NULL reads the content and drops it.
   */
  void (*on_content)(
      void * user, GHCLI_Request * request, const uint8_t * data, size_t len);
  /** Trailers, valid during the call. */
  void (*on_trailers)(
      void * user, GHCLI_Request * request, const GHTTP_Headers * trailers);
  /**
   * ghcli_request_send() can take content: called once when the connection is there,
   * for ::GHCLI_CONTENT_LENGTH and ::GHCLI_CONTENT_STREAMED, and again after a send
   * that took less than it was given. Required for those two. It is called anew when
   * the request is sent again.
   */
  void (*on_room)(void * user, GHCLI_Request * request);
  /**
   * The request is to be sent again and some of its content was taken: go back to its
   * first octet, which the next `on_room` asks for. Return 0 when that cannot be done;
   * the request then ends as it would have. NULL says so of every request. It may be
   * called from inside ghcli_request_send(), which then took nothing.
   */
  int (*on_rewind)(void * user, GHCLI_Request * request);
  /**
   * A redirect is about to be followed. Return 0 to have its response told instead. It is
   * the place to keep a request from leaving a site. NULL follows what the policy allows.
   * When the method becomes a GET no content is wanted any more, and `on_room` is not
   * called again. The client's `allow` has said yes before.
   */
  int (*on_redirect)(
      void * user, GHCLI_Request * request, const GHCLI_Redirect * redirect);
  /**
   * A 401 that no store answers: fill in @p out, which is all zero, and return 1 to answer
   * it, or return 0 to have it told. `origin` and `realm` are not looked at. What is
   * filled in is for this request only, as long as it stays at the origin, and has to be
   * there until the next callback. It is asked once for a URL.
   */
  int (*on_challenge)(void * user, GHCLI_Request * request,
      const GHCLI_Challenged * challenged, GHCLI_Credential * out);
  /** The end, and the last call. The request may be released here. */
  void (*on_end)(void * user, GHCLI_Request * request, const GHCLI_End * end);
  /** Each time the request was sent, or could not be, once that is over; before whatever
   *  follows from it. NULL for no report. */
  void (*on_attempt)(
      void * user, GHCLI_Request * request, const GHCLI_Attempt * attempt);
  /** The request is about to be sent, for the @p number th time: what trace it is in. A
   *  `traceparent` or `tracestate` among the request's own fields is left as it is. A value
   *  that is not a field value ends the request with ::GHCLI_ERR_INVALID, `setting`
   *  "on_sending". NULL for no trace. */
  void (*on_sending)(void * user, GHCLI_Request * request, uint32_t number,
      GHCLI_Trace * trace);
} GHCLI_RequestHandler;

/**
 * @brief A request. All zero but for `url` and `handler.on_end` is a GET.
 *
 * Everything is copied by ghcli_request_create().
 */
typedef struct GHCLI_RequestOptions {
  const GHCLI_Url * url; ///< Where to. Required. The fragment is not sent.
  const char * method;   ///< The method, zero-ended and case-sensitive; NULL is GET.
  /**
   * The fields. The library writes `Host`, `Content-Length`, `Transfer-Encoding`,
   * `Connection`, `Keep-Alive`, `Proxy-Connection`, `TE`, `Upgrade` and `Expect`
   * itself and refuses them here, as it does `Proxy-Authorization`, which is a proxy's
   * and not a server's (proxy.h). A `User-Agent` here replaces the client's.
   */
  const GHCLI_Field * fields;
  size_t field_count;    ///< How many.
  GHCLI_ContentKind content_kind; ///< Whether there is content.
  const void * content;  ///< For ::GHCLI_CONTENT_BYTES.
  uint64_t content_length; ///< For ::GHCLI_CONTENT_BYTES and ::GHCLI_CONTENT_LENGTH.
  /** Send `Expect: 100-continue`, and content once the server says so or
   *  ::GHCLI_Timeouts.expect_ms has passed (RFC 9110 section 10.1.1). Needs
   *  content. */
  int expect_continue;
  /** Where this request may go, besides what the client's rule says: it can only be
   *  stricter. NULL is no further rule; one of zero allows public addresses only. */
  const GNIO_AddressRule * address_rule;
  /** Sending it twice does what sending it once does, though its method does not
   *  promise that: a POST with a key that the server knows it by, say. The methods that
   *  promise it are those of IANA's registry, GET, HEAD, PUT and DELETE among them. */
  int idempotent;
  /** Never send it again after a failure or for a status. Following a redirect is
   *  another matter: `redirect` below. */
  int once;
  const GHCLI_RedirectPolicy * redirect; ///< Copied; NULL is the client's.
  int as_sent; ///< Do not ask for coded content, and tell what comes as it is.
  /** Who asks, instead of what the client has; NULL is the client's (auth.h). */
  GHCLI_Credentials * credentials;
  /** What caused this request, for cookies (::GHCLI_CookieUse.site); copied. NULL is the
   *  user. */
  const GHCLI_Url * site;
  int navigation; ///< It opens a page of its own (::GHCLI_CookieUse.navigation).
  GHCLI_Protocol protocol; ///< Which version of HTTP.
  GHCLI_EarlyData early_data; ///< Whether it may go before the handshake is over.
  /** This request's own ::GHCLI_Timeouts.request_ms; 0 is the client's. */
  uint64_t request_ms;
  GHCLI_RequestHandler handler; ///< Who is told.
  void * user;                  ///< Passed to each callback.
} GHCLI_RequestOptions;

/**
 * @brief Make a request. Nothing is sent.
 *
 * @param client The client, which cannot be destroyed until the request was released
 *        and has ended.
 * @param options The request; copied.
 * @param out_request Receives the request; release it with ghcli_request_release().
 * @return ::GHCLI_OK; ::GHCLI_ERR_INVALID for a missing `url`, `on_end` or
 *         `on_room`, or a
 *         `redirect` that cannot be used, a
 *         method, field or combination that cannot be sent: `CONNECT`; a TRACE with
 *         content or a secret (RFC 9110 section 9.3.8); `expect_continue` without
 *         content; a field that the library writes, or that could split the head;
 *         ::GHCLI_ERR_UNSUPPORTED for `https:` with ::GHCLI_TLS_NONE;
 *         ::GHCLI_ERR_OOM, past ::GHCLI_Limits.max_memory_bytes too.
 */
GHCLI_API GHCLI_Result ghcli_request_create(GHCLI_Client * client,
    const GHCLI_RequestOptions * options, GHCLI_Request ** out_request);

/**
 * @brief Start a request. `on_end` follows, once, from the loop.
 *
 * @param request The request; it can be started once.
 * @param loop The calling thread's loop.
 * @return ::GHCLI_OK; ::GHCLI_ERR_INVALID; or ::GHCLI_ERR_IO when the loop could not be
 *         woken. After a failure nothing is told.
 */
GHCLI_API GHCLI_Result ghcli_request_start(GHCLI_Request * request, GCU_Loop * loop);

/**
 * @brief Where a request goes, or went: the URL it was made with, with `https:` if its host
 *        wants that (hsts.h), until a redirect is followed, and then that one's.
 *
 * @param request The request.
 * @return The URL, valid until a redirect is followed or the request is released; NULL
 *         for NULL. Only for the thread of the request's loop, once it is started.
 */
GHCLI_API const GHCLI_Url * ghcli_request_url(const GHCLI_Request * request);

/**
 * @brief Send content, for ::GHCLI_CONTENT_LENGTH and ::GHCLI_CONTENT_STREAMED.
 *
 * @param request The request.
 * @param data The content.
 * @param len How much.
 * @param end This is the last of it. Content of a declared length needs it too: the
 *        request is not complete without.
 * @param out_taken How much was taken. It is 0 with ::GHCLI_OK while the request
 *        waits to be sent again. When it is less than @p len the content has not
 *        ended, and `on_room` says when to go on with the rest;
 *        it is never called from inside this.
 * @return ::GHCLI_OK; ::GHCLI_ERR_INVALID, with nothing taken, for a request that is
 *         not sending (`on_room` was not called yet, the content has ended, a redirect
 *         made it a GET, or the server wants no more), or content that does not add up to the declared length; or why
 *         the request has ended. A server known to speak HTTP/1.0 only cannot be sent
 *         content of a length not known: the request ends with
 *         ::GHCLI_ERR_UNSUPPORTED and ::GHCLI_CAUSE_PROTOCOL.
 */
GHCLI_API GHCLI_Result ghcli_request_send(GHCLI_Request * request, const void * data,
    size_t len, int end, size_t * out_taken);

/**
 * @brief End the content with trailers, for ::GHCLI_CONTENT_STREAMED.
 *
 * @param request The request, whose `on_room` has been called.
 * @param fields The trailers. A field that RFC 9110 section 6.5.1 keeps out of
 *        trailers is refused.
 * @param field_count How many.
 * @return As ghcli_request_send(); ::GHCLI_ERR_REFUSED while the request waits to be
 *         sent again, and `on_room` follows.
 */
GHCLI_API GHCLI_Result ghcli_request_send_trailers(
    GHCLI_Request * request, const GHCLI_Field * fields, size_t field_count);

/**
 * @brief Give back content that `on_content` was given, so that more may arrive.
 *
 * @param request The request.
 * @param len How much; no more than has been given and not given back.
 * @return ::GHCLI_OK, also after the end; ::GHCLI_ERR_INVALID.
 */
GHCLI_API GHCLI_Result ghcli_request_consume(GHCLI_Request * request, size_t len);

/**
 * @brief Cancel a request, from any thread. Its end follows from the loop, as
 *        ::GHCLI_CAUSE_CANCELED unless it ended otherwise first.
 *
 * @param request The request.
 * @return ::GHCLI_OK, also when it has ended; ::GHCLI_ERR_INVALID for NULL or one never
 *         started; ::GHCLI_ERR_IO when the loop could not be woken, and the request is
 *         then canceled at the next thing that happens to it.
 */
GHCLI_API GHCLI_Result ghcli_request_cancel(GHCLI_Request * request);

/**
 * @brief Give up a request, from any thread. It must not be used again.
 *
 * One in progress is canceled, and **no callback begins after this returns**, on_end
 * included. One that is running on the loop's thread at the time finishes: when this is
 * called on another thread, what the callbacks use has to outlive that.
 *
 * @param request The request; NULL does nothing.
 */
GHCLI_API void ghcli_request_release(GHCLI_Request * request);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_REQUEST_H

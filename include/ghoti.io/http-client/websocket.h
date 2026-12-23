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
 * @file websocket.h
 *
 * WebSockets (RFC 6455), over HTTP/1.1 and HTTP/2 (RFC 8441).
 *
 * One is made and started with ghcli_ws_open() on an event loop. Its callbacks run on that
 * loop's thread: `on_open` when the server has agreed to it, `on_message` for each message,
 * and **exactly one `on_end`**, whatever happens. None is called from inside
 * ghcli_ws_open(), _cancel() or _release().
 *
 * **Nothing is sent before the server's answer has been checked**, its
 * `Sec-WebSocket-Accept` and what it chose of the subprotocols and extensions that were
 * offered. An answer that does not agree ends it, and ::GHCLI_WsEnd says with what.
 *
 * **It goes as a request does**: through the client's proxies, trust, credentials and
 * address rules, and a `401` is answered as for any request. A redirect is not followed:
 * it is the answer that ends it (RFC 6455 section 4.1 leaves the choice). It can be tried
 * more than once until it is open, and never after.
 *
 * **Which version.** HTTP/1.1, on a connection of its own, unless a connection of HTTP/2 is
 * there already whose server says that it takes WebSockets as streams. One at a time is
 * being opened to a host and port in HTTP/1.1, as section 4.1 of RFC 6455 has it, and the
 * others wait up to ::GHCLI_Timeouts.pool_wait_ms.
 *
 * **Pace.** A message is read when the one before it was handled, so a slow application
 * makes the server wait. ghcli_ws_pause() has it wait longer.
 *
 * **The peer is watched.** A Ping goes out when nothing has come for `ping_ms`, and after
 * `idle_ms` with no sign of the server it is over.
 *
 * **Threads.** ghcli_ws_cancel() and ghcli_ws_release() may be called from any thread.
 * Everything else is for the loop's thread, and may be called from inside a callback.
 */

#ifndef GHOTI_IO_GHCLI_WEBSOCKET_H
#define GHOTI_IO_GHCLI_WEBSOCKET_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/auth.h>
#include <ghoti.io/http-client/client.h>
#include <ghoti.io/http-client/core.h>
#include <ghoti.io/http-client/request.h>
#include <ghoti.io/http-client/url.h>

#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/http/headers.h>
#include <ghoti.io/net/address.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief A WebSocket. */
typedef struct GHCLI_WebSocket GHCLI_WebSocket;

/**
 * @brief Read a WebSocket's URL: `ws:` or `wss:`, or `http:` or `https:` for the same.
 *
 * What comes out has the scheme `http` or `https`, which is what the opening goes by, and
 * the same default ports.
 *
 * @param text The URL; it needs no zero at its end.
 * @param len Its length.
 * @param allocator As for ghcli_url_parse().
 * @param out_url Receives the URL; written only on success.
 * @return As ghcli_url_parse(); ::GHCLI_ERR_INVALID also for a fragment, which such a URL
 *         may not have (RFC 6455 section 3).
 */
GHCLI_API GHCLI_Result ghcli_ws_url_parse(const char * text, size_t len,
    const GHCLI_Allocator * allocator, GHCLI_Url ** out_url);

/** @brief The WebSocket is open. Valid during the call. */
typedef struct GHCLI_WsOpened {
  const GHCLI_Head * head;  ///< The server's answer.
  const char * subprotocol; ///< The one it chose, zero-ended; empty for none.
  int compressed;           ///< Messages may be compressed (RFC 7692).
} GHCLI_WsOpened;

/** @brief A message, or a part of one. Valid during the call. */
typedef struct GHCLI_WsMessage {
  int binary;           ///< Binary, else text, which is valid UTF-8.
  const uint8_t * data; ///< What it says; not zero-ended.
  size_t len;           ///< Its length.
  /** More of the message follows: only with ::GHCLI_WsOptions.part_bytes. A part of a text
   *  ends with a whole character. */
  int more;
} GHCLI_WsMessage;

/** @brief The end of a WebSocket, or of the attempt to open one. */
typedef struct GHCLI_WsEnd {
  /** ::GHCLI_OK when it was open and both sides said that they were done: `code` says
   *  why. */
  GHCLI_Result result;
  GHCLI_Cause cause; ///< Why not. ::GHCLI_CAUSE_CUT is an end with no closing handshake.
  /** For ::GHCLI_CAUSE_TIMEOUT and ::GHCLI_CAUSE_LIMIT, which setting: a field of
   *  ::GHCLI_WsOptions, ::GHCLI_Timeouts or ::GHCLI_Limits. A static string; or NULL. */
  const char * setting;
  int opened; ///< `on_open` was called.
  /** The code of the server's Close, 1005 when it had none, or of this side's when only that
   *  was sent; 1006 when there was neither (RFC 6455 section 7.1.5). 0 when it was never
   *  open. */
  uint16_t code;
  const uint8_t * reason; ///< What came with the server's Close; UTF-8, not zero-ended.
  size_t reason_len;      ///< Its length, at most 123.
  /** Why the server's answer is none that opens a WebSocket, in words for a log; or NULL. A
   *  static string. */
  const char * refusal;
  int status; ///< The status of that answer, or 0.
  const GHTTP_Headers * fields; ///< Its fields, or NULL.
  const uint8_t * content;      ///< Its content, at most 64 KiB.
  size_t content_len;           ///< The length of that.
  int content_cut;              ///< There was more.
  const GHCLI_End * request;    ///< What is known of the request that opened it.
} GHCLI_WsEnd;

/** @brief Who is told what happens. `on_end` is required; the others may be NULL. */
typedef struct GHCLI_WsHandler {
  /** It is open, and can be sent on. */
  void (*on_open)(void * user, GHCLI_WebSocket * ws, const GHCLI_WsOpened * opened);
  /** A message came. NULL drops them. */
  void (*on_message)(
      void * user, GHCLI_WebSocket * ws, const GHCLI_WsMessage * message);
  /** After ghcli_ws_send() took less than it was given, or ghcli_ws_ping() had no room:
   *  there is some, or there never will be, and ghcli_ws_send() then says that it is not
   *  open. It is never called from inside those. */
  void (*on_room)(void * user, GHCLI_WebSocket * ws);
  /** As ::GHCLI_RequestHandler.on_challenge, for the request that opens it. */
  int (*on_challenge)(void * user, GHCLI_WebSocket * ws,
      const GHCLI_Challenged * challenged, GHCLI_Credential * out);
  /** The end, and the last call. What @p end points to is there until the WebSocket is
   *  released, but for `request`, which is valid during the call. It may be released
   *  here. */
  void (*on_end)(void * user, GHCLI_WebSocket * ws, const GHCLI_WsEnd * end);
} GHCLI_WsHandler;

/** @brief A WebSocket to open. Set the defaults with ghcli_ws_options_default().
 *         Everything is copied. */
typedef struct GHCLI_WsOptions {
  const GHCLI_Url * url; ///< Where to; ghcli_ws_url_parse(). Required.
  /** The subprotocols to offer, the best first, each a token and none twice. */
  const char * const * subprotocols;
  size_t subprotocol_count; ///< How many.
  /** Fields for the request, as ::GHCLI_RequestOptions.fields; a browser's `Origin` would be
   *  one. Those named `Sec-WebSocket-` and something are refused. */
  const GHCLI_Field * fields;
  size_t field_count; ///< How many.
  /** Offer to compress messages (RFC 7692). Off by default: what is compressed together with
   *  text that an attacker chooses can be guessed from its length. */
  int compress;
  size_t compress_min_bytes; ///< Shorter messages are sent as they are.
  uint64_t max_message_bytes; ///< The largest message, either way, not compressed; 1 MiB.
  uint64_t max_frame_bytes;   ///< The largest frame that is read; 1 MiB.
  uint32_t max_fragments;     ///< The most frames in a message that is read; 1,024.
  /** Tell messages in parts of at most this many octets, at least 4; 0, the default, tells
   *  them whole. */
  size_t part_bytes;
  /** How much ghcli_ws_send() lets wait to be sent; 64 KiB. */
  size_t max_output_bytes;
  uint32_t ping_ms;  ///< From the last sign of the server to a Ping; 0 for none.
  uint32_t idle_ms;  ///< From the last sign of the server to the end; 0 for never.
  uint32_t close_ms; ///< How long the closing handshake may take; not 0.
  /** How long opening it may take; 0 is the client's ::GHCLI_Timeouts.request_ms. */
  uint64_t open_ms;
  const GNIO_AddressRule * address_rule; ///< As ::GHCLI_RequestOptions.address_rule.
  GHCLI_Credentials * credentials;       ///< As ::GHCLI_RequestOptions.credentials.
  const GHCLI_Url * site;                ///< As ::GHCLI_RequestOptions.site.
  /** ::GHCLI_PROTOCOL_ANY is said above. ::GHCLI_PROTOCOL_HTTP2 opens a connection if there
   *  is none, and fails with ::GHCLI_ERR_UNSUPPORTED if its server does not take
   *  WebSockets. */
  GHCLI_Protocol protocol;
  GHCLI_WsHandler handler; ///< Who is told.
  void * user;             ///< Passed to each callback.
} GHCLI_WsOptions;

/** @brief Set every field of @p options to its default; NULL does nothing. */
GHCLI_API void ghcli_ws_options_default(GHCLI_WsOptions * options);

/**
 * @brief Make a WebSocket and begin to open it. `on_end` follows, once, from the loop.
 *
 * @param client The client, which cannot be destroyed until the WebSocket was released and
 *        has ended.
 * @param loop The calling thread's loop.
 * @param options What to open.
 * @param out_ws Receives it; release it with ghcli_ws_release().
 * @return ::GHCLI_OK; ::GHCLI_ERR_INVALID for a URL with a fragment, no `on_end`, a
 *         subprotocol or a field that cannot be sent, or settings that cannot work;
 *         otherwise as ghcli_request_create() and ghcli_request_start().
 */
GHCLI_API GHCLI_Result ghcli_ws_open(GHCLI_Client * client, GCU_Loop * loop,
    const GHCLI_WsOptions * options, GHCLI_WebSocket ** out_ws);

/**
 * @brief Send a message, or some of one.
 *
 * A message may be given in several calls, all of one kind, the last with @p end.
 *
 * @param ws The WebSocket.
 * @param binary Binary, else text in UTF-8, of which a call may end inside a character.
 * @param data What it says.
 * @param len Its length.
 * @param end This is the last of the message.
 * @param out_taken How much was taken. When it is less than @p len the message has not ended,
 *        and `on_room` says when to go on with the rest.
 * @return ::GHCLI_OK; ::GHCLI_ERR_LIMIT, with nothing taken, for a message over
 *         `max_message_bytes`; ::GHCLI_ERR_REFUSED for an empty end of a message while there
 *         is no room, and `on_room` follows; ::GHCLI_ERR_INVALID for text that is not UTF-8,
 *         a kind that changes within a message, or a WebSocket that is not open or is
 *         closing; ::GHCLI_ERR_OOM or ::GHCLI_ERR_IO when it ended with this.
 */
GHCLI_API GHCLI_Result ghcli_ws_send(GHCLI_WebSocket * ws, int binary, const void * data,
    size_t len, int end, size_t * out_taken);

/** @brief How many octets wait to be sent: those of the WebSocket's own that the connection
 *         has not taken. 0 for NULL. */
GHCLI_API size_t ghcli_ws_unsent(const GHCLI_WebSocket * ws);

/**
 * @brief Send a Ping of up to 125 octets. Its answer is not told.
 *
 * @return ::GHCLI_OK; ::GHCLI_ERR_REFUSED when there is no room, and `on_room` follows;
 *         otherwise as ghcli_ws_send().
 */
GHCLI_API GHCLI_Result ghcli_ws_ping(
    GHCLI_WebSocket * ws, const void * data, size_t len);

/**
 * @brief Say that this side is done. `on_end` follows once the server has answered, or after
 *        `close_ms`.
 *
 * What was sent before it still arrives. Messages of the server's that come after it are
 * dropped.
 *
 * @param ws The WebSocket.
 * @param code Why: 1000 for an ordinary end, 1001, 1007 to 1011, or 3000 to 4999; 0 for
 *        none.
 * @param reason In words, UTF-8, or NULL.
 * @param reason_len Its length, at most 123; 0 without a code.
 * @return ::GHCLI_OK; ::GHCLI_ERR_INVALID for a code or a reason that cannot be sent, or a
 *         WebSocket that is not open or is closing; ::GHCLI_ERR_OOM or ::GHCLI_ERR_IO when it
 *         ended with this, without a Close.
 */
GHCLI_API GHCLI_Result ghcli_ws_close(
    GHCLI_WebSocket * ws, uint16_t code, const char * reason, size_t reason_len);

/**
 * @brief Tell no more messages, until ghcli_ws_resume(). The server is made to wait.
 *
 * Nothing further of the server's is read, so what is sent meanwhile goes ahead of the
 * answer to its Close. To answer a message with a long one, pause, send as `on_room` says,
 * and resume.
 *
 * Meanwhile nothing times it, and an end is told only after what came before it, so not
 * until then either. Canceling ends it all the same.
 */
GHCLI_API void ghcli_ws_pause(GHCLI_WebSocket * ws);

/** @brief Go on telling messages. Those that wait may be told from inside this. */
GHCLI_API void ghcli_ws_resume(GHCLI_WebSocket * ws);

/**
 * @brief Cut it off, from any thread. `on_end` follows from the loop, with
 *        ::GHCLI_CAUSE_CANCELED unless it ended otherwise first.
 *
 * The server is told nothing: ghcli_ws_close() is the orderly end.
 *
 * @return As ghcli_request_cancel().
 */
GHCLI_API GHCLI_Result ghcli_ws_cancel(GHCLI_WebSocket * ws);

/**
 * @brief Give it up, from any thread. It must not be used again.
 *
 * One that has not ended is canceled, and no callback begins after this returns, as for
 * ghcli_request_release(). NULL does nothing.
 */
GHCLI_API void ghcli_ws_release(GHCLI_WebSocket * ws);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_WEBSOCKET_H

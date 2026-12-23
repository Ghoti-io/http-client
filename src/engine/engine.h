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
 * The interface of a protocol engine: one connection's half of HTTP/1.1 or
 * HTTP/2, with no socket and no clock of its own.
 *
 * The connection gives an engine the octets that arrived, the time, and the
 * requests to make; the engine gives back octets to send, one next deadline, and
 * what happened to each request. engine.c holds what is the same for both
 * versions: the checks of what a caller passes, the order of the reports, and the
 * promise that every request that was begun gets exactly one end.
 *
 * **Reports** go to the stream's handler, in this order: interim heads, the head,
 * content, trailers, and one end. Any call that takes a time may make them. After
 * the end the engine holds no pointer to the stream, so on_end may free it.
 *
 * **A tunnel.** The answer to a request with an `upgrade` is a head like any other, unless
 * it is the one that switches: 101 in HTTP/1.1, a 2xx in HTTP/2. From that head on,
 * ghcli_engine_send() takes octets for the other end and content is what comes from it.
 * Each side ends for itself, and nothing here times a silence in between.
 *
 * **From inside a report** a handler may call what acts on a stream, for its own
 * stream or another, and may begin one. It may not call ghcli_engine_feed(),
 * _eof(), _tick(), _output_consume() or _destroy(): the first four return
 * ::GHCLI_ERR_INVALID.
 */

#ifndef GHOTI_IO_GHCLI_SRC_ENGINE_ENGINE_H
#define GHOTI_IO_GHCLI_SRC_ENGINE_ENGINE_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/allocator.h>
#include <ghoti.io/http-client/core.h>
#include <ghoti.io/http-client/limits.h>
#include <ghoti.io/http-client/request.h>

#include <ghoti.io/http/headers.h>
#include <ghoti.io/http/rules.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct GHCLI_Engine GHCLI_Engine;
typedef struct GHCLI_EngineStream GHCLI_EngineStream;

/** What ghcli_engine_next_deadline() returns when nothing is timed. */
#define GHCLI_NO_DEADLINE UINT64_MAX

// ---- A request ------------------------------------------------------------------

/** @brief A field of a request. */
typedef GHCLI_Field GHCLI_EngineField;

/** @brief Whether a request has content. */
typedef enum GHCLI_EngineContent {
  GHCLI_ENGINE_CONTENT_NONE = 0, ///< None.
  GHCLI_ENGINE_CONTENT_LENGTH,   ///< Of a length that is declared.
  GHCLI_ENGINE_CONTENT_STREAMED  ///< Of a length not known; trailers may follow.
} GHCLI_EngineContent;

/**
 * @brief A request. Everything is copied before ghcli_engine_begin() returns.
 *
 * The fields are the caller's own. Those the library writes are refused among
 * them: see ghcli_engine_begin().
 */
typedef struct GHCLI_EngineRequest {
  const char * method;
  size_t method_len;
  const char * scheme; ///< "http" or "https"; ends with a zero.
  const char * authority; ///< As `Host` has it.
  size_t authority_len;
  const char * target; ///< The path and query, or another form of target.
  size_t target_len;
  const GHCLI_EngineField * fields;
  size_t field_count;
  GHCLI_EngineContent content;
  uint64_t content_length; ///< For ::GHCLI_ENGINE_CONTENT_LENGTH.
  int expect_continue; ///< Send `Expect: 100-continue` and wait for the answer.
  /**
   * The protocol to switch to, such as "websocket"; NULL for an exchange. The method is GET
   * in HTTP/1.1, with an `Upgrade` (RFC 9110 section 7.8), and CONNECT in HTTP/2, with a
   * `:protocol` (RFC 8441 section 4). There is no content.
   */
  const char * upgrade;
} GHCLI_EngineRequest;

// ---- What comes of it -------------------------------------------------------------

/** @brief The head of a response, interim or final. */
typedef GHCLI_Head GHCLI_EngineHead;

/** @brief The end of a request. */
typedef struct GHCLI_EngineEnd {
  GHCLI_Result result;     ///< ::GHCLI_OK only for a whole response.
  GHCLI_Cause cause; ///< Why not.
  GHCLI_Processed processed;
  /** For ::GHCLI_CAUSE_TIMEOUT, the field of ::GHCLI_Timeouts; for
   *  ::GHCLI_CAUSE_LIMIT, of ::GHCLI_Limits. Static; or NULL. */
  const char * setting;
  uint32_t code; ///< The HTTP/2 error code of a reset stream, else 0.
} GHCLI_EngineEnd;

/** @brief Who is told what happens to a request. Every entry must be set. */
typedef struct GHCLI_EngineHandler {
  /** A 1xx. */
  void (*on_interim)(void * user, const GHCLI_EngineHead * head);
  /** The final head. */
  void (*on_head)(void * user, const GHCLI_EngineHead * head);
  /** Content, never empty, valid during the call. What is not given back with
   *  ghcli_engine_consume() counts against the window. */
  void (*on_content)(void * user, const uint8_t * data, size_t len);
  /** Trailers, valid during the call. */
  void (*on_trailers)(void * user, const GHTTP_Headers * trailers);
  /** ghcli_engine_send() took less than it was given, and may take more now. */
  void (*on_room)(void * user);
  /** The last report. */
  void (*on_end)(void * user, const GHCLI_EngineEnd * end);
} GHCLI_EngineHandler;

/** How far a stream is through its reports. */
typedef enum GHCLI_EnginePhase {
  GHCLI_ENGINE_PHASE_IDLE = 0, ///< Not begun, or ended.
  GHCLI_ENGINE_PHASE_WAITING,  ///< No final head yet.
  GHCLI_ENGINE_PHASE_CONTENT,  ///< The head was reported.
  GHCLI_ENGINE_PHASE_TRAILERS  ///< Trailers were reported; only the end is left.
} GHCLI_EnginePhase;

/** Whether a stream ended while a report or a call was in progress. */
typedef struct GHCLI_EngineWatch {
  int ended;
  struct GHCLI_EngineWatch * outer;
} GHCLI_EngineWatch;

/**
 * @brief A request in progress. The memory is the caller's, all zero before
 *        ghcli_engine_begin(), and must stay where it is until the end.
 *
 * The members are engine.c's, but for `state`.
 */
struct GHCLI_EngineStream {
  void * state; ///< The protocol's own.
  GHCLI_Engine * engine; ///< NULL when it is not in progress.
  const GHCLI_EngineHandler * handler;
  void * user;
  GHCLI_EnginePhase phase;
  GHTTP_SentLength sent; ///< The request's content.
  int sending;           ///< The content has not ended.
  int streamed;          ///< Trailers may follow it.
  int tunnel;            ///< The server has switched.
  int short_taken;       ///< on_room is owed.
  uint64_t unread;       ///< Reported and not consumed.
  GHCLI_EngineWatch * watch;
  GHCLI_EngineStream * next;
  GHCLI_EngineStream * previous;
};

// ---- What a protocol supplies --------------------------------------------------

/** @brief What the connection has to do about an engine that is ending. */
typedef enum GHCLI_EngineClosing {
  GHCLI_ENGINE_OPEN = 0, ///< Nothing.
  GHCLI_ENGINE_CLOSE,    ///< Close once the output is sent.
  GHCLI_ENGINE_ABORT     ///< Close now.
} GHCLI_EngineClosing;

/**
 * @brief One protocol's functions. Every entry must be set.
 *
 * engine.c calls them with arguments it has checked, and with GHCLI_Engine::now_ms
 * already set. They report through the ghcli_engine_report_ functions below.
 */
typedef struct GHCLI_EngineOps {
  /** Make GHCLI_Engine::state. */
  GHCLI_Result (*start)(GHCLI_Engine * engine);
  /** Free it. No stream is left. */
  void (*stop)(GHCLI_Engine * engine);
  /** Take octets that arrived: @p out_taken may be fewer than @p len only while
   *  wants_read says no, or when the connection is ending. */
  void (*feed)(
      GHCLI_Engine * engine, const uint8_t * data, size_t len, size_t * out_taken);
  /** Nothing more arrives. @p clean: the end was a proper one, so that content
   *  the end delimits is whole (over TLS, a close_notify). */
  void (*eof)(GHCLI_Engine * engine, int clean);
  int (*wants_read)(const GHCLI_Engine * engine);
  const uint8_t * (*output)(const GHCLI_Engine * engine, size_t * out_len);
  void (*output_consume)(GHCLI_Engine * engine, size_t n);
  void (*tick)(GHCLI_Engine * engine);
  uint64_t (*next_deadline)(const GHCLI_Engine * engine);
  size_t (*room)(const GHCLI_Engine * engine);
  /** Makes no report. On failure the stream was never begun. */
  GHCLI_Result (*begin)(GHCLI_Engine * engine, GHCLI_EngineStream * stream,
      const GHCLI_EngineRequest * request);
  /** Send content; @p end applies only when all of it is taken. */
  GHCLI_Result (*send)(GHCLI_Engine * engine, GHCLI_EngineStream * stream,
      const uint8_t * data, size_t len, int end, size_t * out_taken);
  /** End the content with trailers. */
  GHCLI_Result (*trailers)(GHCLI_Engine * engine, GHCLI_EngineStream * stream,
      const GHCLI_EngineField * fields, size_t field_count);
  void (*consume)(GHCLI_Engine * engine, GHCLI_EngineStream * stream, size_t n);
  /** Forget the stream, telling the server where the protocol can, and say whether
   *  the server may have acted on it. engine.c reports the end. */
  GHCLI_Processed (*cancel)(GHCLI_Engine * engine, GHCLI_EngineStream * stream);
  /** Whether a request with an `upgrade` can be answered with a tunnel, as far as this end
   *  knows: 1, 0, or -1 while the server has not said. */
  int (*tunnels)(const GHCLI_Engine * engine);
  /** A request can be begun when those in progress have ended. */
  int (*reusable)(const GHCLI_Engine * engine);
  /** Begin nothing more, and close when the streams have ended. */
  void (*drain)(GHCLI_Engine * engine);
  GHCLI_EngineClosing (*closing)(const GHCLI_Engine * engine);
} GHCLI_EngineOps;

/** @brief An engine: what the versions share, then the protocol's own. */
struct GHCLI_Engine {
  const GHCLI_EngineOps * ops;
  void * state;                      ///< The protocol's own.
  void * config;                     ///< As given to create.
  const GHCLI_Allocator * allocator; ///< Never NULL.
  GHCLI_Limits limits;
  GHCLI_Timeouts timeouts;
  uint64_t now_ms;                   ///< The last time told; never goes back.
  int busy;                          ///< Inside feed, eof, tick or output_consume.
  int draining;
  int failed;                        ///< ghcli_engine_fail().
  GHCLI_EngineStream * streams;      ///< Those in progress.
  size_t stream_count;
  uint64_t internal_errors;          ///< Broken promises of a protocol's code.
};

// ---- What a protocol reports ---------------------------------------------------
//
// Each returns nonzero while the stream is still in progress. After a zero it must
// not be touched: its handler may have freed it. A report out of order ends the
// stream as an internal error.

int ghcli_engine_report_interim(
    GHCLI_EngineStream * stream, const GHCLI_EngineHead * head);
int ghcli_engine_report_head(
    GHCLI_EngineStream * stream, const GHCLI_EngineHead * head);
int ghcli_engine_report_content(
    GHCLI_EngineStream * stream, const uint8_t * data, size_t len);
int ghcli_engine_report_trailers(
    GHCLI_EngineStream * stream, const GHTTP_Headers * trailers);
/** Does nothing for a stream that was not refused any octet since the last. */
int ghcli_engine_report_room(GHCLI_EngineStream * stream);
/** The server switches: octets go both ways from here on. Before the head is reported. */
void ghcli_engine_open_tunnel(GHCLI_EngineStream * stream);
/** The server wants no more of the request's content. Makes no report. */
void ghcli_engine_stop_sending(GHCLI_EngineStream * stream);
/** The protocol has let go of the stream already. */
void ghcli_engine_report_end(
    GHCLI_EngineStream * stream, const GHCLI_EngineEnd * end);

// ---- What the connection calls ----------------------------------------------------

/**
 * @brief Make an engine for a new connection.
 *
 * @param ops The protocol.
 * @param config What the protocol needs besides; borrowed. May be NULL.
 * @param limits Valid limits; copied.
 * @param timeouts Valid time limits; copied.
 * @param allocator NULL for the default.
 * @param now_ms The time, on any clock that does not go back.
 * @param[out] out_engine Written only on success.
 * @return ::GHCLI_OK, ::GHCLI_ERR_INVALID, ::GHCLI_ERR_OOM, or the protocol's.
 */
GHCLI_Result ghcli_engine_create(const GHCLI_EngineOps * ops, void * config,
    const GHCLI_Limits * limits, const GHCLI_Timeouts * timeouts,
    const GHCLI_Allocator * allocator, uint64_t now_ms,
    GHCLI_Engine ** out_engine);

/** @brief End what is in progress as canceled, and free the engine. */
void ghcli_engine_destroy(GHCLI_Engine * engine);

/**
 * @brief Give an engine octets that arrived.
 *
 * @param[out] out_taken How many it took. The rest has to be given again once
 *        ghcli_engine_wants_read() says yes.
 * @return ::GHCLI_OK, whatever the octets were: what is wrong with them is reported
 *         to the streams, and to the connection by ghcli_engine_closing().
 *         ::GHCLI_ERR_INVALID for a bad argument or a time before the last.
 */
GHCLI_Result ghcli_engine_feed(GHCLI_Engine * engine, uint64_t now_ms,
    const uint8_t * data, size_t len, size_t * out_taken);
/** @brief Tell an engine that nothing more arrives. Only after it has taken all that
 *         did. */
GHCLI_Result ghcli_engine_eof(GHCLI_Engine * engine, uint64_t now_ms, int clean);
/** @brief The connection cannot go on, for a reason that is not the protocol's: end
 *         every request in progress with it, and close. */
void ghcli_engine_fail(GHCLI_Engine * engine, GHCLI_Result result, GHCLI_Cause cause);
/** @brief Whether to read from the connection now. */
int ghcli_engine_wants_read(const GHCLI_Engine * engine);
/** @brief What to send; valid until the next call that takes a time. */
const uint8_t * ghcli_engine_output(const GHCLI_Engine * engine, size_t * out_len);
/** @brief @p n octets of the output were sent. */
GHCLI_Result ghcli_engine_output_consume(
    GHCLI_Engine * engine, uint64_t now_ms, size_t n);
/** @brief Tell an engine the time. */
GHCLI_Result ghcli_engine_tick(GHCLI_Engine * engine, uint64_t now_ms);
/** @brief When to call ghcli_engine_tick() at the latest. */
uint64_t ghcli_engine_next_deadline(const GHCLI_Engine * engine);

/** @brief Whether ghcli_engine_begin() would take @p request, on any engine. */
int ghcli_engine_request_is_good(const GHCLI_EngineRequest * request);

/** @brief Whether the connection can carry a tunnel: 1, 0, or -1 when it is not known yet. */
int ghcli_engine_tunnels(const GHCLI_Engine * engine);

/** @brief How many more requests can be begun now. */
size_t ghcli_engine_room(const GHCLI_Engine * engine);

/**
 * @brief Begin a request.
 *
 * Refused as ::GHCLI_ERR_INVALID: a method that is no token; a scheme other than
 * the two; an empty authority or target, or one with an octet that is not visible
 * ASCII; `Expect` without content (RFC 9110 section 10.1.1); a TRACE with content or
 * with a field that holds a secret (section 9.3.8); a field that could
 * split the head; and a field that the library writes, which are `Host`,
 * `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`,
 * `Proxy-Connection`, `TE`, `Upgrade` and `Expect`. A CONNECT without an `upgrade`, or an
 * `upgrade` with the other version's method or where the server is known not to take one,
 * is ::GHCLI_ERR_UNSUPPORTED.
 *
 * @return ::GHCLI_OK; ::GHCLI_ERR_INVALID; ::GHCLI_ERR_LIMIT when there is no room;
 *         or the protocol's. After a failure nothing is reported.
 */
GHCLI_Result ghcli_engine_begin(GHCLI_Engine * engine, uint64_t now_ms,
    GHCLI_EngineStream * stream, const GHCLI_EngineHandler * handler, void * user,
    const GHCLI_EngineRequest * request);

/**
 * @brief Send content of a request.
 *
 * @param end This is the last of it. Content of a declared length needs it too: the
 *        request is not complete without.
 * @param[out] out_taken How many octets were taken. When it is fewer than @p len,
 *        the content has not ended, and on_room says when to go on.
 * @return ::GHCLI_OK; ::GHCLI_ERR_INVALID, with nothing taken, for a stream that is
 *         not sending, or content that does not add up to the declared length; or the
 *         protocol's, after which the request has ended.
 */
GHCLI_Result ghcli_engine_send(GHCLI_EngineStream * stream, uint64_t now_ms,
    const uint8_t * data, size_t len, int end, size_t * out_taken);

/**
 * @brief End the content of a request with trailers.
 *
 * Only for ::GHCLI_ENGINE_CONTENT_STREAMED, whatever the version, and only fields
 * that ghttp_field_may_be_trailer() allows.
 */
GHCLI_Result ghcli_engine_send_trailers(GHCLI_EngineStream * stream,
    uint64_t now_ms, const GHCLI_EngineField * fields, size_t field_count);

/** @brief Give back @p n octets of reported content. What is unread at a stream's
 *         end needs no giving back. */
GHCLI_Result ghcli_engine_consume(
    GHCLI_EngineStream * stream, uint64_t now_ms, size_t n);

/** @brief End a request. on_end is called before this returns. */
GHCLI_Result ghcli_engine_cancel(GHCLI_EngineStream * stream, uint64_t now_ms);

/** @brief Whether the connection can be kept for another request. */
int ghcli_engine_reusable(const GHCLI_Engine * engine);
/** @brief Begin nothing more, and close when what is in progress has ended. */
GHCLI_Result ghcli_engine_drain(GHCLI_Engine * engine, uint64_t now_ms);
/** @brief What to do with the connection. */
GHCLI_EngineClosing ghcli_engine_closing(const GHCLI_Engine * engine);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_SRC_ENGINE_ENGINE_H

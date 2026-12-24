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
 * A request, for the files that are part of one: request.c and cached.c.
 */

#ifndef GHOTI_IO_GHCLI_SRC_CLIENT_REQUEST_INTERNAL_H
#define GHOTI_IO_GHCLI_SRC_CLIENT_REQUEST_INTERNAL_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/cutil/mutex.h>

#include "../auth/auth.h"
#include "../decode/decode.h"
#include "../engine/engine.h"
#include "internal.h"
#include "link.h"
#include "redirect.h"
#include "retry.h"
#include "turn.h"

#ifdef __cplusplus
extern "C" {
#endif

/** What a request has for its cache (cached.c). */
typedef struct GHCLI_Cached GHCLI_Cached;

/** What a request has that is to become a tunnel. */
typedef struct Tunnel {
  GHCLI_TunnelUse use;
  int open;
  int http1;        // no connection of HTTP/2 is there for it
  int looking;      // for one, in the pool
  GHCLI_Turn by_name;
  GHCLI_Turn by_address;
  uint64_t turn_until; // when it has waited too long; 0 when it does not
  GCU_Loop_Op wake;
  int woken;        // `wake` is in flight; under the client's lock
  uint64_t alarm_at;
} Tunnel;

struct GHCLI_Request {
  GHCLI_Route route; // first, as ghcli_lane_acquire() has it
  GHCLI_Client * client;
  GHCLI_Settings * set; // as they were when it was made
  GCU_Atomic_Int refs;
  GCU_Atomic_Int silent; // released, so no callback begins

  GCU_MUTEX_T lock;
  // Under the lock.
  GCU_Loop * loop;
  GCU_Loop_Op post;
  int posted;
  int started;
  int canceled;
  int over; // ended: the loop may be gone, so nothing is posted to it

  // As it was asked for; only a redirect changes any of it.
  GHCLI_RequestHandler handler;
  void * user;
  GHCLI_Url * url; // with the fragment it was given
  char * place;    // the block that has the authority and the target of `ask`,
  char * text;     // and the one for the rest of its strings
  GHCLI_EngineRequest ask;
  GNIO_AddressRule rule;
  int ruled;
  uint64_t request_ms;
  const uint8_t * body; // for GHCLI_CONTENT_BYTES
  size_t body_len;
  int streams;          // content comes from the application
  int idempotent;
  GHCLI_EarlyData early; // whether it may go before the handshake is over,
  int sent_early;        // whether this time it was let,
  int early_went;        // and whether some of it did;
  int no_early;          // never again, after what became of it once
  int once;
  GHCLI_Protocol protocol;
  GHCLI_RedirectPolicy redirect;
  int decode; // what comes, if it can be
  int own_answer; // it has an `Authorization` that the application wrote
  GHCLI_Credentials * credentials; // the client's or its own; NULL once it is redirected
  GHCLI_Url * site; // that caused it; NULL for the user
  int navigation;
  void * extra;
  void (*extra_free)(void * extra);

  // The loop's.
  int begun;
  int ended;
  int torn;
  int depth;
  int sending; // in ghcli_request_send(), which looks at `room` instead of being told
  int room;
  GHCLI_Phase phase; // while it has a connection; see phase_now()
  uint64_t total_at; // when request_ms has passed; GHCLI_NO_DEADLINE for never
  uint64_t retry_at; // when it is sent again; GHCLI_NO_DEADLINE when no delay runs
  GNIO_PoolWait * wait;
  GHCLI_Link * link; // from the begin of an attempt to its end
  GHCLI_EngineStream stream;
  size_t body_at;
  GHCLI_Result why; // with why_cause: the library's own reason to cancel
  GHCLI_Cause why_cause;
  const char * why_setting;
  GCU_Loop_Op timer;
  uint64_t timer_at;
  int resetting; // it was canceled to be set to an earlier time

  // Content that is decoded. Between the engine and the application is only pump().
  GHCLI_Decoder * decoder;
  size_t unread;  // decoded, and not yet consumed
  int pumping;
  int more;       // something came while it was
  int over_there; // the engine has reported `there`,
  GHCLI_EngineEnd there; // which is told when all that came has been
  GHTTP_Headers * trailers;

  // Who asks. The talks and `asked` are of this place.
  GHCLI_Credentials * given; // what `on_challenge` gave, in a store of its own
  GHCLI_AuthTalk who;        // with the server,
  GHCLI_AuthTalk proxy_who;  // and with the proxy that it is sent to instead
  int asked;                 // the application was

  // Of all its attempts, `so_far` and `plan` of those at this place.
  GHCLI_RetrySoFar so_far;
  GHCLI_RetryHow plan; // the attempt under way is given up for this
  uint64_t delay_ms;
  uint32_t attempts;
  uint32_t rewinds;
  int reused;    // the last one's connection had been used
  int sent;      // the application gave content that was taken
  GHCLI_Processed worst;
  GHCLI_RedirectHow next; // with a `to`, the attempt under way is given up for it
  uint32_t redirects;
  GHCLI_RedirectStop redirect_stop;
  GNIO_DialReport report;
  GHCLI_TlsReport tls;
  GHCLI_ProxyReport proxy; // but for the next two
  GHTTP_Headers * proxy_fields;
  uint8_t * proxy_content;
  int proxy_said; // the response is a proxy's 407, which ends the request
  char * absolute; // the target for a proxy that passes it on; NULL when none does
  size_t absolute_len;
  Tunnel * tunnel; // NULL for an exchange
  GHCLI_Cached * cached; // NULL when no cache has a part in it (cached.c)
  GHCLI_CacheOutcome outcome;
  uint64_t age;
  int check_only; // it was made to ask about a stored response, and nobody hears it
  int dropped;    // the attempt under way is given up, for the cache's own reason
  // Draining.
  int listed;                             // it is in the client's `live`
  GHCLI_Request * live_next, * live_prev; // there, under the client's lock
  int drain;                              // under `lock`: the client is being drained
  uint64_t drain_at; // the loop's: when it is canceled for that; GHCLI_NO_DEADLINE
  // What is reported.
  uint64_t started_at;
  GHCLI_Timing timing; // of the attempt under way, or the last
  int status;          // what it was answered with
  uint64_t content_sent;
  uint64_t content_received;
  uint64_t content_told;
  GHCLI_Request * next_check; ///< Among those of the client that nobody hears.
};

// ---- What request.c does for cached.c ---------------------------------------------------

/** Whether it was not released. */
int ghcli_request_is_heard(const GHCLI_Request * request);
/** Send it to its place. */
void ghcli_request_attempt(GHCLI_Request * request);
/** End it. Does nothing to one that has ended. */
void ghcli_request_finish(GHCLI_Request * request, GHCLI_Result result, GHCLI_Cause cause,
    GHCLI_Processed processed);
/** Tell the head of a response that is the application's. */
void ghcli_request_tell_head(GHCLI_Request * request, const GHCLI_EngineHead * head);
/** Whether a stored head is a redirect that was followed, or that ended the request. */
int ghcli_request_redirects(GHCLI_Request * request, const GHCLI_EngineHead * head);
/** Give content to the application, through the decoder if there is one. */
void ghcli_request_tell_content(
    GHCLI_Request * request, const uint8_t * data, size_t len);
/** All content of a stored response was given. */
void ghcli_request_stored_end(GHCLI_Request * request);
/** Give up the attempt under way, which the server has answered, and go on by itself. */
void ghcli_request_drop_attempt(GHCLI_Request * request);
/** A reference that keeps the request, and letting go of it. */
/** Tell @p request's loop that its client is being drained. The client's lock is held. */
void ghcli_request_post_drain(GHCLI_Request * request);

void ghcli_request_hold(GHCLI_Request * request);
void ghcli_request_let_go(GHCLI_Request * request);

// ---- What cached.c does for request.c ---------------------------------------------------

/** The request is about to go to a place. 1 when the cache has taken it over: it will ask
 *  for an attempt or answer. */
int ghcli_cached_start(GHCLI_Request * request);
/** A server's final head. 1 when it is not the application's. */
int ghcli_cached_head(GHCLI_Request * request, const GHCLI_EngineHead * head);
/** Whether the response under way is being written to the store. */
int ghcli_cached_writing(const GHCLI_Request * request);
void ghcli_cached_content(GHCLI_Request * request, const uint8_t * data, size_t len);
/** The server's response ended whole. */
void ghcli_cached_end(GHCLI_Request * request);
/** 1 when a stored response stands in for a failure. */
int ghcli_cached_failed(GHCLI_Request * request, GHCLI_Cause cause);
/** The request is done with the place it was at: forget what was for it. */
void ghcli_cached_leave(GHCLI_Request * request);
/** Whether the content comes from the cache. */
int ghcli_cached_replaying(const GHCLI_Request * request);
/** @p len octets of stored content were consumed. 0 if there were not so many. */
int ghcli_cached_consume(GHCLI_Request * request, size_t len);
/** The loop has time: give more of the stored content. */
void ghcli_cached_step(GHCLI_Request * request);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_SRC_CLIENT_REQUEST_INTERNAL_H

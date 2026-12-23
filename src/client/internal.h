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
 * What the client's files share.
 */

#ifndef GHOTI_IO_GHCLI_SRC_CLIENT_INTERNAL_H
#define GHOTI_IO_GHCLI_SRC_CLIENT_INTERNAL_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/client.h>
#include <ghoti.io/http-client/request.h>

#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/net/budget.h>
#include <ghoti.io/net/clock.h>
#include <ghoti.io/net/dial.h>

#include <stddef.h>
#include <stdint.h>

#include "tls.h"

#ifdef __cplusplus
extern "C" {
#endif

struct GHCLI_Client {
  const GHCLI_Allocator * base;  ///< Where the client itself is.
  GNIO_Budget * budget;
  const GHCLI_Allocator * alloc; ///< The budget's: for everything else.
  GHCLI_Limits limits;
  GHCLI_Timeouts timeouts;
  GNIO_AddressRule rule;
  int ruled;                     ///< `rule` applies.
  GHCLI_AllowFn allow;
  void * allow_user;
  char * user_agent;             ///< From `alloc`; empty for none.
  GNIO_Dialer * dialer;          ///< NULL once it is being destroyed.
  GHCLI_Tls * tls;               ///< NULL without TLS.
  GCU_Atomic_Size request_count; ///< Requests not yet freed.
  GCU_Atomic_Size connections;   ///< Dials and connections.
};

/** The clock every engine and time limit is on. */
uint64_t ghcli_now_ms(void);

/** Keep something with a request, freed with @p free_fn when the request is. One. */
void ghcli_request_attach(
    GHCLI_Request * request, void * extra, void (*free_fn)(void * extra));

/** End a request in progress for a reason of the library's own, from its loop. */
void ghcli_request_fail(GHCLI_Request * request, GHCLI_Result result,
    GHCLI_Cause cause, const char * setting);

/** The allocator of a request's client. */
const GHCLI_Allocator * ghcli_request_allocator(const GHCLI_Request * request);

/** Add a copy of every field of @p from to a new @p out_to. */
GHCLI_Result ghcli_fields_copy(const GHCLI_Allocator * allocator,
    const GHTTP_Headers * from, GHTTP_Headers ** out_to);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_SRC_CLIENT_INTERNAL_H

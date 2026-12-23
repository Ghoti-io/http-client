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
 * Whether a response leads to another place, which, and what of the request goes there
 * (redirect.c). Facts in, a decision out: no socket, no clock.
 */

#ifndef GHOTI_IO_GHCLI_SRC_CLIENT_REDIRECT_H
#define GHOTI_IO_GHCLI_SRC_CLIENT_REDIRECT_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/hsts.h>
#include <ghoti.io/http-client/redirect.h>

#include <ghoti.io/http/headers.h>

#include <stddef.h>
#include <stdint.h>

#include "../engine/engine.h"

#ifdef __cplusplus
extern "C" {
#endif

/** A response, and the request it answers. */
typedef struct GHCLI_RedirectFacts {
  int status;
  const GHTTP_Headers * fields;
  const GHCLI_Url * url; ///< What was asked, with the fragment it had.
  const char * method;
  size_t method_len;
  int content;    ///< The request has some,
  int repeatable; ///< which can be sent again.
  int secure;     ///< The client can ask `https:`.
  uint32_t followed; ///< So many already.
  GHCLI_Hsts * hsts; ///< Which hosts want TLS; NULL for none.
  const GHCLI_RedirectPolicy * policy;
} GHCLI_RedirectFacts;

/** What to do. */
typedef struct GHCLI_RedirectHow {
  GHCLI_Url * to; ///< NULL to tell the response; else the caller's to free.
  GHCLI_RedirectStop stop; ///< Why it is told.
  int becomes_get;  ///< Its content is not sent again.
  int other_origin;
} GHCLI_RedirectHow;

/** @p to with the fragment that @p from has, or a copy when it has none. */
GHCLI_Result ghcli_redirect_with_fragment(const GHCLI_Url * to, const GHCLI_Url * from,
    const GHCLI_Allocator * allocator, GHCLI_Url ** out_url);

/** Decide. ::GHCLI_ERR_OOM is the only failure. */
GHCLI_Result ghcli_redirect_decide(const GHCLI_RedirectFacts * facts,
    const GHCLI_Allocator * allocator, GHCLI_RedirectHow * out_how);

/** Drop, in place, the fields that do not go to where @p how leads. Returns how many are
 *  left. */
size_t ghcli_redirect_keep_fields(
    const GHCLI_RedirectHow * how, GHCLI_EngineField * fields, size_t count);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_SRC_CLIENT_REDIRECT_H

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
 * What the engines of both versions make a request from.
 */

#ifndef GHOTI_IO_GHCLI_SRC_ENGINE_MESSAGE_H
#define GHOTI_IO_GHCLI_SRC_ENGINE_MESSAGE_H

#include <ghoti.io/http-client/macros.h>

#include "engine.h"

#include <ghoti.io/http/headers.h>
#include <ghoti.io/http/request.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief A result of the codec's, in this library's words. */
GHCLI_Result ghcli_engine_result(GHTTP_Result result);

/** @brief Whether the request's method is @p name, which is case-sensitive. */
int ghcli_engine_method_is(const GHCLI_EngineRequest * request, const char * name);

/** @brief Add a field whose strings do not end with a zero. */
GHTTP_Result ghcli_engine_add_field(const GHCLI_Allocator * allocator,
    GHTTP_Headers * to, const GHCLI_EngineField * field);

/**
 * @brief Fill the codec's request from an engine's, with the fields that the library
 *        writes: `Host` first, the content's length, and `Expect`.
 *
 * @param chunked Say that content of no declared length comes in chunks (HTTP/1.1).
 * @param expect Ask for a 100 (Continue).
 */
GHTTP_Result ghcli_engine_fill(const GHCLI_Allocator * allocator, GHTTP_Request * to,
    const GHCLI_EngineRequest * request, int chunked, int expect);

/** @brief How many elements of the lists in the fields called @p name are @p lower, in any
 *         case, and how many are not. */
void ghcli_engine_count_elements(const GHTTP_Headers * fields, const char * name,
    const char * lower, size_t * out_same, size_t * out_other);

/** @brief Whether a connection goes on after a message of HTTP/1.@p minor with these
 *         fields (RFC 9112 section 9.3). */
int ghcli_engine_persists(const GHTTP_Headers * fields, int minor);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_SRC_ENGINE_MESSAGE_H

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
 * @file fiber.h
 *
 * A request made from a fiber, with calls that wait by parking it.
 *
 * Which fiber runs when is the scheduler's (`net`'s ::GNIO_FiberScheduler).
 * gnio_fiber_scheduler_loop() makes one for fibers that a cutil loop resumes. Every call
 * is made on one fiber, on the loop's thread.
 */

#ifndef GHOTI_IO_GHCLI_FIBER_H
#define GHOTI_IO_GHCLI_FIBER_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/core.h>
#include <ghoti.io/http-client/request.h>

#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/http/headers.h>
#include <ghoti.io/net/fiber.h>

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief A request used from a fiber. */
typedef struct GHCLI_FiberRequest GHCLI_FiberRequest;

/**
 * @brief Make a request and start it. Does not park.
 *
 * @param client The client.
 * @param loop The calling thread's loop.
 * @param scheduler Parks and wakes the fiber; copied.
 * @param options The request. `handler` and `user` are not read.
 * @param out_request Receives it; end it with ghcli_fiber_request_destroy().
 * @return As ghcli_request_create() and ghcli_request_start().
 */
GHCLI_API GHCLI_Result ghcli_fiber_request_start(GHCLI_Client * client, GCU_Loop * loop,
    const GNIO_FiberScheduler * scheduler, const GHCLI_RequestOptions * options,
    GHCLI_FiberRequest ** out_request);

/**
 * @brief Send content, all of it, parking while there is no room.
 *
 * @param request The request.
 * @param data The content.
 * @param len How much.
 * @param end This is the last of it.
 * @return ::GHCLI_OK. Otherwise as ghcli_request_send(): ::GHCLI_ERR_INVALID also when the
 *         server wants no more of it, and the response is then still to be read.
 */
GHCLI_API GHCLI_Result ghcli_fiber_request_send(
    GHCLI_FiberRequest * request, const void * data, size_t len, int end);

/**
 * @brief Wait for the final head. Interim ones are passed over.
 *
 * @param request The request.
 * @param out_status Receives the status code.
 * @param out_fields Receives the fields, valid until the request is destroyed; may be
 *        NULL.
 * @return ::GHCLI_OK; or the result the request ended with.
 */
GHCLI_API GHCLI_Result ghcli_fiber_request_head(GHCLI_FiberRequest * request,
    int * out_status, const GHTTP_Headers ** out_fields);

/**
 * @brief Read content, waiting until there is some.
 *
 * @param request The request.
 * @param buffer Where to put it.
 * @param size Its size; at least 1.
 * @param out_len How much was read. 0 with ::GHCLI_OK is the end of a whole response.
 * @return ::GHCLI_OK; or, once everything that arrived was read, the result the request
 *         ended with.
 */
GHCLI_API GHCLI_Result ghcli_fiber_request_read(
    GHCLI_FiberRequest * request, void * buffer, size_t size, size_t * out_len);

/**
 * @brief Wait for the end. Content not read by then is read and dropped.
 *
 * @param request The request.
 * @param out_end Receives the end.
 * @param out_trailers Receives the trailers, valid until the request is destroyed, or
 *        NULL when there were none; may be NULL.
 * @return ::GHCLI_OK when @p out_end was set, whatever it says; or why the fiber could not
 *         be parked.
 */
GHCLI_API GHCLI_Result ghcli_fiber_request_finish(GHCLI_FiberRequest * request,
    GHCLI_End * out_end, const GHTTP_Headers ** out_trailers);

/** @brief Free a request, canceling it if it has not ended. Does not park. NULL does
 *         nothing. No fiber may be parked on it. */
GHCLI_API void ghcli_fiber_request_destroy(GHCLI_FiberRequest * request);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_FIBER_H

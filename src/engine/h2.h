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
 * The HTTP/2 engine (RFC 9113): many requests at a time over one connection, behind the
 * interface of engine.h.
 */

#ifndef GHOTI_IO_GHCLI_SRC_ENGINE_H2_H
#define GHOTI_IO_GHCLI_SRC_ENGINE_H2_H

#include <ghoti.io/http-client/macros.h>

#include "engine.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Requests at a time, whatever more the server takes. */
#define GHCLI_H2_STREAMS_MAX 100u

/** The connection's window. Its credit goes back as octets arrive, so it bounds what is
 *  on the way and not what is held. */
#define GHCLI_H2_CONNECTION_WINDOW ((uint32_t)4 << 20)

/** Content waiting for its turn, at most, for one request; what a send does not take
 *  beyond it waits with the caller. */
#define GHCLI_H2_CONTENT_MAX ((size_t)64 << 10)

/** How much one request sends before the next has its turn. */
#define GHCLI_H2_TURN ((size_t)16 << 10)

/** Output waiting to be written, at which no more content is put into it. */
#define GHCLI_H2_OUTPUT_MAX ((size_t)64 << 10)

/** A connection on which nothing arrived for so long is asked whether it is there before
 *  a request goes on it, and has so long to answer. */
#define GHCLI_H2_CHECK_AFTER_MS 15000u
#define GHCLI_H2_CHECK_MS 5000u

/** What the end of a request names whose head is larger than its server takes (RFC 9113
 *  section 6.5.2). */
#define GHCLI_H2_HEAD_LIMIT "SETTINGS_MAX_HEADER_LIST_SIZE"

/** @brief The HTTP/2 protocol. Its config is NULL. */
const GHCLI_EngineOps * ghcli_engine_h2_ops(void);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_SRC_ENGINE_H2_H

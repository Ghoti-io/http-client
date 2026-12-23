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
 * The HTTP/1.1 engine (RFC 9112): one request at a time over one connection, behind
 * the interface of engine.h.
 */

#ifndef GHOTI_IO_GHCLI_SRC_ENGINE_H1_H
#define GHOTI_IO_GHCLI_SRC_ENGINE_H1_H

#include <ghoti.io/http-client/macros.h>

#include "engine.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Content waiting to be written, at most; what a send does not take beyond it waits
 *  with the caller. A head comes on top. */
#define GHCLI_H1_OUTPUT_MAX ((size_t)64 << 10)

/** How much of a canceled response is read to keep the connection, and for how
 *  long. */
#define GHCLI_H1_DISCARD_MAX ((uint64_t)64 << 10)
#define GHCLI_H1_DISCARD_MS 1000u

/** @brief The HTTP/1.1 protocol. Its config is NULL. */
const GHCLI_EngineOps * ghcli_engine_h1_ops(void);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_SRC_ENGINE_H1_H

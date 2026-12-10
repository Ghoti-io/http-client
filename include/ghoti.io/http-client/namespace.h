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
 * @file namespace.h
 *
 * Maps every public name of this library into its version namespace.
 *
 * Kept in one file rather than beside each declaration: a type rename has to
 * be in effect before any struct tag that uses the name, and an internal
 * header may define such a tag without including the public header that
 * declares the typedef.
 *
 * `make check-symbols` fails if an exported symbol is missing from this list.
 */

#ifndef GHOTI_IO_GHCLI_NAMESPACE_H
#define GHOTI_IO_GHCLI_NAMESPACE_H

#include <ghoti.io/http-client/libver.h>

/// @cond HIDDEN_SYMBOLS

/* Public types. GCU_* names are cutil's, and cutil has already renamed them. */
#define GHCLI_Allocator GHOTIIO_HTTP_CLIENT(GHCLI_Allocator)
#define GHCLI_Result GHOTIIO_HTTP_CLIENT(GHCLI_Result)

/* Public functions. */
#define ghcli_allocator_default GHOTIIO_HTTP_CLIENT(ghcli_allocator_default)
#define ghcli_result_string GHOTIIO_HTTP_CLIENT(ghcli_result_string)
#define ghcli_version_number GHOTIIO_HTTP_CLIENT(ghcli_version_number)
#define ghcli_version_string GHOTIIO_HTTP_CLIENT(ghcli_version_string)

/// @endcond

#endif // GHOTI_IO_GHCLI_NAMESPACE_H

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
#define GHCLI_HostKind GHOTIIO_HTTP_CLIENT(GHCLI_HostKind)
#define GHCLI_Limits GHOTIIO_HTTP_CLIENT(GHCLI_Limits)
#define GHCLI_ReferenceMode GHOTIIO_HTTP_CLIENT(GHCLI_ReferenceMode)
#define GHCLI_Result GHOTIIO_HTTP_CLIENT(GHCLI_Result)
#define GHCLI_Scheme GHOTIIO_HTTP_CLIENT(GHCLI_Scheme)
#define GHCLI_Timeouts GHOTIIO_HTTP_CLIENT(GHCLI_Timeouts)
#define GHCLI_Url GHOTIIO_HTTP_CLIENT(GHCLI_Url)
#define GHCLI_UrlPart GHOTIIO_HTTP_CLIENT(GHCLI_UrlPart)

/* Public functions. */
#define ghcli_allocator_default GHOTIIO_HTTP_CLIENT(ghcli_allocator_default)
#define ghcli_limits_default GHOTIIO_HTTP_CLIENT(ghcli_limits_default)
#define ghcli_limits_validate GHOTIIO_HTTP_CLIENT(ghcli_limits_validate)
#define ghcli_result_string GHOTIIO_HTTP_CLIENT(ghcli_result_string)
#define ghcli_timeouts_default GHOTIIO_HTTP_CLIENT(ghcli_timeouts_default)
#define ghcli_timeouts_validate GHOTIIO_HTTP_CLIENT(ghcli_timeouts_validate)
#define ghcli_url_free GHOTIIO_HTTP_CLIENT(ghcli_url_free)
#define ghcli_url_origin_equal GHOTIIO_HTTP_CLIENT(ghcli_url_origin_equal)
#define ghcli_url_parse GHOTIIO_HTTP_CLIENT(ghcli_url_parse)
#define ghcli_url_resolve GHOTIIO_HTTP_CLIENT(ghcli_url_resolve)
#define ghcli_url_write GHOTIIO_HTTP_CLIENT(ghcli_url_write)
#define ghcli_url_write_host GHOTIIO_HTTP_CLIENT(ghcli_url_write_host)
#define ghcli_version_number GHOTIIO_HTTP_CLIENT(ghcli_version_number)
#define ghcli_version_string GHOTIIO_HTTP_CLIENT(ghcli_version_string)

/* Internal functions, which a static library shows. */
#define ghcli_engine_begin GHOTIIO_HTTP_CLIENT(ghcli_engine_begin)
#define ghcli_engine_cancel GHOTIIO_HTTP_CLIENT(ghcli_engine_cancel)
#define ghcli_engine_closing GHOTIIO_HTTP_CLIENT(ghcli_engine_closing)
#define ghcli_engine_consume GHOTIIO_HTTP_CLIENT(ghcli_engine_consume)
#define ghcli_engine_create GHOTIIO_HTTP_CLIENT(ghcli_engine_create)
#define ghcli_engine_destroy GHOTIIO_HTTP_CLIENT(ghcli_engine_destroy)
#define ghcli_engine_drain GHOTIIO_HTTP_CLIENT(ghcli_engine_drain)
#define ghcli_engine_eof GHOTIIO_HTTP_CLIENT(ghcli_engine_eof)
#define ghcli_engine_feed GHOTIIO_HTTP_CLIENT(ghcli_engine_feed)
#define ghcli_engine_h1_ops GHOTIIO_HTTP_CLIENT(ghcli_engine_h1_ops)
#define ghcli_engine_next_deadline GHOTIIO_HTTP_CLIENT(ghcli_engine_next_deadline)
#define ghcli_engine_output GHOTIIO_HTTP_CLIENT(ghcli_engine_output)
#define ghcli_engine_output_consume GHOTIIO_HTTP_CLIENT(ghcli_engine_output_consume)
#define ghcli_engine_report_content GHOTIIO_HTTP_CLIENT(ghcli_engine_report_content)
#define ghcli_engine_report_end GHOTIIO_HTTP_CLIENT(ghcli_engine_report_end)
#define ghcli_engine_report_head GHOTIIO_HTTP_CLIENT(ghcli_engine_report_head)
#define ghcli_engine_report_interim GHOTIIO_HTTP_CLIENT(ghcli_engine_report_interim)
#define ghcli_engine_report_room GHOTIIO_HTTP_CLIENT(ghcli_engine_report_room)
#define ghcli_engine_report_trailers GHOTIIO_HTTP_CLIENT(ghcli_engine_report_trailers)
#define ghcli_engine_reusable GHOTIIO_HTTP_CLIENT(ghcli_engine_reusable)
#define ghcli_engine_room GHOTIIO_HTTP_CLIENT(ghcli_engine_room)
#define ghcli_engine_send GHOTIIO_HTTP_CLIENT(ghcli_engine_send)
#define ghcli_engine_send_trailers GHOTIIO_HTTP_CLIENT(ghcli_engine_send_trailers)
#define ghcli_engine_stop_sending GHOTIIO_HTTP_CLIENT(ghcli_engine_stop_sending)
#define ghcli_engine_tick GHOTIIO_HTTP_CLIENT(ghcli_engine_tick)
#define ghcli_engine_wants_read GHOTIIO_HTTP_CLIENT(ghcli_engine_wants_read)

/// @endcond

#endif // GHOTI_IO_GHCLI_NAMESPACE_H

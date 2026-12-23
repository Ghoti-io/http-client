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
 * @file suffixes.h
 *
 * Public suffixes: the names under which anyone can register one, such as `com` and
 * `co.uk`. What is right above one, `example.co.uk`, belongs to somebody, and with all
 * the names below it is a site.
 *
 * No rule tells a public suffix from any other name, so there is a list, and it changes
 * every week. **This library has none**: a program reads a copy that it keeps up to date,
 * from https://publicsuffix.org/list/, in the form that the list has there.
 */

#ifndef GHOTI_IO_GHCLI_SUFFIXES_H
#define GHOTI_IO_GHCLI_SUFFIXES_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/allocator.h>
#include <ghoti.io/http-client/core.h>
#include <ghoti.io/http-client/url.h>

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** What ghcli_suffixes_registrable() says when nothing of a name can be registered. */
#define GHCLI_SUFFIXES_NONE ((size_t)-1)

/** @brief A list of public suffixes. It does not change, and any thread may use it. */
typedef struct GHCLI_Suffixes GHCLI_Suffixes;

/**
 * @brief Read a list.
 *
 * Both of its parts count, the names of registries and those of companies that let
 * others have names below theirs. Names in Unicode become ASCII as those of URLs do.
 *
 * @param text The list; it needs no zero at its end.
 * @param len The length of @p text.
 * @param allocator Where it is kept; NULL for the default. It must outlive the list.
 * @param out_list Receives it; ghcli_suffixes_release() it. What is given it keeps it for
 *        as long as it needs it.
 * @param out_line Receives the number of the line that is no rule, 1 for the first, or 0
 *        when that is not why; may be NULL.
 * @return ::GHCLI_OK; ::GHCLI_ERR_INVALID for a line that is no rule, or for no rules at
 *         all; or ::GHCLI_ERR_OOM.
 */
GHCLI_API GHCLI_Result ghcli_suffixes_parse(const char * text, size_t len,
    const GHCLI_Allocator * allocator, GHCLI_Suffixes ** out_list, size_t * out_line);

/** @brief Let go of a list; NULL does nothing. */
GHCLI_API void ghcli_suffixes_release(GHCLI_Suffixes * list);

/**
 * @brief Whether a name is a public suffix. One of a single label always is.
 *
 * @param list The list.
 * @param host The name, as ::GHCLI_Url.host has it.
 * @param len Its length.
 * @return Nonzero when it is; 0 when it is not, or is no name.
 */
GHCLI_API int ghcli_suffixes_is_public(
    const GHCLI_Suffixes * list, const char * host, size_t len);

/**
 * @brief Find the part of a name that somebody registered: a public suffix, and the label
 *        before it.
 *
 * @param list The list.
 * @param host The name, as ::GHCLI_Url.host has it.
 * @param len Its length.
 * @return Where that part begins in @p host; it goes on to the end. ::GHCLI_SUFFIXES_NONE
 *         when the name is a public suffix itself, or is no name.
 */
GHCLI_API size_t ghcli_suffixes_registrable(
    const GHCLI_Suffixes * list, const char * host, size_t len);

/**
 * @brief Whether two URLs are of one site: they have one scheme, and one host or one
 *        registrable part.
 *
 * @param list The list; without one, NULL, only one host is one site.
 * @param a A URL.
 * @param b Another.
 * @return Nonzero when they are; 0 when they are not, or one is NULL.
 */
GHCLI_API int ghcli_suffixes_same_site(
    const GHCLI_Suffixes * list, const GHCLI_Url * a, const GHCLI_Url * b);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_SUFFIXES_H

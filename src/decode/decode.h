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
 * Content codings undone (RFC 9110 section 8.4) as the content is read: coded octets are
 * given, and decoded ones taken a piece at a time (decode.c). No socket, no clock.
 */

#ifndef GHOTI_IO_GHCLI_SRC_DECODE_DECODE_H
#define GHOTI_IO_GHCLI_SRC_DECODE_DECODE_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/allocator.h>
#include <ghoti.io/http-client/core.h>

#include <ghoti.io/compress/registry.h>
#include <ghoti.io/http/headers.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The most codings on one content. More is content as it came. */
#define GHCLI_CODINGS_MAX 2u

/** What is told to servers: every coding below, none preferred. */
#define GHCLI_ACCEPT_ENCODING "gzip, deflate, br, zstd"

/** Decoded octets below which their ratio to the coded ones does not matter. */
#define GHCLI_RATIO_FROM ((uint64_t)1 << 20)

/** The largest window of zstd (RFC 9659 section 3). */
#define GHCLI_ZSTD_WINDOW_MAX ((uint64_t)8 << 20)

typedef enum GHCLI_Coding {
  GHCLI_CODING_GZIP = 0,
  GHCLI_CODING_DEFLATE, ///< zlib's format, or deflate alone, which some servers send.
  GHCLI_CODING_BR,
  GHCLI_CODING_ZSTD
} GHCLI_Coding;

/**
 * The codings a response's content has, in the order they were applied. 0 when it has
 * none, or any that is not undone here.
 */
size_t ghcli_codings_of(
    const GHTTP_Headers * fields, GHCLI_Coding out_codings[GHCLI_CODINGS_MAX]);

/** The decoders, one set for a client. */
GHCLI_Result ghcli_codings_create(
    const GHCLI_Allocator * allocator, gcomp_registry_t ** out_registry);

/** What came of ghcli_decoder_take(). */
typedef enum GHCLI_DecodeStep {
  GHCLI_DECODE_MORE = 0, ///< It needs more coded octets.
  GHCLI_DECODE_DATA,     ///< Here are some decoded ones.
  GHCLI_DECODE_DONE,     ///< That was all, and it was whole.
  GHCLI_DECODE_CORRUPT,  ///< They are not of this coding, or were cut short.
  GHCLI_DECODE_SIZE,     ///< More than `max_bytes`,
  GHCLI_DECODE_RATIO,    ///< or than `max_ratio` allows.
  GHCLI_DECODE_MEMORY,   ///< An allocation failed.
  GHCLI_DECODE_INTERNAL  ///< A decoder says it was misused.
} GHCLI_DecodeStep;

typedef struct GHCLI_Decoder GHCLI_Decoder;

/** Decoded content is at most @p max_bytes, and @p max_ratio times the coded past
 *  ::GHCLI_RATIO_FROM. ::GHCLI_UNLIMITED for either is none. */
GHCLI_Result ghcli_decoder_create(const GHCLI_Allocator * allocator,
    gcomp_registry_t * registry, const GHCLI_Coding * codings, size_t count,
    uint64_t max_bytes, uint64_t max_ratio, GHCLI_Decoder ** out_decoder);
void ghcli_decoder_destroy(GHCLI_Decoder * decoder);

/** Give coded octets, which stay the caller's and are read by ghcli_decoder_take()
 *  until ghcli_decoder_keep(). ::GHCLI_ERR_OOM is the only failure of either. */
GHCLI_Result ghcli_decoder_give(GHCLI_Decoder * decoder, const uint8_t * data, size_t len);
/** Copy what was given and not yet used. */
GHCLI_Result ghcli_decoder_keep(GHCLI_Decoder * decoder);
/** No more coded octets follow. */
void ghcli_decoder_end(GHCLI_Decoder * decoder);

/** Decode up to @p max octets, which are valid until the next call. Any step but
 *  ::GHCLI_DECODE_MORE and ::GHCLI_DECODE_DATA is the last. */
GHCLI_DecodeStep ghcli_decoder_take(GHCLI_Decoder * decoder, size_t max,
    const uint8_t ** out_data, size_t * out_len);

/** How many coded octets were used since this was last asked. */
size_t ghcli_decoder_used(GHCLI_Decoder * decoder);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_SRC_DECODE_DECODE_H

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
 * Content codings undone (decode.h). Each is a stage that takes its octets from the one
 * before it, the first from what was given; a stage is asked only for what is wanted, so
 * content that nobody reads is not decoded.
 *
 * What a stage makes is counted, the ones in the middle too: a coding inside of another
 * can cost its size in work and come to nothing.
 */

#include <ghoti.io/http-client/macros.h>

#include "decode.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/compress/brotli.h>
#include <ghoti.io/compress/deflate.h>
#include <ghoti.io/compress/gzip.h>
#include <ghoti.io/compress/options.h>
#include <ghoti.io/compress/stream.h>
#include <ghoti.io/compress/zlib.h>
#include <ghoti.io/compress/zstd.h>
#include <ghoti.io/http/buffer.h>

#include <string.h>

#define PIECE 16384u

typedef struct Stage {
  GHCLI_Coding coding;
  gcomp_decoder_t * dec; // from its first octet on
  const uint8_t * in;    // what it has not used yet
  size_t in_len;
  int ended; // no more comes
  int done;
  uint64_t made;
  uint8_t out[PIECE];
} Stage;

struct GHCLI_Decoder {
  const GHCLI_Allocator * allocator;
  gcomp_registry_t * registry;
  uint64_t max_bytes;
  uint64_t max_ratio;
  const uint8_t * given; // borrowed, and only while nothing is held
  size_t given_len;
  GHTTP_Buffer * held;
  size_t held_at;
  int ended;
  uint64_t used;
  size_t untold; // of `used`
  size_t count;
  Stage stages[]; // the first undoes the coding that was applied last
};

// ---- Which -----------------------------------------------------------------------------

static int is(const char * text, size_t len, const char * word) {
  if (len != strlen(word)) {
    return 0;
  }
  for (size_t i = 0; i < len; i++) {
    const char c = text[i];
    if ((c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c) != word[i]) {
      return 0;
    }
  }
  return 1;
}

size_t ghcli_codings_of(
    const GHTTP_Headers * fields, GHCLI_Coding out_codings[GHCLI_CODINGS_MAX]) {
  size_t count = 0;
  for (size_t at = ghttp_headers_find(fields, "content-encoding", 0);
       at != GHTTP_HEADERS_NPOS;
       at = ghttp_headers_find(fields, "content-encoding", at + 1)) {
    GHTTP_Field f;
    if (ghttp_headers_at(fields, at, &f) != GHTTP_OK) {
      return 0;
    }
    for (size_t i = 0; i < f.value_len;) {
      size_t end = i;
      while (end < f.value_len && f.value[end] != ',') {
        end++;
      }
      const size_t next = end + 1;
      while (i < end && (f.value[i] == ' ' || f.value[i] == '\t')) {
        i++;
      }
      while (end > i && (f.value[end - 1] == ' ' || f.value[end - 1] == '\t')) {
        end--;
      }
      const char * name = f.value + i;
      const size_t len = end - i;
      i = next;
      if (len == 0 || is(name, len, "identity")) {
        continue;
      }
      GHCLI_Coding coding;
      if (is(name, len, "gzip") || is(name, len, "x-gzip")) { // section 8.4.1.3
        coding = GHCLI_CODING_GZIP;
      } else if (is(name, len, "deflate")) {
        coding = GHCLI_CODING_DEFLATE;
      } else if (is(name, len, "br")) {
        coding = GHCLI_CODING_BR;
      } else if (is(name, len, "zstd")) {
        coding = GHCLI_CODING_ZSTD;
      } else {
        return 0;
      }
      if (count == GHCLI_CODINGS_MAX) {
        return 0;
      }
      out_codings[count++] = coding;
    }
  }
  return count;
}

static GHCLI_Result from_gcomp(gcomp_status_t s) {
  return s == GCOMP_OK     ? GHCLI_OK
      : s == GCOMP_ERR_MEMORY ? GHCLI_ERR_OOM
                              : GHCLI_ERR_INTERNAL;
}

GHCLI_Result ghcli_codings_create(
    const GHCLI_Allocator * allocator, gcomp_registry_t ** out_registry) {
  gcomp_registry_t * r = NULL;
  gcomp_status_t s = gcomp_registry_create((void *)(uintptr_t)allocator, &r);
  if (s != GCOMP_OK) {
    return from_gcomp(s);
  }
  static gcomp_status_t (*const add[])(gcomp_registry_t *) = {
      gcomp_method_deflate_register, gcomp_method_gzip_register,
      gcomp_method_zlib_register, gcomp_method_brotli_register,
      gcomp_method_zstd_register};
  for (size_t i = 0; i < sizeof add / sizeof *add; i++) {
    if ((s = add[i](r)) != GCOMP_OK) {
      gcomp_registry_destroy(r);
      return from_gcomp(s);
    }
  }
  *out_registry = r;
  return GHCLI_OK;
}

// ---- One stage ------------------------------------------------------------------------------

static GHCLI_DecodeStep failure(gcomp_status_t s) {
  switch (s) {
  case GCOMP_ERR_MEMORY:
    return GHCLI_DECODE_MEMORY;
  case GCOMP_ERR_INTERNAL:
  case GCOMP_ERR_INVALID_ARG:
    return GHCLI_DECODE_INTERNAL;
  default:
    // Its own limits are off but for the window, and one past that, or a dictionary
    // that nobody agreed on, is no content for HTTP.
    return GHCLI_DECODE_CORRUPT;
  }
}

static GHCLI_DecodeStep start(GHCLI_Decoder * d, Stage * s) {
  static const char * const methods[] = {"gzip", "zlib", "brotli", "zstd"};
  const char * method = methods[s->coding];
  // zlib's first octet ends in 8. One of deflate alone that did would begin with a
  // stored block and have a bit set in the padding after its three.
  if (s->coding == GHCLI_CODING_DEFLATE && (s->in[0] & 0x0F) != 8) {
    method = "deflate";
  }
  gcomp_options_t * o = NULL;
  gcomp_status_t r = gcomp_options_create_with_allocator(d->allocator, &o);
  if (r == GCOMP_OK) {
    r = gcomp_options_set_uint64(o, "limits.max_output_bytes", 0);
  }
  if (r == GCOMP_OK) {
    r = gcomp_options_set_uint64(o, "limits.max_expansion_ratio", 0);
  }
  if (r == GCOMP_OK && s->coding == GHCLI_CODING_ZSTD) {
    r = gcomp_options_set_bool(o, "zstd.concat", 1);
    if (r == GCOMP_OK) {
      r = gcomp_options_set_uint64(o, "limits.max_window_bytes", GHCLI_ZSTD_WINDOW_MAX);
    }
  }
  if (r == GCOMP_OK) {
    r = gcomp_decoder_create(d->registry, method, o, &s->dec);
  }
  gcomp_options_destroy(o);
  return r == GCOMP_OK ? GHCLI_DECODE_DATA : failure(r);
}

// @p made more octets came out of a stage.
static GHCLI_DecodeStep count(GHCLI_Decoder * d, Stage * s, size_t made) {
  s->made += made;
  if (s->made > d->max_bytes) {
    return GHCLI_DECODE_SIZE;
  }
  // made > max_ratio * used, without the product.
  return s->made > GHCLI_RATIO_FROM && (s->made - 1) / d->max_ratio >= d->used
      ? GHCLI_DECODE_RATIO
      : GHCLI_DECODE_DATA;
}

static GHCLI_DecodeStep pull(GHCLI_Decoder * d, size_t i, size_t max, size_t * out_len);

// Get a stage more octets, or learn that there are none, now or ever.
static GHCLI_DecodeStep feed(GHCLI_Decoder * d, size_t i) {
  Stage * s = &d->stages[i];
  if (i > 0) {
    size_t n = 0;
    const GHCLI_DecodeStep step = pull(d, i - 1, PIECE, &n);
    s->in = d->stages[i - 1].out;
    s->in_len = n;
    s->ended = step == GHCLI_DECODE_DONE;
    return s->ended ? GHCLI_DECODE_DATA : step;
  }
  if (d->held_at < ghttp_buffer_size(d->held)) {
    s->in = (const uint8_t *)ghttp_buffer_data(d->held) + d->held_at;
    s->in_len = ghttp_buffer_size(d->held) - d->held_at;
  } else {
    s->in = d->given;
    s->in_len = d->given_len;
  }
  s->ended = s->in_len == 0 && d->ended;
  return s->in_len > 0 || s->ended ? GHCLI_DECODE_DATA : GHCLI_DECODE_MORE;
}

static void use(GHCLI_Decoder * d, size_t i, size_t n) {
  Stage * s = &d->stages[i];
  s->in += n;
  s->in_len -= n;
  if (i > 0) {
    return;
  }
  d->used += n;
  d->untold += n;
  if (d->held_at < ghttp_buffer_size(d->held)) {
    d->held_at += n;
    if (d->held_at == ghttp_buffer_size(d->held)) {
      ghttp_buffer_clear(d->held);
      d->held_at = 0;
    }
  } else {
    d->given += n;
    d->given_len -= n;
  }
}

static GHCLI_DecodeStep pull(GHCLI_Decoder * d, size_t i, size_t max, size_t * out_len) {
  Stage * s = &d->stages[i];
  while (!s->done) {
    GHCLI_DecodeStep fed = GHCLI_DECODE_DATA;
    if (s->in_len == 0 && !s->ended) {
      fed = feed(d, i);
      if (fed > GHCLI_DECODE_DATA) {
        return fed;
      }
    }
    if (s->dec == NULL) {
      if (s->in_len == 0) {
        if (fed == GHCLI_DECODE_MORE) {
          return fed;
        }
        s->done = 1; // No octets at all are no content, whatever they were to be.
        break;
      }
      const GHCLI_DecodeStep started = start(d, s);
      if (started != GHCLI_DECODE_DATA) {
        return started;
      }
    }
    gcomp_buffer_t in = {s->in_len > 0 ? s->in : (const uint8_t *)"", s->in_len, 0};
    gcomp_buffer_t out = {s->out, max, 0};
    gcomp_status_t r = gcomp_decoder_update(s->dec, &in, &out);
    if (in.used > 0) {
      use(d, i, in.used);
    }
    if (r != GCOMP_OK) {
      return failure(r);
    }
    if (out.used == 0 && in.used > 0) {
      continue;
    }
    if (out.used == 0) {
      if (s->in_len > 0) {
        // gzip is one member after another (RFC 1952 section 2.2), anything else is one.
        if (s->coding == GHCLI_CODING_GZIP &&
            gcomp_decoder_finish(s->dec, &out) == GCOMP_OK) {
          if ((r = gcomp_decoder_reset(s->dec)) != GCOMP_OK) {
            return failure(r);
          }
          continue;
        }
        return GHCLI_DECODE_CORRUPT; // They come after its end.
      }
      if (!s->ended) {
        if (fed == GHCLI_DECODE_MORE) {
          return fed;
        }
        continue;
      }
      r = gcomp_decoder_finish(s->dec, &out);
      if (r == GCOMP_OK) {
        const uint8_t * rest = NULL;
        size_t rest_len = 0;
        (void)gcomp_decoder_unconsumed(s->dec, &rest, &rest_len);
        if (rest_len > 0) {
          return GHCLI_DECODE_CORRUPT;
        }
        s->done = 1;
      } else if (r != GCOMP_ERR_LIMIT || out.used == 0) {
        return failure(r);
      }
    }
    if (out.used > 0) {
      *out_len = out.used;
      return count(d, s, out.used);
    }
  }
  return GHCLI_DECODE_DONE;
}

// ---- All of them --------------------------------------------------------------------------------

GHCLI_Result ghcli_decoder_create(const GHCLI_Allocator * allocator,
    gcomp_registry_t * registry, const GHCLI_Coding * codings, size_t codings_len,
    uint64_t max_bytes, uint64_t max_ratio, GHCLI_Decoder ** out_decoder) {
  GHCLI_Decoder * d =
      gcu_allocator_calloc(allocator, 1, sizeof *d + codings_len * sizeof *d->stages);
  if (d == NULL) {
    return GHCLI_ERR_OOM;
  }
  d->allocator = allocator;
  d->registry = registry;
  d->max_bytes = max_bytes;
  d->max_ratio = max_ratio;
  d->count = codings_len;
  for (size_t i = 0; i < codings_len; i++) {
    d->stages[i].coding = codings[codings_len - 1 - i];
  }
  if (ghttp_buffer_create(allocator, &d->held) != GHTTP_OK) {
    ghcli_decoder_destroy(d);
    return GHCLI_ERR_OOM;
  }
  *out_decoder = d;
  return GHCLI_OK;
}

void ghcli_decoder_destroy(GHCLI_Decoder * d) {
  if (d == NULL) {
    return;
  }
  for (size_t i = 0; i < d->count; i++) {
    gcomp_decoder_destroy(d->stages[i].dec);
  }
  ghttp_buffer_destroy(d->held);
  gcu_allocator_free(d->allocator, d);
}

GHCLI_Result ghcli_decoder_give(GHCLI_Decoder * d, const uint8_t * data, size_t len) {
  if (ghttp_buffer_size(d->held) > 0) {
    // The first stage may still point into it.
    d->stages[0].in_len = 0;
    return ghttp_buffer_append(d->held, data, len) == GHTTP_OK ? GHCLI_OK : GHCLI_ERR_OOM;
  }
  d->given = data;
  d->given_len = len;
  return GHCLI_OK;
}

GHCLI_Result ghcli_decoder_keep(GHCLI_Decoder * d) {
  const size_t len = d->given_len;
  d->stages[0].in_len = 0;
  d->given_len = 0;
  return len == 0 || ghttp_buffer_append(d->held, d->given, len) == GHTTP_OK
      ? GHCLI_OK
      : GHCLI_ERR_OOM;
}

void ghcli_decoder_end(GHCLI_Decoder * d) {
  d->ended = 1;
}

GHCLI_DecodeStep ghcli_decoder_take(GHCLI_Decoder * d, size_t max,
    const uint8_t ** out_data, size_t * out_len) {
  *out_len = 0;
  const size_t last = d->count - 1;
  const GHCLI_DecodeStep step = pull(d, last, max < PIECE ? max : PIECE, out_len);
  *out_data = d->stages[last].out;
  return step;
}

size_t ghcli_decoder_used(GHCLI_Decoder * d) {
  const size_t n = d->untold;
  d->untold = 0;
  return n;
}

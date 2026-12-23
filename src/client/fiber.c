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
 * A request used from a fiber (fiber.h). The callbacks record what came and wake the
 * fiber; the calls look, and park until there is something to look at.
 */

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/fiber.h>

#include <ghoti.io/cutil/allocator.h>

#include <string.h>

#include "internal.h"

struct GHCLI_FiberRequest {
  const GHCLI_Allocator * alloc;
  GNIO_FiberScheduler scheduler;
  GNIO_FiberPark park;
  int parked;
  int woken; // once for each park
  GHCLI_Request * request;
  int room;     // content can be sent, or none is wanted any more
  int head;
  int status;
  GHTTP_Headers * fields;
  GHTTP_Headers * trailers;
  uint8_t * content; // what was not read, from `at`
  size_t capacity;
  size_t at;
  size_t len;
  int dropping;      // nobody will read
  int ended;
  GHCLI_End end;
};

static void wake(GHCLI_FiberRequest * f) {
  if (f->parked && !f->woken) {
    f->woken = 1;
    f->scheduler.wake(f->scheduler.ctx, &f->park);
  }
}

// Park once. Whoever calls looks again at what it waits for.
static GHCLI_Result wait(GHCLI_FiberRequest * f) {
  if (f->parked) {
    return GHCLI_ERR_INVALID;
  }
  f->parked = 1;
  f->woken = 0;
  const GNIO_Result r =
      f->scheduler.park(f->scheduler.ctx, &f->park, GNIO_FIBER_NO_DEADLINE);
  f->parked = 0;
  return r == GNIO_OK ? GHCLI_OK
      : r == GNIO_ERR_OOM     ? GHCLI_ERR_OOM
      : r == GNIO_ERR_INVALID ? GHCLI_ERR_INVALID
                              : GHCLI_ERR_IO;
}

static void no_memory(GHCLI_Request * request) {
  ghcli_request_fail(request, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);
}

static void on_head(void * user, GHCLI_Request * request, const GHCLI_Head * head) {
  GHCLI_FiberRequest * f = user;
  if (ghcli_fields_copy(f->alloc, head->fields, &f->fields) != GHCLI_OK) {
    no_memory(request);
    return;
  }
  f->status = head->status;
  f->head = 1;
  f->room = f->room || head->content_stopped; // a send is told so
  wake(f);
}

static void on_trailers(
    void * user, GHCLI_Request * request, const GHTTP_Headers * trailers) {
  GHCLI_FiberRequest * f = user;
  if (ghcli_fields_copy(f->alloc, trailers, &f->trailers) != GHCLI_OK) {
    no_memory(request);
  }
}

static void on_content(
    void * user, GHCLI_Request * request, const uint8_t * data, size_t len) {
  GHCLI_FiberRequest * f = user;
  if (f->dropping) {
    (void)ghcli_request_consume(request, len);
    return;
  }
  // What is unread is bounded by max_stream_buffered_bytes: it is not consumed yet.
  if (f->at > 0) {
    memmove(f->content, f->content + f->at, f->len);
    f->at = 0;
  }
  if (len > f->capacity - f->len) {
    size_t capacity = f->capacity * 2;
    if (capacity < f->len + len) {
      capacity = f->len + len;
    }
    uint8_t * grown = gcu_allocator_realloc(f->alloc, f->content, capacity);
    if (grown == NULL) {
      no_memory(request);
      return;
    }
    f->content = grown;
    f->capacity = capacity;
  }
  memcpy(f->content + f->len, data, len);
  f->len += len;
  wake(f);
}

static void on_room(void * user, GHCLI_Request * request) {
  (void)request;
  GHCLI_FiberRequest * f = user;
  f->room = 1;
  wake(f);
}

static void on_end(void * user, GHCLI_Request * request, const GHCLI_End * end) {
  (void)request;
  GHCLI_FiberRequest * f = user;
  f->ended = 1;
  f->end = *end;
  wake(f);
}

static void fiber_request_free(void * extra) {
  GHCLI_FiberRequest * f = extra;
  gcu_allocator_free(f->alloc, f->content);
  ghttp_headers_destroy(f->fields);
  ghttp_headers_destroy(f->trailers);
  gcu_allocator_free(f->alloc, f);
}

GHCLI_Result ghcli_fiber_request_start(GHCLI_Client * client, GCU_Loop * loop,
    const GNIO_FiberScheduler * scheduler, const GHCLI_RequestOptions * options,
    GHCLI_FiberRequest ** out_request) {
  if (client == NULL || loop == NULL || options == NULL || out_request == NULL ||
      scheduler == NULL || scheduler->park == NULL || scheduler->wake == NULL) {
    return GHCLI_ERR_INVALID;
  }
  GHCLI_FiberRequest * f = gcu_allocator_calloc(client->alloc, 1, sizeof *f);
  if (f == NULL) {
    return GHCLI_ERR_OOM;
  }
  f->alloc = client->alloc;
  f->scheduler = *scheduler;
  GHCLI_RequestOptions o = *options;
  memset(&o.handler, 0, sizeof o.handler);
  o.handler.on_head = on_head;
  o.handler.on_content = on_content;
  o.handler.on_trailers = on_trailers;
  o.handler.on_room = on_room;
  o.handler.on_end = on_end;
  o.user = f;
  GHCLI_Result result = ghcli_request_create(client, &o, &f->request);
  if (result != GHCLI_OK) {
    fiber_request_free(f);
    return result;
  }
  GHCLI_Request * request = f->request;
  ghcli_request_attach(request, f, fiber_request_free);
  result = ghcli_request_start(request, loop);
  if (result != GHCLI_OK) {
    ghcli_request_release(request);
    return result;
  }
  *out_request = f;
  return GHCLI_OK;
}

static GHCLI_Result ended_with(const GHCLI_FiberRequest * f) {
  return f->end.result != GHCLI_OK ? f->end.result : GHCLI_ERR_INVALID;
}

GHCLI_Result ghcli_fiber_request_send(
    GHCLI_FiberRequest * f, const void * data, size_t len, int end) {
  if (f == NULL || (data == NULL && len != 0)) {
    return GHCLI_ERR_INVALID;
  }
  const uint8_t * at = data;
  for (;;) {
    while (!f->room && !f->ended) {
      const GHCLI_Result parked = wait(f);
      if (parked != GHCLI_OK) {
        return parked;
      }
    }
    if (f->ended) {
      return ended_with(f);
    }
    size_t taken = 0;
    const GHCLI_Result sent = ghcli_request_send(f->request, at, len, end, &taken);
    if (sent != GHCLI_OK) {
      return f->ended ? ended_with(f) : sent;
    }
    if (taken == len) {
      return GHCLI_OK;
    }
    at += taken;
    len -= taken;
    f->room = 0;
  }
}

GHCLI_Result ghcli_fiber_request_head(
    GHCLI_FiberRequest * f, int * out_status, const GHTTP_Headers ** out_fields) {
  if (f == NULL || out_status == NULL) {
    return GHCLI_ERR_INVALID;
  }
  while (!f->head && !f->ended) {
    const GHCLI_Result parked = wait(f);
    if (parked != GHCLI_OK) {
      return parked;
    }
  }
  if (!f->head) {
    return ended_with(f);
  }
  *out_status = f->status;
  if (out_fields != NULL) {
    *out_fields = f->fields;
  }
  return GHCLI_OK;
}

GHCLI_Result ghcli_fiber_request_read(
    GHCLI_FiberRequest * f, void * buffer, size_t size, size_t * out_len) {
  if (f == NULL || buffer == NULL || size == 0 || out_len == NULL) {
    return GHCLI_ERR_INVALID;
  }
  *out_len = 0;
  while (f->len == 0 && !f->ended) {
    const GHCLI_Result parked = wait(f);
    if (parked != GHCLI_OK) {
      return parked;
    }
  }
  if (f->len == 0) {
    return f->end.result;
  }
  const size_t n = f->len < size ? f->len : size;
  memcpy(buffer, f->content + f->at, n);
  f->at += n;
  f->len -= n;
  *out_len = n;
  return ghcli_request_consume(f->request, n);
}

GHCLI_Result ghcli_fiber_request_finish(GHCLI_FiberRequest * f, GHCLI_End * out_end,
    const GHTTP_Headers ** out_trailers) {
  if (f == NULL || out_end == NULL) {
    return GHCLI_ERR_INVALID;
  }
  f->dropping = 1;
  if (f->len > 0) {
    const size_t unread = f->len;
    f->len = 0;
    (void)ghcli_request_consume(f->request, unread);
  }
  while (!f->ended) {
    const GHCLI_Result parked = wait(f);
    if (parked != GHCLI_OK) {
      return parked;
    }
  }
  *out_end = f->end;
  if (out_trailers != NULL) {
    *out_trailers = f->trailers;
  }
  return GHCLI_OK;
}

void ghcli_fiber_request_destroy(GHCLI_FiberRequest * f) {
  if (f != NULL) {
    ghcli_request_release(f->request);
  }
}

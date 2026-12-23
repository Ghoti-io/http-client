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
 * One request for the interoperability cases (interop.py), and what became of it in one
 * line of `name=value`, separated by tabs:
 *
 *     ask [--size N | --stream N] [--expect] [--sum] [--field NAME VALUE] METHOD URL
 *
 * `--size` sends N octets of a declared length and `--stream` as many without one; both
 * are the text the servers have as a file. `--sum` adds a trailer. The content that comes
 * back is reported by its length and its FNV-1a hash.
 */

#include <ghoti.io/http-client/http-client.h>

#include <ghoti.io/cutil/loop.h>

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct Ask {
  uint64_t size;
  uint64_t sent;
  int sum;
  int done;
  int status;
  int interim;
  int stopped;
  uint64_t bytes;
  uint64_t hash;
  char server[80];
  char read[80];
  GHCLI_End end;
} Ask;

// The octet at @p at of the endless text "0000000\n0000001\n...".
static char text_at(uint64_t at) {
  char line[24];
  (void)snprintf(line, sizeof line, "%07" PRIu64 "\n", at / 8 % 9999991u);
  return line[at % 8];
}

static void copy_field(
    const GHTTP_Headers * from, const char * name, char * to, size_t size) {
  const size_t at = ghttp_headers_find(from, name, 0);
  GHTTP_Field f;
  if (at != GHTTP_HEADERS_NPOS && ghttp_headers_at(from, at, &f) == GHTTP_OK) {
    (void)snprintf(to, size, "%s", f.value);
  }
}

static void on_interim(void * user, GHCLI_Request * r, const GHCLI_Head * head) {
  (void)r;
  Ask * a = user;
  a->interim = a->interim * 1000 + head->status;
}

static void on_head(void * user, GHCLI_Request * r, const GHCLI_Head * head) {
  (void)r;
  Ask * a = user;
  a->status = head->status;
  a->stopped = head->content_stopped;
  copy_field(head->fields, "server", a->server, sizeof a->server);
}

static void on_content(
    void * user, GHCLI_Request * r, const uint8_t * data, size_t len) {
  Ask * a = user;
  a->bytes += len;
  for (size_t i = 0; i < len; i++) {
    a->hash = (a->hash ^ data[i]) * UINT64_C(0x100000001b3);
  }
  (void)ghcli_request_consume(r, len);
}

static void on_trailers(void * user, GHCLI_Request * r, const GHTTP_Headers * t) {
  (void)r;
  Ask * a = user;
  copy_field(t, "x-read", a->read, sizeof a->read);
}

static void on_room(void * user, GHCLI_Request * r) {
  Ask * a = user;
  for (;;) {
    char part[4096];
    size_t n = 0;
    while (n < sizeof part && a->sent + n < a->size) {
      part[n] = text_at(a->sent + n);
      n++;
    }
    const int last = a->sent + n == a->size;
    size_t taken = 0;
    if (ghcli_request_send(r, part, n, last && !a->sum, &taken) != GHCLI_OK) {
      return;
    }
    a->sent += taken;
    if (taken < n) {
      return;
    }
    if (last) {
      const GHCLI_Field sum = {"X-Sum", 5, "whole", 5, 0};
      if (a->sum) {
        (void)ghcli_request_send_trailers(r, &sum, 1);
      }
      return;
    }
  }
}

static void on_end(void * user, GHCLI_Request * r, const GHCLI_End * end) {
  (void)r;
  Ask * a = user;
  a->end = *end;
  a->done = 1;
}

int main(int argc, char ** argv) {
  Ask a;
  memset(&a, 0, sizeof a);
  a.hash = UINT64_C(0xcbf29ce484222325);
  GHCLI_RequestOptions o;
  memset(&o, 0, sizeof o);
  GHCLI_Field field = {NULL, 0, NULL, 0, 0};
  int i = 1;
  for (; i < argc && strncmp(argv[i], "--", 2) == 0; i++) {
    if (strcmp(argv[i], "--expect") == 0) {
      o.expect_continue = 1;
    } else if (strcmp(argv[i], "--sum") == 0) {
      a.sum = 1;
    } else if (strcmp(argv[i], "--field") == 0 && i + 2 < argc) {
      field = (GHCLI_Field){
          argv[i + 1], strlen(argv[i + 1]), argv[i + 2], strlen(argv[i + 2]), 0};
      o.fields = &field;
      o.field_count = 1;
      i += 2;
    } else if ((strcmp(argv[i], "--size") == 0 || strcmp(argv[i], "--stream") == 0) &&
        i + 1 < argc) {
      o.content_kind = strcmp(argv[i], "--size") == 0 ? GHCLI_CONTENT_LENGTH
                                                     : GHCLI_CONTENT_STREAMED;
      a.size = o.content_length = strtoull(argv[++i], NULL, 10);
    } else {
      break;
    }
  }
  if (argc - i != 2) {
    fprintf(stderr, "usage: ask [options] METHOD URL\n");
    return 2;
  }
  GHCLI_Url * url = NULL;
  GHCLI_ClientConfig config;
  ghcli_client_config_default(&config);
  // The kernel's clock for a dead peer is minutes; a case that hangs is a failure.
  config.timeouts.request_ms = 20000;
  GHCLI_Client * client = NULL;
  GCU_Loop * loop = NULL;
  GHCLI_Request * request = NULL;
  o.method = argv[i];
  o.user = &a;
  o.handler = (GHCLI_RequestHandler){
      on_interim, on_head, on_content, on_trailers, on_room, on_end};
  GHCLI_Result r =
      ghcli_url_parse(argv[i + 1], strlen(argv[i + 1]), NULL, &url);
  o.url = url;
  if (r != GHCLI_OK || gcu_loop_create(&loop, NULL) != GCU_LOOP_OK ||
      (r = ghcli_client_create(&config, &client)) != GHCLI_OK ||
      (r = ghcli_request_create(client, &o, &request)) != GHCLI_OK ||
      (r = ghcli_request_start(request, loop)) != GHCLI_OK) {
    fprintf(stderr, "ask: %s\n", ghcli_result_string(r));
    return 2; // What was made goes with the process.
  }
  while (!a.done) {
    (void)gcu_loop_run_once(loop, 1000);
  }
  ghcli_request_release(request);
  while (ghcli_client_destroy(client) != GHCLI_OK) {
    (void)gcu_loop_run_once(loop, 10);
  }
  (void)gcu_loop_destroy(loop);
  ghcli_url_free(url);
  printf("status=%d\tcause=%s\tphase=%s\tprocessed=%d\tbytes=%" PRIu64
         "\thash=%016" PRIx64 "\tinterim=%d\tstopped=%d\tread=%s\tserver=%s\n",
      a.status, ghcli_cause_string(a.end.cause), ghcli_phase_string(a.end.phase),
      (int)a.end.processed, a.bytes, a.hash, a.interim, a.stopped, a.read, a.server);
  return 0;
}

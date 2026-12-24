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
 * Fetch a URL as part of a trace, and write what happened to standard error:
 *
 *     report https://example.com/ 00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01
 *
 * The second argument is a `traceparent` of W3C Trace Context. A real program makes a span
 * for each attempt and names it there; this one sends what it was given. The URL is not
 * written out: it may hold what is private. Public addresses only, as in get.c.
 */

#include <ghoti.io/http-client/http-client.h>

#include <ghoti.io/cutil/loop.h>

#include <stdio.h>
#include <string.h>

typedef struct Run {
  const char * parent;
  int done;
  int failed;
} Run;

static void on_sending(
    void * user, GHCLI_Request * request, uint32_t number, GHCLI_Trace * trace) {
  (void)request;
  (void)number;
  trace->parent = ((const Run *)user)->parent;
}

static void on_attempt(
    void * user, GHCLI_Request * request, const GHCLI_Attempt * a) {
  (void)user;
  (void)request;
  fprintf(stderr,
      "attempt %u: status %d, %s; connected in %llu ms, TLS %llu ms, first byte at %llu\n",
      (unsigned)a->number, a->status, ghcli_cause_string(a->cause),
      (unsigned long long)a->timing.dial_ms, (unsigned long long)a->timing.tls_ms,
      (unsigned long long)a->timing.first_byte_ms);
}

static void on_content(
    void * user, GHCLI_Request * request, const uint8_t * data, size_t len) {
  (void)user;
  (void)data;
  (void)ghcli_request_consume(request, len);
}

static void on_end(void * user, GHCLI_Request * request, const GHCLI_End * end) {
  (void)request;
  Run * run = user;
  run->done = 1;
  run->failed = end->result != GHCLI_OK;
  fprintf(stderr, "%s after %llu ms: %llu octets came, %llu given\n",
      ghcli_cause_string(end->cause), (unsigned long long)end->timing.total_ms,
      (unsigned long long)end->content_received, (unsigned long long)end->content_told);
}

int main(int argc, char ** argv) {
  if (argc != 3) {
    fprintf(stderr, "usage: report URL TRACEPARENT\n");
    return 2;
  }
  GHCLI_Url * url = NULL;
  if (ghcli_url_parse(argv[1], strlen(argv[1]), NULL, &url) != GHCLI_OK) {
    fprintf(stderr, "report: that is no URL\n");
    return 2;
  }
  GHCLI_ClientConfig config;
  ghcli_client_config_default(&config);
  static const GNIO_AddressRule public_only = {0};
  config.address_rule = &public_only;
  GHCLI_Client * client = NULL;
  GHCLI_Request * request = NULL;
  GCU_Loop * loop = NULL;
  Run run = {argv[2], 0, 1};
  GHCLI_RequestOptions o;
  memset(&o, 0, sizeof o);
  o.url = url;
  o.user = &run;
  o.handler.on_sending = on_sending;
  o.handler.on_attempt = on_attempt;
  o.handler.on_content = on_content;
  o.handler.on_end = on_end;
  if (gcu_loop_create(&loop, NULL) == GCU_LOOP_OK &&
      ghcli_client_create(&config, &client, NULL) == GHCLI_OK &&
      ghcli_request_create(client, &o, &request) == GHCLI_OK &&
      ghcli_request_start(request, loop) == GHCLI_OK) {
    while (!run.done) {
      (void)gcu_loop_run_once(loop, 1000);
    }
    GHCLI_ClientStats stats;
    if (ghcli_client_stats(client, &stats) == GHCLI_OK) {
      fprintf(stderr, "client: %llu requests, %llu connections opened\n",
          (unsigned long long)stats.requests,
          (unsigned long long)stats.connections_opened);
    }
  } else {
    fprintf(stderr, "report: could not start\n");
  }
  ghcli_request_release(request);
  if (client != NULL) {
    // Nothing more is taken on, and what is open is closed.
    (void)ghcli_client_drain(client, 1000, NULL, NULL);
    while (ghcli_client_destroy(client) != GHCLI_OK) {
      (void)gcu_loop_run_once(loop, 10);
    }
  }
  if (loop != NULL) {
    (void)gcu_loop_destroy(loop);
  }
  ghcli_url_free(url);
  return run.failed;
}

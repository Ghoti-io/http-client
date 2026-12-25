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
 */

/*
 * Figures for `make bench` (tools/bench/bench.py). Nothing here has a limit that fails.
 *
 *   bench rate|memory|stream [--http2] [--fresh] [--ca FILE] URL [COUNT [AT_ONCE]]
 *
 * rate:   COUNT requests, AT_ONCE at a time, on kept connections or (--fresh) a new client
 *         for each, and requests a second.
 * memory: what the process's heap grows by for each of AT_ONCE running requests, and for
 *         each connection left idle after them.
 * stream: one response, and octets a second.
 */

#include <ghoti.io/http-client/http-client.h>

#include <ghoti.io/certificate/certificate.h>
#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/net/clock.h>

#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MOST 256

typedef struct One {
  int done;
  int ok;
  uint64_t bytes;
} One;

static int heads;

static void on_head(void * user, GHCLI_Request * r, const GHCLI_Head * head) {
  (void)r;
  ((One *)user)->ok = head->status == 200;
  heads++;
}

static void on_content(void * user, GHCLI_Request * r, const uint8_t * data, size_t len) {
  (void)data;
  ((One *)user)->bytes += len;
  // What is not given back counts against the stream's buffer, and at that the server waits.
  (void)ghcli_request_consume(r, len);
}

static void on_end(void * user, GHCLI_Request * r, const GHCLI_End * end) {
  (void)r;
  One * o = user;
  if (end->cause != GHCLI_CAUSE_NONE) {
    fprintf(stderr, "bench: %s\n", ghcli_cause_string(end->cause));
    o->ok = 0;
  }
  o->done = 1;
}

static uint64_t now_ms(void) {
  return gnio_clock_monotonic_ms(gnio_clock_system());
}

static size_t heap(void) {
  const struct mallinfo2 m = mallinfo2();
  return m.uordblks + m.hblkhd;
}

static void fail(const char * what) {
  fprintf(stderr, "bench: %s\n", what);
  exit(1);
}

static GCERT_TrustStore * trust(const char * path) {
  static unsigned char der[65536];
  FILE * f = fopen(path, "rb");
  if (f == NULL) {
    fail("cannot read the certificate");
  }
  const size_t n = fread(der, 1, sizeof der, f);
  (void)fclose(f);
  if (n == sizeof der) {
    fail("the certificate file is too large");
  }
  GCERT_TrustStore * roots = NULL;
  if (gcert_trust_new(NULL, NULL, &roots) != GCERT_OK ||
      gcert_trust_add_der(roots, der, n) != GCERT_OK) {
    fail("cannot use the certificate");
  }
  return roots;
}

int main(int argc, char ** argv) {
  if (argc < 3) {
    fail("usage: bench rate|memory|stream [--http2] [--fresh] [--ca FILE] URL [COUNT [AT_ONCE]]");
  }
  const char * const what = argv[1];
  int http2 = 0;
  int fresh = 0;
  const char * ca = NULL;
  int i = 2;
  for (; i < argc && strncmp(argv[i], "--", 2) == 0; i++) {
    if (strcmp(argv[i], "--http2") == 0) {
      http2 = 1;
    } else if (strcmp(argv[i], "--fresh") == 0) {
      fresh = 1;
    } else if (strcmp(argv[i], "--ca") == 0 && i + 1 < argc) {
      ca = argv[++i];
    } else {
      fail("unknown option");
    }
  }
  const char * const where = i < argc ? argv[i] : "";
  const int count = i + 1 < argc ? atoi(argv[i + 1]) : 1;
  const int at_once = i + 2 < argc ? atoi(argv[i + 2]) : 1;
  if (count < 1 || at_once < 1 || at_once > MOST) {
    fail("bad numbers");
  }
  GHCLI_Url * url = NULL;
  if (ghcli_url_parse(where, strlen(where), NULL, &url) != GHCLI_OK) {
    fail("bad URL");
  }
  GHCLI_ClientConfig config;
  ghcli_client_config_default(&config);
  config.tls.trust = GHCLI_TLS_NONE;
  if (ca != NULL) {
    config.tls.trust = GHCLI_TLS_TRUST_GIVEN;
    config.tls.trust_store = trust(ca);
  }
  config.limits.max_connections = config.limits.max_connections_per_key = MOST;
  config.limits.max_content_bytes = 1ull << 30;
  GCU_Loop * loop = NULL;
  GHCLI_Client * client = NULL;
  const char * problem = NULL;
  if (gcu_loop_create(&loop, NULL) != GCU_LOOP_OK ||
      ghcli_client_create(&config, &client, &problem) != GHCLI_OK) {
    fail("no client");
  }
  static One all[MOST];
  static GHCLI_Request * requests[MOST];
  GHCLI_RequestOptions o;
  memset(&o, 0, sizeof o);
  o.url = url;
  o.protocol = http2 ? GHCLI_PROTOCOL_HTTP2 : GHCLI_PROTOCOL_HTTP1;
  o.handler = (GHCLI_RequestHandler){.on_head = on_head, .on_content = on_content, .on_end = on_end};

  // One first, so that what is made once is not counted.
  int sent = 0;
  int finished = 0;
  uint64_t bytes = 0;
  uint64_t from = 0;
  size_t running = 0;
  size_t before = 0;
  const int memory = strcmp(what, "memory") == 0;
  for (int warm = 1; warm >= 0; warm--) {
    const int total = warm ? 1 : memory ? at_once : count;
    sent = finished = heads = 0;
    bytes = 0;
    before = heap();
    from = now_ms();
    int busy = 0;
    for (int k = 0; k < MOST; k++) {
      requests[k] = NULL;
    }
    while (finished < total) {
      if (fresh && !warm) {
        break;
      }
      for (int k = 0; k < (warm ? 1 : at_once); k++) {
        if (requests[k] != NULL && all[k].done) {
          if (!all[k].ok) {
            fail("a request failed");
          }
          bytes += all[k].bytes;
          ghcli_request_release(requests[k]);
          requests[k] = NULL;
          finished++;
          busy--;
        }
        if (requests[k] == NULL && sent < total) {
          all[k] = (One){0};
          o.user = &all[k];
          if (ghcli_request_create(client, &o, &requests[k]) != GHCLI_OK ||
              ghcli_request_start(requests[k], loop) != GHCLI_OK) {
            fail("a request did not start");
          }
          sent++;
          busy++;
        }
      }
      if (!warm && memory && running == 0 && sent == total && heads == 0) {
        running = heap(); // all started, none answered
      }
      if (busy > 0) {
        (void)gcu_loop_run_once(loop, 100);
      }
    }
  }
  // A new connection is a new client's first: nothing kept, no session to resume.
  for (int done = 0; fresh && done < count; done += at_once) {
    static GHCLI_Client * one[MOST];
    const int n = count - done < at_once ? count - done : at_once;
    for (int k = 0; k < n; k++) {
      all[k] = (One){0};
      o.user = &all[k];
      if (ghcli_client_create(&config, &one[k], &problem) != GHCLI_OK ||
          ghcli_request_create(one[k], &o, &requests[k]) != GHCLI_OK ||
          ghcli_request_start(requests[k], loop) != GHCLI_OK) {
        fail("a request did not start");
      }
    }
    for (int k = 0; k < n; k++) {
      while (!all[k].done) {
        (void)gcu_loop_run_once(loop, 100);
      }
      if (!all[k].ok) {
        fail("a request failed");
      }
      ghcli_request_release(requests[k]);
    }
    for (int k = 0; k < n; k++) {
      while (ghcli_client_destroy(one[k]) != GHCLI_OK) {
        (void)gcu_loop_run_once(loop, 0);
      }
    }
  }
  const uint64_t took = now_ms() - from;
  if (memory) {
    const size_t idle = heap();
    // The one of the warm-up is taken again.
    printf("running=%zu idle=%zu\n", running > before ? (running - before) / (size_t)at_once : 0,
        idle > before && at_once > 1 ? (idle - before) / (size_t)(at_once - 1) : 0);
  } else if (strcmp(what, "stream") == 0) {
    printf("octets=%llu ms=%llu\n", (unsigned long long)bytes, (unsigned long long)took);
  } else {
    printf("requests=%d ms=%llu a_second=%.0f\n", count, (unsigned long long)took,
        took != 0 ? 1000.0 * count / (double)took : 0.0);
  }
  while (ghcli_client_destroy(client) != GHCLI_OK) {
    (void)gcu_loop_run_once(loop, 10);
  }
  (void)gcu_loop_destroy(loop);
  ghcli_url_free(url);
  return 0;
}

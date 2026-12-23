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
 * Fetch a URL and write its content to standard output:
 *
 *     get https://example.com/
 *
 * It takes public addresses only, as a program does that is given URLs by others;
 * `--anywhere` lifts that, for a server on this machine.
 */

#include <ghoti.io/http-client/http-client.h>

#include <ghoti.io/cutil/loop.h>

#include <stdio.h>
#include <string.h>

#define MAX_BYTES ((size_t)16 << 20)

typedef struct Outcome {
  int done;
  int failed;
} Outcome;

static void on_done(void * user, const GHCLI_Fetched * got) {
  Outcome * o = user;
  o->done = 1;
  if (got->end.result != GHCLI_OK) {
    fprintf(stderr, "get: %s while %s", ghcli_cause_string(got->end.cause),
        ghcli_phase_string(got->end.phase));
    if (got->end.setting != NULL) {
      fprintf(stderr, " (%s)", got->end.setting);
    }
    fputc('\n', stderr);
    o->failed = 1;
    return;
  }
  fprintf(stderr, "get: status %d, %zu bytes\n", got->status, got->content_len);
  if (fwrite(got->content, 1, got->content_len, stdout) != got->content_len ||
      fflush(stdout) != 0) {
    o->failed = 1;
  }
}

int main(int argc, char ** argv) {
  const int anywhere = argc == 3 && strcmp(argv[1], "--anywhere") == 0;
  if (argc != 2 && !anywhere) {
    fprintf(stderr, "usage: get [--anywhere] URL\n");
    return 2;
  }
  const char * text = argv[argc - 1];
  GHCLI_Url * url = NULL;
  GHCLI_Result r = ghcli_url_parse(text, strlen(text), NULL, &url);
  if (r != GHCLI_OK) {
    fprintf(stderr, "get: %s: %s\n", text, ghcli_result_string(r));
    return 2;
  }
  GHCLI_ClientConfig config;
  ghcli_client_config_default(&config);
  static const GNIO_AddressRule public_only = {0};
  config.address_rule = anywhere ? NULL : &public_only;
  GHCLI_Client * client = NULL;
  const char * problem = NULL;
  GCU_Loop * loop = NULL;
  Outcome outcome = {0, 0};
  if (gcu_loop_create(&loop, NULL) != GCU_LOOP_OK ||
      (r = ghcli_client_create(&config, &client, &problem)) != GHCLI_OK) {
    fprintf(stderr, "get: could not start: %s\n",
        problem != NULL ? problem : ghcli_result_string(r));
    outcome.failed = 1;
  } else {
    GHCLI_RequestOptions request;
    memset(&request, 0, sizeof request);
    request.url = url;
    r = ghcli_fetch(client, loop, &request, MAX_BYTES, on_done, &outcome, NULL);
    if (r != GHCLI_OK) {
      fprintf(stderr, "get: %s\n", ghcli_result_string(r));
      outcome.failed = 1;
    }
    while (r == GHCLI_OK && !outcome.done) {
      (void)gcu_loop_run_once(loop, 1000);
    }
    // What the request left behind is put away by the loop.
    while (ghcli_client_destroy(client) != GHCLI_OK) {
      (void)gcu_loop_run_once(loop, 10);
    }
  }
  if (loop != NULL) {
    (void)gcu_loop_destroy(loop);
  }
  ghcli_url_free(url);
  return outcome.failed;
}

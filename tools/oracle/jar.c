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
 * A jar that is told what to do on standard input, for tools/oracle/cookies.mjs.
 *
 *     jar <public suffix list>
 *
 * A line is a letter and what it is about, in hexadecimal, `-` for nothing; the answer is a
 * line too:
 *
 * - `C`: drop every cookie;
 * - `S 0|1 <url> <field>`: take a `Set-Cookie`, 1 from a script: `1` when it was kept;
 * - `G 0|1 <url>`: what goes there, 1 to a script;
 * - `R <host>`: what is registered of a host, `-` for nothing.
 */

#include <ghoti.io/http-client/http-client.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LINE_MAX_BYTES (1u << 20)

static char line[LINE_MAX_BYTES];
static char out[LINE_MAX_BYTES];

static void stop(const char * why) {
  fprintf(stderr, "jar: %s\n", why);
  exit(2);
}

static int digit(char c) {
  return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

// Read what the next word says, in its place.
static char * word(char ** at, size_t * out_len) {
  char * from = *at;
  char * to = from;
  size_t n = 0;
  while (*to != '\0' && *to != ' ') {
    to++;
  }
  *at = *to == ' ' ? to + 1 : to;
  *to = '\0';
  if (strcmp(from, "-") != 0) {
    for (; from + 2 * n < to; n++) {
      const int high = digit(from[2 * n]);
      const int low = high < 0 ? -1 : digit(from[2 * n + 1]);
      if (low < 0) {
        stop("no hexadecimal");
      }
      from[n] = (char)(high * 16 + low);
    }
  }
  *out_len = n;
  return from;
}

static void say(const char * text, size_t len) {
  if (len == 0) {
    putchar('-');
  }
  for (size_t i = 0; i < len; i++) {
    printf("%02x", (unsigned)(unsigned char)text[i]);
  }
  putchar('\n');
}

static GHCLI_CookieFate drop(void * user, const GHCLI_Cookie * cookie) {
  (void)user;
  (void)cookie;
  return GHCLI_COOKIE_DROP;
}

static GHCLI_Suffixes * read_list(const char * path) {
  FILE * f = fopen(path, "rb");
  if (f == NULL) {
    stop("no list");
  }
  size_t len = 0, n = 0;
  char * all = malloc(LINE_MAX_BYTES);
  while (all != NULL && (n = fread(all + len, 1, LINE_MAX_BYTES - len, f)) > 0) {
    len += n;
  }
  fclose(f);
  GHCLI_Suffixes * list = NULL;
  size_t bad = 0;
  if (all == NULL || len == LINE_MAX_BYTES ||
      ghcli_suffixes_parse(all, len, NULL, &list, &bad) != GHCLI_OK) {
    fprintf(stderr, "line %zu\n", bad);
    stop("the list is refused");
  }
  free(all);
  return list;
}

int main(int argc, char ** argv) {
  if (argc != 2) {
    stop("usage: jar <public suffix list>");
  }
  GHCLI_CookieConfig config;
  ghcli_cookie_config_default(&config);
  config.suffixes = read_list(argv[1]);
  GHCLI_Cookies * jar = NULL;
  if (ghcli_cookies_create(&config, &jar) != GHCLI_OK) {
    stop("no jar");
  }
  setvbuf(stdout, NULL, _IOLBF, 0);
  while (fgets(line, sizeof line, stdin) != NULL) {
    line[strcspn(line, "\n")] = '\0';
    const char what = line[0];
    char * at = line + (line[0] != '\0' && line[1] == ' ' ? 2 : 1);
    if (what == 'C') {
      (void)ghcli_cookies_each(jar, drop, NULL);
      puts("1");
      continue;
    }
    size_t len = 0;
    if (what == 'R') {
      const char * host = word(&at, &len);
      const size_t from = ghcli_suffixes_registrable(config.suffixes, host, len);
      say(host + from, from == GHCLI_SUFFIXES_NONE ? 0 : len - from);
      continue;
    }
    if ((what != 'S' && what != 'G') || (at[0] != '0' && at[0] != '1') || at[1] != ' ') {
      stop("no such line");
    }
    const GHCLI_CookieUse use = {.script = at[0] == '1'};
    at += 2;
    const char * text = word(&at, &len);
    GHCLI_Url * url = NULL;
    if (ghcli_url_parse(text, len, NULL, &url) != GHCLI_OK) {
      stop("no URL");
    }
    if (what == 'S') {
      text = word(&at, &len);
      puts(ghcli_cookies_receive(jar, url, text, len, &use) == GHCLI_OK ? "1" : "0");
    } else {
      if (ghcli_cookies_write(jar, url, &use, out, sizeof out, &len) != GHCLI_OK) {
        stop("too much");
      }
      say(out, len);
    }
    ghcli_url_free(url);
  }
  ghcli_cookies_release(jar);
  ghcli_suffixes_release(config.suffixes);
  return 0;
}

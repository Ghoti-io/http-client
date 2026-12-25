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
 *     ask [--size N | --stream N] [--expect] [--sum] [--field NAME VALUE]
 *         [--ca FILE] [--cert FILE KEY] [--times N] [--at-once N] [--pause FROM TO]
 *         [--http1 | --http2] [--user NAME PASSWORD] [--old-digest] [--ahead]
 *         [--redirects N] [--as-sent] [--bytes TEXT] [--again]
 *         [--proxy KIND HOST PORT [--proxy-user NAME PASSWORD [--proxy-ahead]]]... METHOD URL
 *
 * `--size` sends N octets of a declared length and `--stream` as many without one; both
 * are the text the servers have as a file. `--sum` adds a trailer, announced in a field. The
 * content that comes back is reported by its length and its FNV-1a hash. `--ca` trusts one root, without which
 * nothing is trusted, and `--cert` is a certificate for the URL's origin, all in DER.
 * `--times` makes the request N times, one after another, and reports the last, how many
 * came to what the first did (`same`), how many went on a connection that was kept
 * (`reused`), and the most times one was sent (`attempts`). `--pause` waits between them, from
 * FROM to TO milliseconds, a millisecond longer each time and then from FROM again.
 * `--at-once` makes N each time, and the pause is between the times. `--http1` and `--http2`
 * take no other version. `--field` may be there several times. `--user` is who asks at the
 * URL's origin, `--old-digest` allows MD5, and `--ahead` sends Basic unasked. `--redirects`
 * follows no more than N, and `--as-sent` wants no coding. `text` is the content's
 * first line, when that is short. `--again` lets the content that was begun start
 * over. `--proxy` goes through one, KIND being http, https or socks5, and the next
 * through one after it; `--proxy-user` is who asks at the last, and `--proxy-ahead`
 * tells it unasked. A proxy inside TLS is trusted by `--ca` too. Of the proxies there
 * is how many (`proxies`), the one that failed (`failed`), why (`why`), the status
 * (`said`) or the reply (`socks`) it refused with, how it was told who asks
 * (`knows`), and the version of TLS with it (`ptls`).
 *
 * Two words in place of a method open a WebSocket, which `--compress` offers to compress.
 * SAY sends `--bytes`, or `--size` octets, as one message, and closes with 1000 when it has
 * as much back. ECHO sends back whatever comes until the server closes. What came is
 * reported as content is, with the number of messages (`messages`), the code of the end
 * (`code`), whether the server took the compression (`compressed`) and why its answer
 * was none (`refusal`). `--cases FROM TO` opens one for each number there, one after
 * another, with `@@` in the URL standing for it, and `opened` says how many were.
 */

#include <ghoti.io/http-client/http-client.h>

#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/net/clock.h>

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/** The most `--at-once` takes. */
#define AT_ONCE_MAX 100
#define FIELDS_MAX 8

typedef struct Ask {
  uint64_t size;
  uint64_t sent;
  int sum;
  int done;
  int status;
  unsigned version;
  int interim;
  int stopped;
  uint64_t bytes;
  uint64_t hash;
  char server[80];
  char read[80];
  char header[8]; ///< Its `Early` field, which nginx is told to send.
  int early;      ///< Attempts that sent any of the request early.
  char text[400];
  int decoded;
  GHCLI_End end;
  int echoes;           ///< Of a WebSocket: send back what comes.
  int messages;
  int compressed;
  int opened;
  unsigned code;
  const char * refusal;
  const char * said; ///< What SAY sends, or NULL for the text.
  char * back;       ///< The message that is on its way back,
  size_t back_len;   ///< its length,
  size_t back_sent;  ///< how much of it was taken,
  int back_binary;   ///< and its kind.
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
  a->version = head->major;
  a->stopped = head->content_stopped;
  a->decoded = head->decoded;
  copy_field(head->fields, "server", a->server, sizeof a->server);
  copy_field(head->fields, "early", a->header, sizeof a->header);
}

static void on_attempt(void * user, GHCLI_Request * r, const GHCLI_Attempt * attempt) {
  (void)r;
  ((Ask *)user)->early += attempt->early != 0;
}

static void on_content(
    void * user, GHCLI_Request * r, const uint8_t * data, size_t len) {
  Ask * a = user;
  for (size_t i = 0; i < len && a->bytes + i + 1 < sizeof a->text; i++) {
    a->text[a->bytes + i] = (char)data[i];
  }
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

static int on_rewind(void * user, GHCLI_Request * r) {
  (void)r;
  ((Ask *)user)->sent = 0;
  return 1;
}

static void on_end(void * user, GHCLI_Request * r, const GHCLI_End * end) {
  (void)r;
  Ask * a = user;
  a->end = *end;
  a->done = 1;
}

// ---- WebSockets ------------------------------------------------------------------------

/** The largest message of a case. */
#define MESSAGE_MAX ((uint64_t)32 * 1024 * 1024)

// Nothing more is read until it has all been taken.
static void ws_back(Ask * a, GHCLI_WebSocket * ws) {
  size_t taken = 0;
  if (ghcli_ws_send(ws, a->back_binary, a->back + a->back_sent,
          a->back_len - a->back_sent, 1, &taken) != GHCLI_OK) {
    ghcli_ws_resume(ws); // It is over, or the message was refused.
    return;
  }
  a->back_sent += taken;
  if (a->back_sent < a->back_len) {
    ghcli_ws_pause(ws);
    return;
  }
  free(a->back);
  a->back = NULL;
  ghcli_ws_resume(ws);
}

static void ws_say(Ask * a, GHCLI_WebSocket * ws) {
  while (a->sent < a->size) {
    char part[4096];
    size_t n = 0;
    while (n < sizeof part && a->sent + n < a->size) {
      part[n] = a->said != NULL ? a->said[a->sent + n] : text_at(a->sent + n);
      n++;
    }
    size_t taken = 0;
    if (ghcli_ws_send(ws, a->said == NULL, part, n, a->sent + n == a->size, &taken) !=
        GHCLI_OK) {
      return;
    }
    a->sent += taken;
    if (taken < n) {
      return;
    }
  }
}

static void ws_on_open(void * user, GHCLI_WebSocket * ws, const GHCLI_WsOpened * opened) {
  Ask * a = user;
  a->opened = 1;
  a->compressed = opened->compressed;
  a->version = opened->head->major;
  if (!a->echoes) {
    ws_say(a, ws);
  }
}

static void ws_on_room(void * user, GHCLI_WebSocket * ws) {
  Ask * a = user;
  if (a->back != NULL) {
    ws_back(a, ws);
  } else if (!a->echoes) {
    ws_say(a, ws);
  }
}

static void ws_on_message(
    void * user, GHCLI_WebSocket * ws, const GHCLI_WsMessage * message) {
  Ask * a = user;
  a->messages++;
  for (size_t i = 0; i < message->len; i++) {
    if (a->bytes + 1 < sizeof a->text) {
      a->text[a->bytes] = (char)message->data[i];
    }
    a->bytes++;
    a->hash = (a->hash ^ message->data[i]) * UINT64_C(0x100000001b3);
  }
  if (!a->echoes) {
    if (a->bytes >= a->size) {
      (void)ghcli_ws_close(ws, 1000, NULL, 0);
    }
    return;
  }
  a->back = malloc(message->len + 1);
  if (a->back == NULL) {
    (void)ghcli_ws_cancel(ws);
    return;
  }
  if (message->len > 0) {
    memcpy(a->back, message->data, message->len);
  }
  a->back_len = message->len;
  a->back_sent = 0;
  a->back_binary = message->binary;
  ws_back(a, ws);
}

static void ws_on_end(void * user, GHCLI_WebSocket * ws, const GHCLI_WsEnd * end) {
  (void)ws;
  Ask * a = user;
  a->end = *end->request;
  a->end.result = end->result;
  a->end.cause = end->cause;
  a->status = end->status;
  a->code = end->code;
  a->refusal = end->refusal;
  if (end->fields != NULL) {
    copy_field(end->fields, "server", a->server, sizeof a->server);
  }
  a->done = 1;
}

// The whole of a small file; the memory goes with the process. A file that fills
// the space may have been cut short, so it reads as no file.
static size_t slurp(const char * path, void ** out) {
  static unsigned char all[4][65536];
  static size_t used;
  FILE * f = used < 4 ? fopen(path, "rb") : NULL;
  if (f == NULL) {
    return 0;
  }
  *out = all[used];
  const size_t n = fread(all[used++], 1, sizeof all[0], f);
  (void)fclose(f);
  return n < sizeof all[0] ? n : 0;
}

// What of TLS the options said. Returns 0 for a file that is not what it should be.
static int set_tls(GHCLI_TlsSettings * tls, const GHCLI_Url * url, const char * ca,
    const char * cert, const char * key) {
  static GHCLI_TlsIdentity id;
  static const void * chain[1];
  static size_t len;
  void * der = NULL;
  tls->trust = GHCLI_TLS_NONE;
  if (ca == NULL) {
    return 1;
  }
  GCERT_TrustStore * roots = NULL;
  size_t n = slurp(ca, &der);
  if (gcert_trust_new(NULL, NULL, &roots) != GCERT_OK ||
      gcert_trust_add_der(roots, der, n) != GCERT_OK) {
    return 0;
  }
  tls->trust = GHCLI_TLS_TRUST_GIVEN;
  tls->trust_store = roots;
  if (cert != NULL) {
    GCERT_Key * private_key = NULL;
    n = slurp(key, &der);
    if (gcert_key_from_pkcs8(NULL, der, n, &private_key) != GCERT_OK) {
      return 0;
    }
    len = slurp(cert, &der);
    chain[0] = der;
    id = (GHCLI_TlsIdentity){url->host, url->port, chain, &len, 1, private_key};
    tls->identities = &id;
    tls->identity_count = 1;
  }
  return 1;
}

int main(int argc, char ** argv) {
  Ask a;
  memset(&a, 0, sizeof a);
  a.hash = UINT64_C(0xcbf29ce484222325);
  GHCLI_RequestOptions o;
  memset(&o, 0, sizeof o);
  GHCLI_Field fields[FIELDS_MAX];
  GHCLI_Credential who;
  memset(&who, 0, sizeof who);
  GHCLI_Proxy proxies[GHCLI_PROXIES_MAX];
  size_t proxy_count = 0;
  memset(proxies, 0, sizeof proxies);
  GHCLI_RedirectPolicy redirect;
  ghcli_redirect_policy_default(&redirect);
  o.redirect = &redirect;
  const char * ca = NULL;
  const char * cert = NULL;
  const char * key = NULL;
  int compress = 0;
  int times = 1;
  int again = 0;
  int case_from = 0;
  int case_to = 0;
  int at_once = 1;
  int from = 0;
  int to = 0;
  int i = 1;
  int afresh = 0; // a new connection for each request of --times
  for (; i < argc && strncmp(argv[i], "--", 2) == 0; i++) {
    if (strcmp(argv[i], "--expect") == 0) {
      o.expect_continue = 1;
    } else if (strcmp(argv[i], "--sum") == 0) {
      a.sum = 1;
    } else if (strcmp(argv[i], "--times") == 0 && i + 1 < argc) {
      times = atoi(argv[++i]);
    } else if (strcmp(argv[i], "--at-once") == 0 && i + 1 < argc) {
      at_once = atoi(argv[++i]);
    } else if (strcmp(argv[i], "--http1") == 0) {
      o.protocol = GHCLI_PROTOCOL_HTTP1;
    } else if (strcmp(argv[i], "--http2") == 0) {
      o.protocol = GHCLI_PROTOCOL_HTTP2;
    } else if (strcmp(argv[i], "--pause") == 0 && i + 2 < argc) {
      from = atoi(argv[++i]);
      to = atoi(argv[++i]);
    } else if (strcmp(argv[i], "--ca") == 0 && i + 1 < argc) {
      ca = argv[++i];
    } else if (strcmp(argv[i], "--cert") == 0 && i + 2 < argc) {
      cert = argv[++i];
      key = argv[++i];
    } else if (strcmp(argv[i], "--field") == 0 && i + 2 < argc &&
        o.field_count < FIELDS_MAX) {
      fields[o.field_count++] = (GHCLI_Field){
          argv[i + 1], strlen(argv[i + 1]), argv[i + 2], strlen(argv[i + 2]), 0};
      o.fields = fields;
      i += 2;
    } else if (strcmp(argv[i], "--user") == 0 && i + 2 < argc) {
      who.username = argv[++i];
      who.password = argv[++i];
    } else if (strcmp(argv[i], "--old-digest") == 0) {
      who.allow_old_digest = 1;
    } else if (strcmp(argv[i], "--ahead") == 0) {
      who.ahead = 1;
    } else if (strcmp(argv[i], "--proxy") == 0 && i + 3 < argc &&
        proxy_count < GHCLI_PROXIES_MAX) {
      GHCLI_Proxy * p = &proxies[proxy_count++];
      p->kind = strcmp(argv[i + 1], "socks5") == 0 ? GHCLI_PROXY_SOCKS5
          : strcmp(argv[i + 1], "https") == 0      ? GHCLI_PROXY_HTTPS
                                                   : GHCLI_PROXY_HTTP;
      p->host = argv[i + 2];
      p->port = (uint16_t)atoi(argv[i + 3]);
      i += 3;
    } else if (strcmp(argv[i], "--proxy-user") == 0 && i + 2 < argc && proxy_count > 0) {
      GHCLI_Proxy * p = &proxies[proxy_count - 1];
      p->username = argv[++i];
      p->password = argv[++i];
      p->allow_old_digest = p->kind != GHCLI_PROXY_SOCKS5;
    } else if (strcmp(argv[i], "--proxy-ahead") == 0 && proxy_count > 0) {
      proxies[proxy_count - 1].ahead = 1;
    } else if (strcmp(argv[i], "--compress") == 0) {
      compress = 1;
    } else if (strcmp(argv[i], "--cases") == 0 && i + 2 < argc) {
      case_from = atoi(argv[++i]);
      case_to = atoi(argv[++i]);
    } else if (strcmp(argv[i], "--early") == 0) {
      o.early_data = GHCLI_EARLY_ANONYMOUS;
    } else if (strcmp(argv[i], "--fresh") == 0) {
      afresh = 1;
    } else if (strcmp(argv[i], "--again") == 0) {
      again = 1;
    } else if (strcmp(argv[i], "--redirects") == 0 && i + 1 < argc) {
      redirect.count = (uint32_t)atoi(argv[++i]);
    } else if (strcmp(argv[i], "--bytes") == 0 && i + 1 < argc) {
      o.content_kind = GHCLI_CONTENT_BYTES;
      o.content = argv[++i];
      o.content_length = strlen(argv[i]);
      a.said = argv[i];
    } else if (strcmp(argv[i], "--as-sent") == 0) {
      o.as_sent = 1;
    } else if ((strcmp(argv[i], "--size") == 0 || strcmp(argv[i], "--stream") == 0) &&
        i + 1 < argc) {
      o.content_kind = strcmp(argv[i], "--size") == 0 ? GHCLI_CONTENT_LENGTH
                                                     : GHCLI_CONTENT_STREAMED;
      a.size = o.content_length = strtoull(argv[++i], NULL, 10);
    } else {
      break;
    }
  }
  const int say = i < argc && strcmp(argv[i], "SAY") == 0;
  a.echoes = i < argc && strcmp(argv[i], "ECHO") == 0;
  if (a.said != NULL && say) {
    a.size = o.content_length;
  }
  if (case_from != 0) {
    times = case_to - case_from + 1;
  }
  if (argc - i != 2 || times < 1 || at_once < 1 || at_once > AT_ONCE_MAX || from < 0 || to < from) {
    fprintf(stderr, "usage: ask [options] METHOD URL\n");
    return 2;
  }
  if (a.sum && o.field_count == 0) {
    // Go hands a handler only the trailers that were announced (RFC 9110 section 6.6.2).
    fields[0] = (GHCLI_Field){"Trailer", 7, "X-Sum", 5, 0};
    o.fields = fields;
    o.field_count = 1;
  }
  GHCLI_Url * url = NULL;
  GHCLI_ClientConfig config;
  ghcli_client_config_default(&config);
  if (afresh) {
    config.timeouts.connection_life_ms = config.timeouts.pool_idle_ms = 200;
  }
  // The kernel's clock for a dead peer is minutes; a case that hangs is a failure.
  config.timeouts.request_ms = 20000;
  GHCLI_Client * client = NULL;
  GCU_Loop * loop = NULL;
  GHCLI_ProxyChain * chain = NULL;
  o.method = argv[i];
  o.handler = (GHCLI_RequestHandler){.on_interim = on_interim,
      .on_attempt = on_attempt,
      .on_head = on_head,
      .on_content = on_content,
      .on_trailers = on_trailers,
      .on_room = on_room,
      .on_rewind = again ? on_rewind : NULL,
      .on_end = on_end};
  GHCLI_Result r = (say || a.echoes ? ghcli_ws_url_parse : ghcli_url_parse)(
      argv[i + 1], strlen(argv[i + 1]), NULL, &url);
  o.url = url;
  const char * problem = NULL;
  who.origin = url;
  if (r != GHCLI_OK ||
      (who.username != NULL &&
          (ghcli_credentials_create(NULL, &config.credentials) != GHCLI_OK ||
              ghcli_credentials_add(config.credentials, &who) != GHCLI_OK)) ||
      !set_tls(&config.tls, url, ca, cert, key) ||
      (proxy_count > 0 &&
          ghcli_proxy_chain_create(NULL, proxies, proxy_count, &chain) != GHCLI_OK) ||
      (config.proxy = chain, 0) ||
      gcu_loop_create(&loop, NULL) != GCU_LOOP_OK ||
      (r = ghcli_client_create(&config, &client, &problem)) != GHCLI_OK) {
    fprintf(stderr, "ask: %s\n", problem != NULL ? problem : ghcli_result_string(r));
    return 2; // What was made goes with the process.
  }
  static Ask all[AT_ONCE_MAX];
  static GHCLI_Request * requests[AT_ONCE_MAX];
  static GHCLI_WebSocket * sockets[AT_ONCE_MAX];
  GHCLI_WsOptions ws;
  ghcli_ws_options_default(&ws);
  ws.url = url;
  ws.fields = o.fields;
  ws.field_count = o.field_count;
  ws.compress = compress;
  ws.compress_min_bytes = 0;
  ws.max_message_bytes = ws.max_frame_bytes = MESSAGE_MAX;
  ws.max_fragments = 1 << 20;
  ws.protocol = o.protocol;
  ws.handler = (GHCLI_WsHandler){.on_open = ws_on_open,
      .on_message = ws_on_message,
      .on_room = ws_on_room,
      .on_end = ws_on_end};
  int opened = 0;
  const Ask fresh = a;
  Ask first = a;
  int same = 0;
  int reused = 0;
  int attempts = 0;
  for (int n = 0; n < times; n++) {
    const uint64_t until = n == 0 ?
        0 :
        gnio_clock_monotonic_ms(gnio_clock_system()) +
            (uint64_t)(afresh ? 300 : from + (n - 1) % (to - from + 1));
    for (uint64_t now; (now = gnio_clock_monotonic_ms(gnio_clock_system())) < until;) {
      (void)gcu_loop_run_once(loop, (int)(until - now));
    }
    for (int k = 0; k < at_once; k++) {
      all[k] = fresh;
      if (say || a.echoes) {
        GHCLI_Url * one = NULL;
        ws.user = &all[k];
        if (case_from != 0) {
          char to[600];
          const char * const at = strstr(argv[i + 1], "@@");
          const int len = at == NULL ? -1 : snprintf(to, sizeof to, "%.*s%d%s",
              (int)(at - argv[i + 1]), argv[i + 1], case_from + n, at + 2);
          if (len < 0 || (size_t)len >= sizeof to ||
              ghcli_ws_url_parse(to, (size_t)len, NULL, &one) != GHCLI_OK) {
            fprintf(stderr, "ask: a URL for --cases has @@\n");
            return 2;
          }
          ws.url = one;
        }
        r = ghcli_ws_open(client, loop, &ws, &sockets[k]);
        ghcli_url_free(one);
        if (r != GHCLI_OK) {
          fprintf(stderr, "ask: %s\n", ghcli_result_string(r));
          return 2;
        }
        continue;
      }
      o.user = &all[k];
      if ((r = ghcli_request_create(client, &o, &requests[k])) != GHCLI_OK ||
          (r = ghcli_request_start(requests[k], loop)) != GHCLI_OK) {
        fprintf(stderr, "ask: %s\n", ghcli_result_string(r));
        return 2;
      }
    }
    for (int k = 0; k < at_once; k++) {
      while (!all[k].done) {
        (void)gcu_loop_run_once(loop, 1000);
      }
      ghcli_request_release(requests[k]);
      ghcli_ws_release(sockets[k]);
      requests[k] = NULL;
      sockets[k] = NULL;
      a = all[k];
      free(a.back);
      a.back = NULL;
      opened += a.opened;
      if (n == 0 && k == 0) {
        first = a;
      }
      same += a.status == first.status && a.version == first.version &&
          a.end.cause == first.end.cause && a.bytes == first.bytes &&
          a.hash == first.hash;
      reused += a.end.reused != 0;
      if ((int)a.end.attempts > attempts) {
        attempts = (int)a.end.attempts;
      }
    }
  }
  while (ghcli_client_destroy(client) != GHCLI_OK) {
    (void)gcu_loop_run_once(loop, 10);
  }
  (void)gcu_loop_destroy(loop);
  ghcli_url_free(url);
  ghcli_credentials_release(config.credentials);
  ghcli_proxy_chain_release(chain);
  a.text[strcspn(a.text, "\n\t")] = '\0';
  printf("status=%d\tversion=%u\tcause=%s\tphase=%s\tprocessed=%d\tbytes=%" PRIu64
         "\thash=%016" PRIx64 "\tinterim=%d\tstopped=%d\tread=%s\tserver=%s"
         "\ttls=%04x\tresumed=%d\tshown=%d\tfailure=%d\talert=%u"
         "\tsame=%d\treused=%d\tattempts=%d\tauth=%s"
         "\tproxies=%zu\tfailed=%zu\twhy=%s\tsaid=%d\tsocks=%d\tknows=%s\tptls=%04x"
         "\tmessages=%d\tcode=%u\tcompressed=%d\topened=%d\trefusal=%s"
         "\tredirects=%u\tdecoded=%d\tearly=%d\theader=%s\ttext=%s\n",
      a.status, a.version, ghcli_cause_string(a.end.cause), ghcli_phase_string(a.end.phase),
      (int)a.end.processed, a.bytes, a.hash, a.interim, a.stopped, a.read, a.server,
      (unsigned)a.end.tls.version, a.end.tls.resumed,
      a.end.tls.client_auth == GTLS_CLIENT_AUTH_AUTHENTICATED,
      (int)a.end.tls.failure, a.end.tls.alert_received, same, reused, attempts,
      ghcli_auth_scheme_string(a.end.auth), a.end.proxy.count, a.end.proxy.failed,
      ghcli_cause_string(a.end.proxy.cause), a.end.proxy.status, a.end.proxy.socks_reply,
      ghcli_auth_scheme_string(a.end.proxy.auth), (unsigned)a.end.proxy.tls.version,
      a.messages, a.code, a.compressed, opened, a.refusal != NULL ? a.refusal : "",
      (unsigned)a.end.redirects, a.decoded, a.early, a.header, a.text);
  return 0;
}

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
 * The list of public suffixes, by the algorithm of https://publicsuffix.org/list/.
 *
 * The rules are a tree of labels, the last label of a name first. What hangs below a label
 * is found by hash. A name is looked for once by its own labels and once by each `*` that
 * is on the way, so no more of the tree is seen than there are rules that match.
 */

#include <ghoti.io/http-client/macros.h>

#include "state.h"

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/cutil/atomic.h>
#include <ghoti.io/unicode/idna.h>

#include <stdint.h>
#include <string.h>

#define LABEL_MAX 63u
#define NAME_MAX 253u

enum { RULE = 1, EXCEPTION = 2 };

typedef struct Node {
  uint32_t parent;
  uint32_t next;  // in its bucket; 0 for none, since the root is in no bucket
  uint32_t label; // where it is in `text`
  uint8_t label_len;
  uint8_t flags;
} Node;

struct GHCLI_Suffixes {
  const GHCLI_Allocator * allocator;
  GCU_Atomic_Int refs;
  Node * nodes; // the first is the root
  uint32_t node_count;
  uint32_t node_room;
  uint32_t * buckets; // as many as there is room for nodes, a power of two
  char * text;
  uint32_t text_len;
  uint32_t text_room;
};

static char lower(char c) {
  return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
}

// ---- The tree ---------------------------------------------------------------------------

static uint32_t hash(uint32_t parent, const char * label, size_t len) {
  uint32_t h = 2166136261u ^ parent;
  h *= 16777619u;
  for (size_t i = 0; i < len; i++) {
    h = (h ^ (uint8_t)lower(label[i])) * 16777619u;
  }
  return h ^ (h >> 15);
}

// The node of @p label below @p parent; 0 for none.
static uint32_t child(
    const GHCLI_Suffixes * s, uint32_t parent, const char * label, size_t len) {
  uint32_t at = s->buckets[hash(parent, label, len) & (s->node_room - 1)];
  for (; at != 0; at = s->nodes[at].next) {
    const Node * n = &s->nodes[at];
    if (n->parent == parent && n->label_len == len) {
      size_t i = 0;
      while (i < len && lower(label[i]) == s->text[n->label + i]) {
        i++;
      }
      if (i == len) {
        return at;
      }
    }
  }
  return 0;
}

static void hang(GHCLI_Suffixes * s, uint32_t at) {
  Node * n = &s->nodes[at];
  uint32_t * b =
      &s->buckets[hash(n->parent, s->text + n->label, n->label_len) & (s->node_room - 1)];
  n->next = *b;
  *b = at;
}

// Room for a node, and for @p len more of text.
static int make_room(GHCLI_Suffixes * s, size_t len) {
  if (s->text_room - s->text_len < len) {
    // It grows by at least 4096, which is more than a rule has.
    const uint32_t room = s->text_room < 4096 ? 8192 : s->text_room * 2;
    char * text =
        room > UINT32_MAX / 4 ? NULL : gcu_allocator_realloc(s->allocator, s->text, room);
    if (text == NULL) {
      return 0;
    }
    s->text = text;
    s->text_room = room;
  }
  if (s->node_count < s->node_room) {
    return 1;
  }
  const uint32_t room = s->node_room == 0 ? 256 : s->node_room * 2;
  if (room > UINT32_MAX / sizeof(Node) / 2) {
    return 0;
  }
  uint32_t * buckets = gcu_allocator_calloc(s->allocator, room, sizeof *buckets);
  Node * nodes = buckets == NULL
      ? NULL
      : gcu_allocator_realloc(s->allocator, s->nodes, room * sizeof *nodes);
  if (nodes == NULL) {
    gcu_allocator_free(s->allocator, buckets);
    return 0;
  }
  gcu_allocator_free(s->allocator, s->buckets);
  s->nodes = nodes;
  s->buckets = buckets;
  s->node_room = room;
  if (s->node_count == 0) {
    s->nodes[s->node_count++] = (Node){0};
  }
  for (uint32_t i = 1; i < s->node_count; i++) {
    hang(s, i);
  }
  return 1;
}

// ---- Reading ------------------------------------------------------------------------------

// A label as names in the DNS have it, or `*`. 0 when it is none.
static size_t read_label(const char * text, size_t len, char out[LABEL_MAX + 1]) {
  if (len == 1 && text[0] == '*') {
    out[0] = '*';
    return 1;
  }
  int ascii = 1;
  for (size_t i = 0; i < len; i++) {
    ascii = ascii && (uint8_t)text[i] < 0x80;
  }
  char converted[256];
  if (!ascii) {
    // Held to what the names of URLs are (url.c), below.
    if (guni_idna_to_ascii(text, len,
            GUNI_IDNA_ANY_HYPHENS | GUNI_IDNA_ANY_ASCII | GUNI_IDNA_ANY_LENGTH, NULL,
            converted, sizeof converted, &len) != GUNI_OK) {
      return 0;
    }
    text = converted;
  }
  if (len == 0 || len > LABEL_MAX) {
    return 0;
  }
  for (size_t i = 0; i < len; i++) {
    const char c = lower(text[i]);
    if (!(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-' && c != '_') {
      return 0;
    }
    out[i] = c;
  }
  return len;
}

static GHCLI_Result add_rule(GHCLI_Suffixes * s, const char * rule, size_t len) {
  const int exception = rule[0] == '!';
  rule += exception;
  len -= (size_t)exception;
  uint32_t node = 0;
  size_t labels = 0;
  size_t whole = 0;
  for (size_t end = len;;) {
    size_t from = end;
    while (from > 0 && rule[from - 1] != '.') {
      from--;
    }
    char label[LABEL_MAX + 1];
    const size_t n = read_label(rule + from, end - from, label);
    whole += n + 1;
    if (n == 0 || whole > NAME_MAX + 1) {
      return GHCLI_ERR_INVALID;
    }
    if (!make_room(s, n)) {
      return GHCLI_ERR_OOM;
    }
    uint32_t next = child(s, node, label, n);
    if (next == 0) {
      next = s->node_count++;
      s->nodes[next] =
          (Node){.parent = node, .label = s->text_len, .label_len = (uint8_t)n};
      memcpy(s->text + s->text_len, label, n);
      s->text_len += (uint32_t)n;
      hang(s, next);
    }
    node = next;
    labels++;
    if (from == 0) {
      break;
    }
    end = from - 1;
  }
  if (exception && labels < 2) {
    return GHCLI_ERR_INVALID; // It would leave no suffix.
  }
  s->nodes[node].flags |= exception ? EXCEPTION : RULE;
  return GHCLI_OK;
}

static int is_space(char c) {
  return c == ' ' || c == '\t' || c == '\r';
}

GHCLI_Result ghcli_suffixes_parse(const char * text, size_t len,
    const GHCLI_Allocator * allocator, GHCLI_Suffixes ** out_list, size_t * out_line) {
  if (out_line != NULL) {
    *out_line = 0;
  }
  if (out_list == NULL || (text == NULL && len > 0)) {
    return GHCLI_ERR_INVALID;
  }
  const GHCLI_Allocator * a = allocator ? allocator : ghcli_allocator_default();
  GHCLI_Suffixes * s = gcu_allocator_calloc(a, 1, sizeof *s);
  if (s == NULL) {
    return GHCLI_ERR_OOM;
  }
  s->allocator = a;
  gcu_atomic_int_init(&s->refs, 1);
  GHCLI_Result r = GHCLI_OK;
  size_t line = 0;
  for (size_t at = 0; at < len && r == GHCLI_OK;) {
    line++;
    while (at < len && is_space(text[at])) {
      at++;
    }
    // A rule goes to the first space; the rest of its line says nothing.
    size_t end = at;
    while (end < len && !is_space(text[end]) && text[end] != '\n') {
      end++;
    }
    if (end > at && !(end - at >= 2 && text[at] == '/' && text[at + 1] == '/')) {
      r = add_rule(s, text + at, end - at);
    }
    while (end < len && text[end] != '\n') {
      end++;
    }
    at = end + 1;
  }
  if (r == GHCLI_OK && s->node_count == 0) {
    r = GHCLI_ERR_INVALID;
    line = 0;
  }
  if (r != GHCLI_OK) {
    if (out_line != NULL && r == GHCLI_ERR_INVALID) {
      *out_line = line;
    }
    ghcli_suffixes_release(s);
    return r;
  }
  *out_list = s;
  return GHCLI_OK;
}

GHCLI_Suffixes * ghcli_suffixes_ref(GHCLI_Suffixes * s) {
  if (s != NULL) {
    (void)gcu_atomic_int_fetch_add(&s->refs, 1);
  }
  return s;
}

void ghcli_suffixes_release(GHCLI_Suffixes * s) {
  if (s == NULL || gcu_atomic_int_fetch_sub(&s->refs, 1) != 1) {
    return;
  }
  const GHCLI_Allocator * a = s->allocator;
  gcu_allocator_free(a, s->nodes);
  gcu_allocator_free(a, s->buckets);
  gcu_allocator_free(a, s->text);
  gcu_allocator_free(a, s);
}

// ---- Looking --------------------------------------------------------------------------------

typedef struct Search {
  const GHCLI_Suffixes * list;
  const char * host;
  size_t suffix;    // where the longest rule that matches begins
  size_t exception; // where what an exception leaves begins; or NONE
} Search;

// What is below @p node for the labels that end at @p end. The depth is that of the tree,
// which a rule's length bounds.
static void look(Search * q, uint32_t node, size_t end) {
  size_t from = end;
  while (from > 0 && q->host[from - 1] != '.') {
    from--;
  }
  const uint32_t next[2] = {child(q->list, node, q->host + from, end - from),
      child(q->list, node, "*", 1)};
  for (size_t i = 0; i < 2; i++) {
    if (next[i] == 0) {
      continue;
    }
    const Node * n = &q->list->nodes[next[i]];
    if ((n->flags & EXCEPTION) != 0) {
      q->exception = end + 1; // Without its first label.
    }
    if ((n->flags & RULE) != 0 && from < q->suffix) {
      q->suffix = from;
    }
    if (from > 0) {
      look(q, next[i], from - 1);
    }
  }
}

// Where the public suffix of a name begins; NONE when it is no name.
static size_t suffix_of(const GHCLI_Suffixes * s, const char * host, size_t len) {
  if (s == NULL || host == NULL) {
    return GHCLI_SUFFIXES_NONE;
  }
  len -= len > 0 && host[len - 1] == '.'; // The DNS's own root changes nothing.
  size_t last = 0; // where the last label begins
  for (size_t i = 0; i < len; i++) {
    if (host[i] == '.') {
      if (i == last) {
        return GHCLI_SUFFIXES_NONE;
      }
      last = i + 1;
    }
  }
  if (last == len) {
    return GHCLI_SUFFIXES_NONE;
  }
  Search q = {s, host, last, GHCLI_SUFFIXES_NONE}; // Without a rule it is one label.
  look(&q, 0, len);
  return q.exception != GHCLI_SUFFIXES_NONE ? q.exception : q.suffix;
}

int ghcli_suffixes_is_public(const GHCLI_Suffixes * list, const char * host, size_t len) {
  return suffix_of(list, host, len) == 0;
}

size_t ghcli_suffixes_registrable(
    const GHCLI_Suffixes * list, const char * host, size_t len) {
  size_t at = suffix_of(list, host, len);
  if (at == 0 || at == GHCLI_SUFFIXES_NONE) {
    return GHCLI_SUFFIXES_NONE;
  }
  at--; // the dot
  while (at > 0 && host[at - 1] != '.') {
    at--;
  }
  return at;
}

int ghcli_suffixes_same_site(
    const GHCLI_Suffixes * list, const GHCLI_Url * a, const GHCLI_Url * b) {
  if (a == NULL || b == NULL || a->scheme != b->scheme) {
    return 0;
  }
  if (a->host_len == b->host_len && memcmp(a->host, b->host, a->host_len) == 0) {
    return 1;
  }
  if (list == NULL || a->host_kind != GHCLI_HOST_NAME ||
      b->host_kind != GHCLI_HOST_NAME) {
    return 0;
  }
  const size_t i = ghcli_suffixes_registrable(list, a->host, a->host_len);
  const size_t k = ghcli_suffixes_registrable(list, b->host, b->host_len);
  return i != GHCLI_SUFFIXES_NONE && k != GHCLI_SUFFIXES_NONE &&
      a->host_len - i == b->host_len - k &&
      memcmp(a->host + i, b->host + k, a->host_len - i) == 0;
}

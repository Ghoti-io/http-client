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
 * When a request is sent again (retry.h).
 *
 * **The rule** is to do it unasked only where it cannot do harm: where the server
 * certainly did not act on the request, or where acting on it twice is the same as
 * once (RFC 9110 section 9.2.2). One retry after an unclear failure is not followed by
 * another, as that section has it.
 */

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/chron/chron.h>

#include <string.h>

#include "retry.h"

// ---- Methods ------------------------------------------------------------------------

// Those with a "yes" for idempotent in IANA's Hypertext Transfer Protocol (HTTP) Method
// Registry, in its order, as of December 2026. Method names are case-sensitive
// (RFC 9110 section 9.1).
static const char * const IDEMPOTENT[] = {"ACL", "BASELINE-CONTROL", "BIND", "CHECKIN",
    "CHECKOUT", "COPY", "DELETE", "GET", "HEAD", "LABEL", "LINK", "MERGE",
    "MKACTIVITY", "MKCALENDAR", "MKCOL", "MKREDIRECTREF", "MKWORKSPACE", "MOVE",
    "OPTIONS", "ORDERPATCH", "PRI", "PROPFIND", "PROPPATCH", "PUT", "QUERY", "REBIND",
    "REPORT", "SEARCH", "TRACE", "UNBIND", "UNCHECKOUT", "UNLINK", "UNLOCK", "UPDATE",
    "UPDATEREDIRECTREF", "VERSION-CONTROL"};

int ghcli_method_is_idempotent(const char * method, size_t len) {
  for (size_t i = 0; i < sizeof IDEMPOTENT / sizeof *IDEMPOTENT; i++) {
    if (strlen(IDEMPOTENT[i]) == len && memcmp(IDEMPOTENT[i], method, len) == 0) {
      return 1;
    }
  }
  return 0;
}

// ---- The policy ---------------------------------------------------------------------

void ghcli_retry_policy_default(GHCLI_RetryPolicy * policy) {
  if (policy != NULL) {
    *policy = (GHCLI_RetryPolicy){.first_delay_ms = 500,
        .longest_delay_ms = 30000,
        .statuses = {429, 503},
        .honor_retry_after = 1};
  }
}

GHCLI_Result ghcli_retry_policy_validate(
    const GHCLI_RetryPolicy * p, const char ** out_field) {
  const char * bad = NULL;
  if (out_field != NULL) {
    *out_field = NULL;
  }
  if (p == NULL) {
    return GHCLI_ERR_INVALID;
  }
  if (p->count > GHCLI_RETRY_COUNT_MAX) {
    bad = "count";
  } else if (p->first_delay_ms == 0 || p->first_delay_ms > p->longest_delay_ms) {
    bad = "first_delay_ms";
  } else if (p->longest_delay_ms > INT32_MAX) {
    bad = "longest_delay_ms";
  } else if (p->count > 0 && p->statuses[0] == 0) {
    bad = "statuses";
  }
  for (size_t i = 0; bad == NULL && i < GHCLI_RETRY_STATUSES && p->statuses[i]; i++) {
    if (p->statuses[i] < 400 || p->statuses[i] > 599) {
      bad = "statuses";
    }
  }
  if (out_field != NULL) {
    *out_field = bad;
  }
  return bad == NULL ? GHCLI_OK : GHCLI_ERR_INVALID;
}

static int names(const GHCLI_RetryPolicy * p, int status) {
  for (size_t i = 0; i < GHCLI_RETRY_STATUSES && p->statuses[i]; i++) {
    if (p->statuses[i] == status) {
      return 1;
    }
  }
  return 0;
}

uint64_t ghcli_retry_delay(
    const GHCLI_RetryPolicy * p, unsigned nth, uint64_t random) {
  uint64_t bound = p->first_delay_ms;
  for (unsigned i = 1; i < nth && bound < p->longest_delay_ms; i++) {
    bound *= 2;
  }
  if (bound > p->longest_delay_ms) {
    bound = p->longest_delay_ms;
  }
  return random % (bound + 1);
}

// ---- The decision -------------------------------------------------------------------

// What needs no policy.
static GHCLI_RetryHow by_itself(const GHCLI_RetryFacts * f, GHCLI_RetrySoFar * s) {
  // Once where the server may have acted, and never after such a retry.
  const int once = f->reused && f->idempotent && !s->unclear;
  switch (f->status) {
  case 0:
    break;
  case 421: // RFC 9110 section 15.5.20: another connection, any method
    if (s->misdirected) {
      return GHCLI_RETRY_STOP;
    }
    s->misdirected = 1;
    return GHCLI_RETRY_NEW;
  case 417: // section 10.1.1
    if (!f->expected || s->plain) {
      return GHCLI_RETRY_STOP;
    }
    s->plain = 1;
    return GHCLI_RETRY_PLAIN;
  case 408: // section 15.5.9: a server says so as it closes a connection kept too long
    if (!once) {
      return GHCLI_RETRY_STOP;
    }
    s->unclear = 1;
    return GHCLI_RETRY_NEW;
  default:
    return GHCLI_RETRY_STOP;
  }
  if (f->processed == GHCLI_PROCESSED_NO) {
    if (f->cause == GHCLI_CAUSE_REFUSED) {
      return GHCLI_RETRY_AGAIN; // RFC 9113 section 8.7
    }
    // Octets that a kept connection brought before the request were for no request. A
    // new one that begins so speaks another protocol, and would again.
    return f->cause == GHCLI_CAUSE_CUT ||
            (f->cause == GHCLI_CAUSE_PROTOCOL && f->reused)
        ? GHCLI_RETRY_NEW
        : GHCLI_RETRY_STOP;
  }
  if (f->processed == GHCLI_PROCESSED_MAYBE && f->cause == GHCLI_CAUSE_CUT && once) {
    s->unclear = 1;
    return GHCLI_RETRY_NEW;
  }
  return GHCLI_RETRY_STOP;
}

GHCLI_RetryHow ghcli_retry_decide(
    const GHCLI_RetryFacts * f, GHCLI_RetrySoFar * s) {
  if (!f->repeatable) {
    return GHCLI_RETRY_STOP;
  }
  if (s->automatic + 1 < GHCLI_ATTEMPTS_MAX) {
    const GHCLI_RetryHow how = by_itself(f, s);
    if (how != GHCLI_RETRY_STOP) {
      s->automatic++;
      return how;
    }
  }
  if (f->status != 0 && f->idempotent && f->policy != NULL &&
      s->by_policy < f->policy->count && names(f->policy, f->status)) {
    s->by_policy++;
    return GHCLI_RETRY_LATER;
  }
  return GHCLI_RETRY_STOP;
}

// ---- What a response says -------------------------------------------------------------

// A run of digits, as large as it gets; how many there were.
static size_t digits(const char * text, size_t len, uint64_t * out) {
  uint64_t n = 0;
  size_t i = 0;
  for (; i < len && text[i] >= '0' && text[i] <= '9'; i++) {
    const uint64_t digit = (uint64_t)(text[i] - '0');
    n = n > (UINT64_MAX - digit) / 10 ? UINT64_MAX : n * 10 + digit;
  }
  *out = n;
  return i;
}

static uint64_t to_ms(uint64_t s) {
  return s > UINT64_MAX / 1000 ? UINT64_MAX : s * 1000;
}

uint64_t ghcli_retry_after(const GHTTP_Headers * fields, int64_t now_unix_s) {
  GHTTP_Field f;
  if (ghttp_headers_at(fields, ghttp_headers_find(fields, "Retry-After", 0), &f) !=
      GHTTP_OK) {
    return 0;
  }
  uint64_t s = 0;
  if (f.value_len > 0 && digits(f.value, f.value_len, &s) == f.value_len) {
    return to_ms(s);
  }
  GCHRON_FixedClock clock;
  GCHRON_OffsetDateTime date;
  GCHRON_Instant at;
  if (gchron_clock_fixed((GCHRON_Instant){.sec = now_unix_s}, &clock) != GCHRON_OK ||
      gchron_parse_http_date(
          f.value, f.value_len, &clock.clock, NULL, &date, NULL, NULL) != GCHRON_OK ||
      gchron_offset_to_instant(&date, &at) != GCHRON_OK || at.sec <= now_unix_s) {
    return 0;
  }
  return to_ms((uint64_t)at.sec - (uint64_t)now_unix_s);
}

static int is_timeout(const char * s, size_t len) {
  static const char name[] = "timeout";
  for (size_t i = 0; i < sizeof name - 1; i++) {
    if (i == len || (s[i] | 0x20) != name[i]) {
      return 0;
    }
  }
  return 1;
}

// `timeout=5, max=100`. The field is in no current standard, and servers send it so.
int ghcli_keep_alive_timeout(const GHTTP_Headers * fields, uint64_t * out_s) {
  GHTTP_Field f;
  if (ghttp_headers_at(fields, ghttp_headers_find(fields, "Keep-Alive", 0), &f) !=
      GHTTP_OK) {
    return 0;
  }
  const char * s = f.value;
  const char * const end = f.value + f.value_len;
  while (s < end) {
    while (s < end && (*s == ' ' || *s == '\t' || *s == ',')) {
      s++;
    }
    if (is_timeout(s, (size_t)(end - s))) {
      s += sizeof "timeout" - 1;
      while (s < end && (*s == ' ' || *s == '\t' || *s == '=')) {
        s++;
      }
      return digits(s, (size_t)(end - s), out_s) > 0;
    }
    while (s < end && *s != ',') {
      s++;
    }
  }
  return 0;
}

// ---- The budget ---------------------------------------------------------------------

static size_t slot(GHCLI_RetryBudget * b, uint64_t now_ms) {
  const uint64_t now = now_ms / 1000;
  if (now > b->second) {
    const uint64_t passed = now - b->second;
    for (uint64_t i = 0; i < passed && i < GHCLI_BUDGET_SECONDS; i++) {
      const size_t at = (size_t)((now - i) % GHCLI_BUDGET_SECONDS);
      b->requests[at] = 0;
      b->retries[at] = 0;
    }
    b->second = now;
  }
  return (size_t)(b->second % GHCLI_BUDGET_SECONDS);
}

void ghcli_budget_request(GHCLI_RetryBudget * b, uint64_t now_ms) {
  const size_t at = slot(b, now_ms);
  if (b->requests[at] < UINT32_MAX) {
    b->requests[at]++;
  }
}

int ghcli_budget_retry(GHCLI_RetryBudget * b, uint64_t now_ms) {
  const size_t at = slot(b, now_ms);
  uint64_t requests = 0;
  uint64_t retries = 0;
  for (size_t i = 0; i < GHCLI_BUDGET_SECONDS; i++) {
    requests += b->requests[i];
    retries += b->retries[i];
  }
  if (retries >= GHCLI_BUDGET_FLOOR + requests / 10) {
    return 0;
  }
  b->retries[at]++;
  return 1;
}

// Those with a "yes" for safe in IANA's Hypertext Transfer Protocol (HTTP) Method Registry,
// in its order, as of December 2026.
int ghcli_method_is_safe(const char * method, size_t len) {
  static const char * const safe[] = {
      "GET", "HEAD", "OPTIONS", "PRI", "PROPFIND", "QUERY", "REPORT", "SEARCH", "TRACE"};
  for (size_t i = 0; i < sizeof safe / sizeof *safe; i++) {
    if (len == strlen(safe[i]) && memcmp(method, safe[i], len) == 0) {
      return 1;
    }
  }
  return 0;
}

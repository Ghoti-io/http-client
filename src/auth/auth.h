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
 * The parts of authentication, without a request: challenges read (challenge.c), Digest
 * computed (digest.c), and a store asked (credentials.c).
 */

#ifndef GHOTI_IO_GHCLI_SRC_AUTH_AUTH_H
#define GHOTI_IO_GHCLI_SRC_AUTH_AUTH_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/auth.h>

#include <ghoti.io/http/headers.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// ---- Challenges -------------------------------------------------------------------------

/** What is past these is left out, whole challenges at a time. */
#define GHCLI_CHALLENGES_MAX 16u
#define GHCLI_CHALLENGE_PARAMS_MAX 128u

/** Names and schemes are in lower case, values without their quotes; all zero-ended. */
typedef struct GHCLI_AuthParam {
  const char * name;
  const char * value;
} GHCLI_AuthParam;

typedef struct GHCLI_ReadChallenge {
  const char * scheme;
  const char * token68; ///< NULL without one.
  size_t first;         ///< Of `params`.
  size_t count;
} GHCLI_ReadChallenge;

typedef struct GHCLI_Challenges {
  size_t count;
  GHCLI_ReadChallenge list[GHCLI_CHALLENGES_MAX];
  size_t param_count;
  GHCLI_AuthParam params[GHCLI_CHALLENGE_PARAMS_MAX];
  char * text;
  const GHCLI_Allocator * allocator;
} GHCLI_Challenges;

/** Read every field named @p name, in lower case (RFC 9110 section 11.6.1). One that is
 *  malformed is as if it were not there, since where its challenges end is not known; so
 *  is a challenge that has a parameter twice. ::GHCLI_ERR_OOM is the only failure. */
GHCLI_Result ghcli_challenges_read(const GHTTP_Headers * fields, const char * name,
    const GHCLI_Allocator * allocator, GHCLI_Challenges * out);

/** Read the first field named @p name as parameters alone, as `Authentication-Info` has
 *  them (RFC 9110 section 11.6.3): one challenge with an empty scheme, or none. */
GHCLI_Result ghcli_auth_info_read(const GHTTP_Headers * fields, const char * name,
    const GHCLI_Allocator * allocator, GHCLI_Challenges * out);

void ghcli_challenges_free(GHCLI_Challenges * challenges);

/** A parameter of a challenge; NULL when it has none of the name. */
const char * ghcli_challenge_param(
    const GHCLI_Challenges * challenges, size_t index, const char * name);

/** What the application is told of them. Returns how many of @p out were written. */
size_t ghcli_challenges_tell(
    const GHCLI_Challenges * challenges, GHCLI_Challenge out[GHCLI_CHALLENGES_MAX]);

/** Whether two words are the same but for case. */
int ghcli_auth_is(const char * a, const char * b);

/** Whether a character can be in a token (RFC 9110 section 5.6.2). */
int ghcli_auth_is_token(char c);

// ---- Digest ------------------------------------------------------------------------------

typedef enum GHCLI_DigestHash {
  GHCLI_DIGEST_MD5 = 0,
  GHCLI_DIGEST_SHA256,
  GHCLI_DIGEST_SHA512_256
} GHCLI_DigestHash;

typedef enum GHCLI_DigestQop {
  GHCLI_DIGEST_NO_QOP = 0,
  GHCLI_DIGEST_AUTH,
  GHCLI_DIGEST_AUTH_INT
} GHCLI_DigestQop;

/** Two characters an octet and a zero. */
#define GHCLI_DIGEST_HEX 65u

/** What a server says of itself in a challenge that can be answered. */
typedef struct GHCLI_DigestTerms {
  GHCLI_DigestHash hash;
  int session; ///< `-sess`.
  int auth;
  int auth_int;
  int userhash;
  int stale;
} GHCLI_DigestTerms;

/** Read them; 0 when it cannot be answered. */
int ghcli_digest_terms(
    const GHCLI_Challenges * challenges, size_t index, GHCLI_DigestTerms * out);

typedef struct GHCLI_DigestFacts {
  GHCLI_DigestHash hash;
  int session;
  GHCLI_DigestQop qop;
  const char * username;
  const char * realm;
  const char * password;
  const char * nonce;
  const char * cnonce;
  uint32_t nc;
  const char * method;
  size_t method_len;
  const char * target;
  size_t target_len;
  const uint8_t * body; ///< For ::GHCLI_DIGEST_AUTH_INT.
  size_t body_len;
} GHCLI_DigestFacts;

/** `response` (RFC 7616 section 3.4.1), and the `rspauth` that a server that knows the
 *  password answers with; that one only without ::GHCLI_DIGEST_AUTH_INT. */
void ghcli_digest_compute(const GHCLI_DigestFacts * facts,
    char out_response[GHCLI_DIGEST_HEX], char out_rspauth[GHCLI_DIGEST_HEX]);

/** The name that is sent for `userhash` (section 3.4.4). */
void ghcli_digest_userhash(GHCLI_DigestHash hash, const char * username,
    const char * realm, char out[GHCLI_DIGEST_HEX]);

/** @p len octets as characters. */
void ghcli_auth_hex(const uint8_t * data, size_t len, char * out);

// ---- The store ---------------------------------------------------------------------------

/** Another holder of a store; returns it. NULL stays NULL. */
GHCLI_Credentials * ghcli_credentials_ref(GHCLI_Credentials * store);

/** The request that is to say who asks. */
typedef struct GHCLI_AuthAsk {
  const GHCLI_Url * url;
  const char * method;
  size_t method_len;
  const char * target;
  size_t target_len;
  int streams; ///< Its content is not at hand,
  const uint8_t * body; ///< and here it is.
  size_t body_len;
  int proxy; ///< `url` is a proxy, all of which is one place (RFC 7616 section 3.8).
} GHCLI_AuthAsk;

/** What a request says. All zero is nothing. */
typedef struct GHCLI_AuthAnswer {
  GHCLI_AuthScheme scheme;
  char * value; ///< Of `Authorization`.
  size_t len;
  uint64_t credential; ///< Which one,
  uint64_t space;      ///< and what of the server's it is for; 0 for nothing known.
  // Of Digest:
  uint32_t nc;
  GHCLI_DigestQop qop;
  char cnonce[33];
  char rspauth[GHCLI_DIGEST_HEX]; ///< Empty when it is not known.
  const GHCLI_Allocator * allocator;
} GHCLI_AuthAnswer;

/** Overwrite and free what is in an answer, and make it nothing. */
void ghcli_auth_answer_clear(GHCLI_AuthAnswer * answer);

/** What goes with a request: for @p space if that is not 0, else what is known to belong
 *  where it goes; or nothing. @p out is written on success, and is the caller's to
 *  clear. */
GHCLI_Result ghcli_credentials_answer(GHCLI_Credentials * store,
    const GHCLI_AuthAsk * ask, uint64_t space, const GHCLI_Allocator * allocator,
    GHCLI_AuthAnswer * out);

/** Whether ghcli_credentials_answer() has something. */
int ghcli_credentials_would(
    GHCLI_Credentials * store, const GHCLI_AuthAsk * ask, uint64_t space);

/** Pick the challenge to answer and remember what it says. @p out_space is 0 when there
 *  is none. A name or token that was in @p refused is not picked again in the same scheme;
 *  with @p stale_only, only a Digest whose nonce has aged is.  */
GHCLI_Result ghcli_credentials_choose(GHCLI_Credentials * store,
    const GHCLI_AuthAsk * ask, const GHCLI_Challenges * challenges,
    const GHCLI_AuthAnswer * refused, int stale_only, uint64_t * out_space);

/** An answer was refused for good: it is not sent unasked again. */
void ghcli_credentials_refuse(GHCLI_Credentials * store, const GHCLI_AuthAnswer * answer);

/** Take what `Authentication-Info` says, or whatever the field is called, in lower case: a
 *  new nonce, and the proof that the server knows the password. ::GHCLI_ERR_CORRUPT when
 *  that is wrong. */
GHCLI_Result ghcli_credentials_learn(GHCLI_Credentials * store,
    const GHCLI_AuthAnswer * answer, const GHTTP_Headers * fields, const char * name);

// ---- One who asks ------------------------------------------------------------------------

/** What passes between a request and one server or proxy. All zero is the beginning. */
typedef struct GHCLI_AuthTalk {
  GHCLI_AuthAnswer answer; ///< What went with it last.
  uint64_t space; ///< What a challenge was found to be for, and is to be answered for.
  int answered;   ///< One was,
  int renewed;    ///< and another, whose nonce had aged.
} GHCLI_AuthTalk;

/** Get what goes with it next into `answer`. */
GHCLI_Result ghcli_auth_say(GHCLI_AuthTalk * talk, GHCLI_Credentials * store,
    const GHCLI_AuthAsk * ask, const GHCLI_Allocator * allocator);

/** It was refused with these challenges: find what to say, which `space` is 0 without. */
GHCLI_Result ghcli_auth_hear(GHCLI_AuthTalk * talk, GHCLI_Credentials * store,
    const GHCLI_AuthAsk * ask, const GHCLI_Challenges * challenges);

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_SRC_AUTH_AUTH_H

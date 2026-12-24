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
 * @file tls.h
 *
 * How `https:` origins are trusted, and what they are shown.
 *
 * **There is no setting that skips a check.** A server whose certificate does not lead
 * to a trusted root, does not name the host, is out of date or is revoked is refused,
 * and no octet of the request is sent to it. A server under a private authority, a
 * test's own among them, is reached by trusting that authority: put its root into a
 * store and give that (::GHCLI_TLS_TRUST_GIVEN), with the system's beside it if both
 * are wanted (gcert_trust_add_system()).
 */

#ifndef GHOTI_IO_GHCLI_TLS_H
#define GHOTI_IO_GHCLI_TLS_H

#include <ghoti.io/http-client/macros.h>

#include <ghoti.io/http-client/core.h>
#include <ghoti.io/http-client/url.h>

#include <ghoti.io/certificate-fetch/fetcher.h>
#include <ghoti.io/certificate/key.h>
#include <ghoti.io/certificate/trust.h>
#include <ghoti.io/net/address.h>
#include <ghoti.io/tls/tls.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Which roots a server's certificate may lead to. */
typedef enum GHCLI_TlsTrust {
  /** The operating system's (gcert_trust_add_system()), read when the client is made. */
  GHCLI_TLS_TRUST_SYSTEM = 0,
  /** Those of ::GHCLI_TlsSettings.trust_store, and no others. */
  GHCLI_TLS_TRUST_GIVEN,
  /** The client speaks no TLS, and refuses `https:`. */
  GHCLI_TLS_NONE
} GHCLI_TlsTrust;

/** @brief A certificate to show a server that asks for one, and to which servers. */
typedef struct GHCLI_TlsIdentity {
  /**
   * The host it is for: a name in ASCII, an address as ::GHCLI_Url.host writes it, or
   * `*.` and a name, for the names exactly one label below that. Never empty: no
   * certificate is for every server, since each one that asks learns who is asking.
   */
  const char * host;
  uint16_t port;              ///< The port; 0 is 443.
  const void * const * chain; ///< The chain in DER, the leaf first. Borrowed.
  const size_t * chain_lens;  ///< The length of each.
  size_t chain_count;         ///< How many.
  const GCERT_Key * key;      ///< The leaf's private key. Borrowed.
} GHCLI_TlsIdentity;

/** What a ::GHCLI_ChooseIdentityFn returns for none. */
#define GHCLI_NO_IDENTITY SIZE_MAX

/**
 * @brief Choose the identity for an origin, in place of matching it by host and port.
 *
 * Called from several loops at once.
 *
 * @param user ::GHCLI_TlsSettings.choose_identity_user.
 * @param url The request's URL. Only its scheme, host and port may decide: connections
 *        and sessions are kept by origin.
 * @return The index of one of ::GHCLI_TlsSettings.identities, or ::GHCLI_NO_IDENTITY.
 *         Anything else is none.
 */
typedef size_t (*GHCLI_ChooseIdentityFn)(void * user, const GHCLI_Url * url);

/**
 * @brief The settings of TLS. ghcli_client_config_default() sets the defaults.
 *
 * What is borrowed (the trust store, the lists of algorithms, chains and keys) stays as
 * it is until the client is destroyed. The rest is copied.
 */
typedef struct GHCLI_TlsSettings {
  GHCLI_TlsTrust trust;                ///< The system's roots by default.
  const GCERT_TrustStore * trust_store; ///< For ::GHCLI_TLS_TRUST_GIVEN. Borrowed.

  /** A mask of ::GTLS_VERSION_TLS13 and ::GTLS_VERSION_TLS12; both by default. */
  unsigned versions;
  /** TLS 1.3 suites in order of preference, or NULL for `tls`'s own. Borrowed. */
  const GTLS_Suite * suites;
  size_t suite_count; ///< How many.
  /** TLS 1.2 suites, or NULL for `tls`'s own. Borrowed. */
  const GTLS_Tls12Suite * tls12_suites;
  size_t tls12_suite_count; ///< How many.
  /** Key exchange groups, or NULL for `tls`'s own. Borrowed. */
  const GTLS_Group * groups;
  size_t group_count; ///< How many.

  /** The client's certificates. The first that fits the origin is used. */
  const GHCLI_TlsIdentity * identities;
  size_t identity_count; ///< How many.
  GHCLI_ChooseIdentityFn choose_identity; ///< Chooses instead; NULL for none.
  void * choose_identity_user;            ///< Passed to `choose_identity`.

  /**
   * What becomes of a server whose certificates nothing says are good or revoked. By
   * default (::GTLS_REVOCATION_SOFT) it is accepted, and ::GHCLI_TlsReport.revocation
   * says so; ::GTLS_REVOCATION_HARD refuses it. A certificate shown to be revoked is
   * refused either way, and what a server staples is always asked for and checked.
   */
  GTLS_RevocationMode revocation;
  /**
   * Certificates, in DER, that sign revocation lists for a certificate authority and are
   * not on a server's path (::GTLS_ContextConfig.revocation_crl_issuers, which says when
   * one is believed). Only ones the application chose, never ones a server sent. Borrowed
   * until the client is created or configured, which copy them.
   */
  const void * const * revocation_crl_issuers;
  const size_t * revocation_crl_issuer_lens; ///< The length of each.
  size_t revocation_crl_issuer_count;        ///< How many; 0, with two NULLs, for none.
  /**
   * Nonzero fetches what is missing, by OCSP and CRL from where the certificates say,
   * while the handshake waits. Off by default: it tells a third party which sites are
   * visited, and takes time. The answers are kept for the next connection.
   */
  int fetch_revocation;
  /** How much and how long, for `fetch_revocation`. Its `fetch_ms` must be below
   *  ::GHCLI_Timeouts.handshake_ms, which goes on meanwhile. */
  GCFETCH_Settings revocation_fetch;
  /** Where those fetches may go. The server chose the addresses, so the default, zero,
   *  allows public ones only, whatever the client's own rule is. */
  GNIO_AddressRule revocation_address_rule;

  /**
   * One more check of a server that has passed all the others; it can only refuse. NULL
   * for none. A resumed connection has no certificate to show it: it rests on the check
   * of the first one.
   */
  GTLS_PeerPolicyFn peer_policy;
  void * peer_policy_user; ///< Passed to `peer_policy`.

  /** Sessions kept to resume, in all, the oldest dropped first; two for one origin. 0
   *  keeps none, and every connection makes a full handshake. */
  size_t max_sessions;
} GHCLI_TlsSettings;

/** Default for GHCLI_TlsSettings::max_sessions. */
#define GHCLI_DEFAULT_MAX_SESSIONS 1024u

/** @brief Set every field of @p settings to its default; NULL does nothing. */
GHCLI_API void ghcli_tls_settings_default(GHCLI_TlsSettings * settings);

/**
 * @brief Set the suites and groups that NIST SP 800-52 Rev. 2 recommends, and nothing
 *        else (gnio_tls_nist_preset()).
 *
 * @param settings The settings; NULL does nothing. Set `versions` first.
 */
GHCLI_API void ghcli_tls_nist_preset(GHCLI_TlsSettings * settings);

/** @brief What is known of a connection's TLS. All zero without. */
typedef struct GHCLI_TlsReport {
  uint16_t version; ///< 0x0304 or 0x0303; 0 when none was agreed.
  uint16_t suite;   ///< The cipher suite, as IANA numbers them.
  int resumed;      ///< It resumed an earlier session, and no certificate was sent.
  /** Whether the server asked for a certificate, and what it was sent. */
  GTLS_ClientAuthStatus client_auth;
  GTLS_RevocationSummary revocation; ///< What the revocation check found.
  GTLS_Result failure;     ///< Why it failed; ::GTLS_OK if it did not.
  unsigned alert_sent;     ///< The alert the server was sent, or 0.
  unsigned alert_received; ///< The fatal alert the server sent, or 0.
} GHCLI_TlsReport;

#ifdef __cplusplus
}
#endif

#endif // GHOTI_IO_GHCLI_TLS_H

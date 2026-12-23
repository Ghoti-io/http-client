/**
 * @file
 *
 * A server's side of TLS, from the files of tests/data/tls (tools/make-tls-fixtures.sh).
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHCLI_TESTS_TLS_SIDE_H
#define GHCLI_TESTS_TLS_SIDE_H

#include <gtest/gtest.h>

#include <ghoti.io/certificate/key.h>
#include <ghoti.io/certificate/trust.h>
#include <ghoti.io/net/clock.h>
#include <ghoti.io/net/tls.h>
#include <ghoti.io/tls/tls.h>

#include <cstring>
#include <fstream>
#include <functional>
#include <iterator>
#include <string>

namespace page {

inline std::string file(const std::string & name) {
  std::ifstream f("tests/data/tls/" + name, std::ios::binary);
  EXPECT_TRUE(f.good()) << "missing: tests/data/tls/" << name;
  return std::string(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
}

/** A certificate and its key. */
struct Pair {
  std::string der, pkcs8;
  const void * chain[1];
  size_t lens[1];
  GCERT_Key * key = nullptr;
  explicit Pair(const std::string & name) :
      der(file(name + ".der")), pkcs8(file(name + ".pkcs8")),
      chain{der.data()}, lens{der.size()} {
    EXPECT_EQ(gcert_key_from_pkcs8(nullptr, pkcs8.data(), pkcs8.size(), &key), GCERT_OK);
  }
  Pair(const Pair &) = delete;
  ~Pair() {
    gcert_key_free(key);
  }
};

/** The authority of most of them. */
inline GCERT_TrustStore * root() {
  struct Root {
    GCERT_TrustStore * store = nullptr;
    Root() {
      const std::string der = file("root.der");
      EXPECT_EQ(gcert_trust_new(nullptr, nullptr, &store), GCERT_OK);
      EXPECT_EQ(gcert_trust_add_der(store, der.data(), der.size()), GCERT_OK);
    }
    ~Root() {
      gcert_trust_free(store);
    }
  };
  static Root r;
  return r.store;
}

/** A server endpoint for the certificate @p name, which gives tickets. Outlives the
 *  server that uses it. */
struct TlsSide {
  Pair pair;
  GTLS_ContextConfig config;
  GNIO_TlsSettings settings;
  GNIO_TlsRef * trust = nullptr;
  GNIO_TlsEndpoint * endpoint = nullptr;
  std::vector<const char *> alpn;

  explicit TlsSide(const std::string & name,
      const std::function<void(GTLS_ContextConfig &)> & change = nullptr,
      const std::vector<const char *> & protocols = {"http/1.1"}) :
      pair(name), alpn(protocols) {
    gtls_context_config_default(&config);
    config.versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
    config.chain = pair.chain;
    config.chain_lens = pair.lens;
    config.chain_count = 1;
    config.key = pair.key;
    if (change) {
      change(config);
    }
    gnio_tls_settings_default(&settings);
    settings.config = &config;
    settings.alpn = alpn.empty() ? nullptr : alpn.data();
    settings.alpn_count = alpn.size();
    if (config.client_auth != GTLS_CLIENT_AUTH_NONE || config.post_handshake_auth) {
      EXPECT_EQ(gnio_tls_ref_create(nullptr, root(), nullptr, nullptr, &trust), GNIO_OK);
      settings.trust = trust;
    }
    GNIO_TlsEndpointConfig c;
    std::memset(&c, 0, sizeof c);
    c.role = GTLS_ROLE_SERVER;
    c.settings = &settings;
    EXPECT_EQ(gnio_tls_endpoint_create(&c, &endpoint), GNIO_OK)
        << gnio_tls_settings_problem(&settings, GTLS_ROLE_SERVER);
    const int64_t now = gnio_clock_unix_s(gnio_clock_system());
    GTLS_TicketKey key;
    std::memset(&key, 0x5a, sizeof key);
    key.not_before = now - 10;
    key.not_after = now + 86400;
    EXPECT_EQ(gnio_tls_endpoint_rotate_ticket_key(endpoint, &key, now), GNIO_OK);
  }
  TlsSide(const TlsSide &) = delete;
  ~TlsSide() {
    size_t left = 0;
    EXPECT_EQ(gnio_tls_endpoint_destroy(endpoint, &left), GNIO_OK) << left;
    if (trust != nullptr) {
      (void)gnio_tls_ref_release(trust);
    }
  }
};

} // namespace page

#endif // GHCLI_TESTS_TLS_SIDE_H

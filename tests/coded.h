/**
 * @file
 *
 * Content in a coding, for the tests of its decoding.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHCLI_TESTS_CODED_H
#define GHCLI_TESTS_CODED_H

#include <gtest/gtest.h>

#include <ghoti.io/compress/compress.h>

#include <string>

/** @p text by a method of the compress library: "gzip", "zlib", "deflate", "brotli",
 *  "zstd". */
inline std::string coded(const std::string & method, const std::string & text) {
  std::string out(text.size() * 2 + 4096, '\0');
  size_t len = 0;
  EXPECT_EQ(gcomp_encode_buffer(nullptr, method.c_str(), nullptr, text.data(), text.size(),
                out.data(), out.size(), &len),
      GCOMP_OK)
      << method;
  out.resize(len);
  return out;
}

/** Text that is no two times the same, and becomes about a third of its size. */
inline std::string prose(size_t len) {
  std::string s;
  unsigned long long x = 88172645463325252ull;
  while (s.size() < len) {
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    s += "item " + std::to_string(x % 1000000) + "\n";
  }
  s.resize(len);
  return s;
}

#endif // GHCLI_TESTS_CODED_H

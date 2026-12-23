/**
 * @file
 *
 * Content codings undone, without a connection.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <algorithm>
#include <string>
#include <vector>

#include "../../src/decode/decode.h"
#include "coded.h"
#include "counting_allocator.h"
#include <ghoti.io/http-client/limits.h>

namespace {

using Codings = std::vector<GHCLI_Coding>;

const char * const kMethods[] = {"gzip", "zlib", "brotli", "zstd"};
const GHCLI_Coding kAll[] = {
    GHCLI_CODING_GZIP, GHCLI_CODING_DEFLATE, GHCLI_CODING_BR, GHCLI_CODING_ZSTD};

struct Registry {
  gcomp_registry_t * r = nullptr;
  Registry() {
    EXPECT_EQ(ghcli_codings_create(ghcli_allocator_default(), &r), GHCLI_OK);
  }
  ~Registry() {
    gcomp_registry_destroy(r);
  }
};

struct Decoded {
  std::string text;
  GHCLI_DecodeStep last = GHCLI_DECODE_MORE;
  size_t used = 0;
};

struct Options {
  size_t give = 1 << 20; // so many coded octets at a time
  size_t take = 1 << 20;
  uint64_t max_bytes = GHCLI_UNLIMITED;
  uint64_t max_ratio = GHCLI_UNLIMITED;
  size_t keep_every = 0; // take nothing until so many pieces were given
};

Decoded decode(const Codings & codings, const std::string & in, const Options & o = {}) {
  static Registry registry;
  Decoded got;
  GHCLI_Decoder * d = nullptr;
  EXPECT_EQ(ghcli_decoder_create(ghcli_allocator_default(), registry.r, codings.data(),
                codings.size(), o.max_bytes, o.max_ratio, &d),
      GHCLI_OK);
  auto drain = [&] {
    for (;;) {
      const uint8_t * data = nullptr;
      size_t n = 0;
      got.last = ghcli_decoder_take(d, o.take, &data, &n);
      got.used += ghcli_decoder_used(d);
      if (got.last != GHCLI_DECODE_DATA) {
        return got.last == GHCLI_DECODE_MORE;
      }
      EXPECT_TRUE(n > 0 && n <= o.take);
      got.text.append(reinterpret_cast<const char *>(data), n);
    }
  };
  bool going = true;
  size_t pieces = 0;
  for (size_t at = 0; going && at < in.size(); at += o.give) {
    // A copy of its own size, which is gone after.
    const std::vector<uint8_t> piece(in.begin() + static_cast<long>(at),
        in.begin() + static_cast<long>(std::min(in.size(), at + o.give)));
    EXPECT_EQ(ghcli_decoder_give(d, piece.data(), piece.size()), GHCLI_OK);
    pieces++;
    if (o.keep_every == 0 || pieces % o.keep_every == 0) {
      going = drain();
    }
    EXPECT_EQ(ghcli_decoder_keep(d), GHCLI_OK);
  }
  if (going) {
    ghcli_decoder_end(d);
    EXPECT_FALSE(drain()) << "it wants more after the end";
  }
  ghcli_decoder_destroy(d);
  return got;
}

std::string bytes(const std::string & hex) {
  std::string s;
  for (size_t i = 0; i < hex.size(); i += 2) {
    s += static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16));
  }
  return s;
}

// The codings named by one or more fields, in a word each.
std::string named(const std::vector<std::string> & values) {
  GHTTP_Headers * h = nullptr;
  EXPECT_EQ(ghttp_headers_create(nullptr, &h), GHTTP_OK);
  for (const std::string & v : values) {
    EXPECT_EQ(ghttp_headers_add(h, "Content-Encoding", v.c_str()), GHTTP_OK);
  }
  GHCLI_Coding codings[GHCLI_CODINGS_MAX];
  const size_t n = ghcli_codings_of(h, codings);
  ghttp_headers_destroy(h);
  std::string s;
  for (size_t i = 0; i < n; i++) {
    s += (i ? " " : "") + std::string(kMethods[codings[i]]);
  }
  return s;
}

} // namespace

TEST(Decode, WhichCodingsAFieldNames) {
  EXPECT_EQ(named({}), "");
  EXPECT_EQ(named({"gzip"}), "gzip");
  EXPECT_EQ(named({"X-GZip"}), "gzip") << "[check: coding-x-gzip]";
  EXPECT_EQ(named({"deflate"}), "zlib");
  EXPECT_EQ(named({"br"}), "brotli");
  EXPECT_EQ(named({"ZSTD"}), "zstd");
  EXPECT_EQ(named({"identity"}), "");
  EXPECT_EQ(named({", gzip ,,\tidentity , br"}), "gzip brotli");
  EXPECT_EQ(named({"gzip", "br"}), "gzip brotli");
  EXPECT_EQ(named({"gzip, compress"}), "") << "[check: coding-unknown]";
  EXPECT_EQ(named({"gzipp"}), "");
  EXPECT_EQ(named({"gzip, br, zstd"}), "") << "[check: coding-three]";
}

// Made by gzip, zlib, and zstd themselves; brotli's is a block that is not compressed.
TEST(Decode, WhatOtherToolsMade) {
  const std::string text = "hello, hello, hello, world";
  EXPECT_EQ(decode({GHCLI_CODING_GZIP},
                bytes("1f8b08000000000002ffcb48cdc9c9d751c840a1caf38b7252009014e57b1a000000"))
                .text,
      text);
  EXPECT_EQ(decode({GHCLI_CODING_DEFLATE}, bytes("789ccb48cdc9c9d751c840a1caf38b7252007c900949"))
                .text,
      text);
  const Decoded raw =
      decode({GHCLI_CODING_DEFLATE}, bytes("cb48cdc9c9d751c840a1caf38b725200"));
  EXPECT_EQ(raw.text, text) << "[check: decode-raw-deflate]";
  EXPECT_EQ(raw.last, GHCLI_DECODE_DONE);
  EXPECT_EQ(decode({GHCLI_CODING_ZSTD},
                bytes("28b52ffd04589500006068656c6c6f2c20776f726c640100928b11a5040c01"))
                .text,
      text);
  EXPECT_EQ(decode({GHCLI_CODING_BR}, bytes("0b028068656c6c6f03")).text, "hello");
}

TEST(Decode, InPiecesOfAnySize) {
  const std::string text = prose(70000);
  for (size_t i = 0; i < 4; i++) {
    SCOPED_TRACE(kMethods[i]);
    const std::string in = coded(kMethods[i], text);
    for (const size_t give : {size_t{1}, size_t{7}, size_t{4096}, in.size()}) {
      for (const size_t take : {size_t{1}, size_t{1000}, size_t{100000}}) {
        for (const size_t every : {size_t{0}, size_t{3}}) {
          Options o;
          o.give = give;
          o.take = take;
          o.keep_every = every;
          const Decoded got = decode({kAll[i]}, in, o);
          ASSERT_EQ(got.last, GHCLI_DECODE_DONE) << give << " " << take;
          ASSERT_TRUE(got.text == text) << give << " " << take;
          ASSERT_EQ(got.used, in.size()) << "[check: decode-used]";
        }
      }
    }
  }
}

TEST(Decode, TwoAreUndoneFromTheLast) {
  const std::string text = prose(50000);
  for (size_t a = 0; a < 4; a++) {
    for (size_t b = 0; b < 4; b++) {
      const std::string in = coded(kMethods[b], coded(kMethods[a], text));
      Options o;
      o.give = 100;
      const Decoded got = decode({kAll[a], kAll[b]}, in, o);
      EXPECT_EQ(got.last, GHCLI_DECODE_DONE) << kMethods[a] << " " << kMethods[b];
      EXPECT_TRUE(got.text == text)
          << kMethods[a] << " " << kMethods[b] << " [check: decode-order]";
    }
  }
}

TEST(Decode, SeveralInARowAreOne) {
  const std::string gz = coded("gzip", "one ") + coded("gzip", "two");
  const std::string zs = coded("zstd", "one ") + coded("zstd", "two");
  for (const size_t give : {size_t{1}, size_t{1000}}) {
    Options o;
    o.give = give;
    EXPECT_EQ(decode({GHCLI_CODING_GZIP}, gz, o).text, "one two")
        << "[check: decode-members]";
    EXPECT_EQ(decode({GHCLI_CODING_ZSTD}, zs, o).text, "one two")
        << "[check: decode-frames]";
  }
}

TEST(Decode, WhatIsCutShortOrGoesOnIsNotWhole) {
  const std::string text = "some content, some content";
  std::vector<std::pair<GHCLI_Coding, std::string>> all;
  for (size_t i = 0; i < 4; i++) {
    all.emplace_back(kAll[i], coded(kMethods[i], text));
  }
  all.emplace_back(GHCLI_CODING_DEFLATE, coded("deflate", text));
  for (const auto & [coding, in] : all) {
    SCOPED_TRACE(static_cast<int>(coding));
    for (size_t len = 1; len < in.size(); len++) {
      EXPECT_EQ(decode({coding}, in.substr(0, len)).last, GHCLI_DECODE_CORRUPT)
          << len << " [check: decode-cut]";
    }
    for (const size_t give : {size_t{1}, size_t{1000}}) {
      Options o;
      o.give = give;
      EXPECT_EQ(decode({coding}, in + "x", o).last, GHCLI_DECODE_CORRUPT)
          << give << " [check: decode-trailing]";
    }
    // Nothing at all is what a server sends that has nothing to code.
    EXPECT_EQ(decode({coding}, "").last, GHCLI_DECODE_DONE) << "[check: decode-empty]";
  }
  EXPECT_EQ(decode({GHCLI_CODING_GZIP}, "not gzip").last, GHCLI_DECODE_CORRUPT);
}

TEST(Decode, NoMoreThanTheLimit) {
  const std::string in = coded("gzip", prose(50000));
  Options o;
  o.max_bytes = 50000;
  EXPECT_EQ(decode({GHCLI_CODING_GZIP}, in, o).last, GHCLI_DECODE_DONE);
  o.max_bytes = 49999;
  const Decoded got = decode({GHCLI_CODING_GZIP}, in, o);
  EXPECT_EQ(got.last, GHCLI_DECODE_SIZE) << "[check: decode-size]";
  EXPECT_LE(got.text.size(), 49999u);
}

TEST(Decode, NoMoreThanTheRatioOnceItMatters) {
  Options o;
  o.max_ratio = 100;
  const std::string small(1 << 20, 'a');
  EXPECT_EQ(decode({GHCLI_CODING_GZIP}, coded("gzip", small), o).last, GHCLI_DECODE_DONE)
      << "[check: ratio-small]";
  const std::string large(3 << 20, 'a');
  for (size_t i = 0; i < 4; i++) {
    const Decoded got = decode({kAll[i]}, coded(kMethods[i], large), o);
    EXPECT_EQ(got.last, GHCLI_DECODE_RATIO) << kMethods[i] << " [check: ratio-kept]";
    EXPECT_LE(got.text.size(), (size_t{1} << 20) + 16384);
  }
  o.max_ratio = GHCLI_UNLIMITED;
  EXPECT_EQ(decode({GHCLI_CODING_GZIP}, coded("gzip", large), o).last, GHCLI_DECODE_DONE);
}

// A frame that is to be skipped decodes to nothing, however much it takes to skip.
TEST(Decode, WorkInTheMiddleIsCountedToo) {
  const std::string skipped =
      bytes("502a4d1800003000") + std::string(0x300000, '\0') + coded("zstd", "x");
  Options o;
  EXPECT_EQ(decode({GHCLI_CODING_ZSTD, GHCLI_CODING_GZIP}, coded("gzip", skipped), o).text,
      "x");
  o.max_ratio = 100;
  EXPECT_EQ(decode({GHCLI_CODING_ZSTD, GHCLI_CODING_GZIP}, coded("gzip", skipped), o).last,
      GHCLI_DECODE_RATIO)
      << "[check: ratio-of-the-middle]";
}

TEST(Decode, AZstdWindowIsAtMostEightMebibytes) {
  // A frame with a window, no size, and one last block that is empty.
  EXPECT_EQ(decode({GHCLI_CODING_ZSTD}, bytes("28b52ffd0068010000")).last,
      GHCLI_DECODE_DONE);
  EXPECT_EQ(decode({GHCLI_CODING_ZSTD}, bytes("28b52ffd0070010000")).last,
      GHCLI_DECODE_CORRUPT)
      << "[check: decode-window]";
}

TEST(Decode, OnlyWhatIsTakenIsDecoded) {
  Registry registry;
  const std::string in = coded("gzip", prose(4 << 20));
  const GHCLI_Coding gzip[] = {GHCLI_CODING_GZIP};
  GHCLI_Decoder * d = nullptr;
  ASSERT_EQ(ghcli_decoder_create(ghcli_allocator_default(), registry.r, gzip, 1,
                GHCLI_UNLIMITED, GHCLI_UNLIMITED, &d),
      GHCLI_OK);
  ASSERT_EQ(ghcli_decoder_give(d, reinterpret_cast<const uint8_t *>(in.data()), in.size()),
      GHCLI_OK);
  const uint8_t * data = nullptr;
  size_t n = 0;
  EXPECT_EQ(ghcli_decoder_take(d, 1, &data, &n), GHCLI_DECODE_DATA);
  EXPECT_EQ(n, 1u);
  EXPECT_LT(ghcli_decoder_used(d), 300000u);
  EXPECT_EQ(ghcli_decoder_used(d), 0u);
  ghcli_decoder_destroy(d);
}

TEST(Decode, EveryAllocationMayFail) {
  const std::string in = coded("zstd", coded("gzip", prose(3000)));
  const GHCLI_Coding codings[] = {GHCLI_CODING_GZIP, GHCLI_CODING_ZSTD};
  bool whole = false;
  for (long at = 0; !whole; at++) {
    ASSERT_LT(at, 1000);
    counting_allocator::Counting memory;
    memory.fail_at = at;
    gcomp_registry_t * registry = nullptr;
    GHCLI_Decoder * d = nullptr;
    GHCLI_Result r = ghcli_codings_create(&memory.allocator, &registry);
    if (r == GHCLI_OK) {
      r = ghcli_decoder_create(&memory.allocator, registry, codings, 2, GHCLI_UNLIMITED,
          GHCLI_UNLIMITED, &d);
    }
    if (r == GHCLI_OK) {
      ASSERT_EQ(ghcli_decoder_give(
                    d, reinterpret_cast<const uint8_t *>(in.data()), in.size()),
          GHCLI_OK);
      r = ghcli_decoder_keep(d);
    }
    if (r == GHCLI_OK) {
      ghcli_decoder_end(d);
      GHCLI_DecodeStep step;
      do {
        const uint8_t * data = nullptr;
        size_t n = 0;
        step = ghcli_decoder_take(d, 1000, &data, &n);
      } while (step == GHCLI_DECODE_DATA);
      whole = step == GHCLI_DECODE_DONE;
      EXPECT_TRUE(whole || step == GHCLI_DECODE_MEMORY) << at << " " << step;
    } else {
      EXPECT_EQ(r, GHCLI_ERR_OOM) << at;
    }
    ghcli_decoder_destroy(d);
    gcomp_registry_destroy(registry);
    EXPECT_EQ(memory.allocations.load(), memory.frees.load())
        << at << " [check: decode-leak]";
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

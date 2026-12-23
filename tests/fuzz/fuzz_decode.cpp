/**
 * @file
 *
 * Fuzz the decoding of content.
 *
 * The first byte is the options byte: two bits for a coding, two for another, and one that
 * says whether there is another. The second and third are how much is given and taken at a
 * time. The rest is the content. What has to hold:
 *
 * - it ends, whatever comes;
 * - no more comes out than the limits allow;
 * - in pieces it is what it is whole.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <ghoti.io/http-client/http-client.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

#include "../../src/decode/decode.h"

namespace {

constexpr uint64_t kMaxBytes = 3 << 20;
constexpr uint64_t kMaxRatio = 100;

void Require(bool held, const char * what) {
  if (!held) {
    std::fprintf(stderr, "invariant: %s\n", what);
    std::abort();
  }
}

struct Result {
  std::string text;
  GHCLI_DecodeStep last;
};

Result Decode(const std::vector<GHCLI_Coding> & codings, const uint8_t * data, size_t size,
    size_t give, size_t take) {
  static gcomp_registry_t * registry = [] {
    gcomp_registry_t * r = nullptr;
    Require(ghcli_codings_create(ghcli_allocator_default(), &r) == GHCLI_OK, "made");
    return r;
  }();
  GHCLI_Decoder * d = nullptr;
  Require(ghcli_decoder_create(ghcli_allocator_default(), registry, codings.data(),
              codings.size(), kMaxBytes, kMaxRatio, &d) == GHCLI_OK,
      "a decoder can be made");
  Result r{"", GHCLI_DECODE_MORE};
  size_t used = 0;
  for (size_t at = 0; r.last == GHCLI_DECODE_MORE;) {
    const size_t n = std::min(give, size - at);
    const std::vector<uint8_t> piece(data + at, data + at + n);
    at += n;
    if (n > 0) {
      Require(ghcli_decoder_give(d, piece.data(), n) == GHCLI_OK, "given");
    } else {
      ghcli_decoder_end(d);
    }
    do {
      const uint8_t * out = nullptr;
      size_t len = 0;
      r.last = ghcli_decoder_take(d, take, &out, &len);
      used += ghcli_decoder_used(d);
      if (r.last == GHCLI_DECODE_DATA) {
        Require(len > 0 && len <= take, "no more than was asked for");
        r.text.append(reinterpret_cast<const char *>(out), len);
      }
    } while (r.last == GHCLI_DECODE_DATA);
    Require(n > 0 || r.last != GHCLI_DECODE_MORE, "after the end nothing is wanted");
    Require(ghcli_decoder_keep(d) == GHCLI_OK, "kept");
  }
  Require(used <= size, "no more is used than there is");
  Require(r.last != GHCLI_DECODE_DONE || used == size, "all is used of what is whole");
  Require(r.text.size() <= kMaxBytes, "no more than the limit");
  Require(r.text.size() <= GHCLI_RATIO_FROM || r.text.size() <= kMaxRatio * size,
      "no more than the ratio");
  Require(r.last != GHCLI_DECODE_INTERNAL && r.last != GHCLI_DECODE_MEMORY,
      "content cannot break it");
  ghcli_decoder_destroy(d);
  return r;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  if (size < 3) {
    return 0;
  }
  std::vector<GHCLI_Coding> codings = {static_cast<GHCLI_Coding>(data[0] & 3)};
  if ((data[0] & 16) != 0) {
    codings.push_back(static_cast<GHCLI_Coding>((data[0] >> 2) & 3));
  }
  const Result whole = Decode(codings, data + 3, size - 3, size, 1 << 20);
  // An octet at a time is slow for much that comes out.
  const size_t take = whole.text.size() > 4096 ? 4096 + data[2] : 1 + data[2];
  const Result pieces = Decode(codings, data + 3, size - 3, 1 + data[1], take);
  const bool limited = whole.last >= GHCLI_DECODE_SIZE || pieces.last >= GHCLI_DECODE_SIZE;
  Require(limited || whole.last == pieces.last, "in pieces it ends the same");
  Require(whole.last != GHCLI_DECODE_DONE || pieces.last != GHCLI_DECODE_DONE ||
          whole.text == pieces.text,
      "in pieces it is the same");
  return 0;
}

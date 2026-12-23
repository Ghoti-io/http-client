/**
 * @file
 *
 * Fuzz the rules of the cache, and the reader of what a store has.
 *
 * The first octet says where the input is cut: before it are fields of a response, one a
 * line, as `name: value`, after it those of a request. The whole input is also read as what
 * was written about a response. What has to hold:
 *
 * - an age and a lifetime are within what a count of seconds may be;
 * - a response that may be used as fresh is younger than its lifetime;
 * - one is never stored for a request that says `no-store`;
 * - what was read, written again and read again, is written the same.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <ghoti.io/cutil/allocator.h>
#include <ghoti.io/http-client/http-client.h>
#include <ghoti.io/http/rules.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "../../src/cache/cache.h"
#include "../../src/cache/object.h"

namespace {

void Require(bool held, const char * what) {
  if (!held) {
    std::fprintf(stderr, "invariant: %s\n", what);
    std::abort();
  }
}

struct Fields {
  GHTTP_Headers * h = nullptr;
  Fields(const char * at, size_t len) {
    Require(ghttp_headers_create(nullptr, &h) == GHTTP_OK, "fields can be made");
    const std::string text(at, len);
    for (size_t from = 0; from < text.size();) {
      size_t end = text.find('\n', from);
      end = end == std::string::npos ? text.size() : end;
      const std::string line = text.substr(from, end - from);
      from = end + 1;
      const size_t colon = line.find(": ");
      if (colon == std::string::npos || line.find('\0') != std::string::npos) {
        continue;
      }
      // What is no field never gets here from a server either.
      (void)ghttp_headers_add(
          h, line.substr(0, colon).c_str(), line.substr(colon + 2).c_str());
    }
  }
  ~Fields() {
    ghttp_headers_destroy(h);
  }
};

void Rules(const Fields & response, const Fields & request, int status, int64_t after) {
  GHCLI_CacheSays says, asked;
  ghcli_cache_says(response.h, &says);
  ghcli_cache_asks(request.h, &asked);
  const int64_t now = INT64_C(1700000000);
  GHCLI_CacheLife life;
  ghcli_cache_life(status, response.h, &says, now - 3, now, &life);
  Require(life.lifetime >= 0 && life.lifetime <= GHCLI_CACHE_SECONDS_MAX, "a lifetime");
  const int64_t age = ghcli_cache_age(&life, now + after);
  Require(age >= 0 && age <= GHCLI_CACHE_SECONDS_MAX, "an age");
  const GHCLI_CacheUse use = ghcli_cache_use(&asked, &says, &life, now + after);
  Require(use != GHCLI_CACHE_USE_FRESH || age < life.lifetime, "fresh is young");
  (void)ghcli_cache_covers_error(&asked, &says, &life, now + after);
  Require((asked.has & GHCLI_CACHE_NO_STORE) == 0 ||
          !ghcli_cache_may_store(status, response.h, &asked, &says, &life),
      "no-store is kept to");
  (void)ghcli_cache_matches(response.h, request.h, response.h);
  Require(ghcli_cache_matches(Fields("", 0).h, request.h, response.h) != 0,
      "without Vary all match");
  (void)ghcli_cache_confirms(response.h, request.h);
  (void)ghcli_cache_agrees(response.h, request.h);
  GHTTP_Headers * kept = nullptr;
  Require(ghcli_cache_keep(nullptr, response.h, &kept) == GHCLI_OK, "only memory can fail");
  GHTTP_Headers * fresher = nullptr;
  Require(ghcli_cache_freshen(nullptr, kept, request.h, &fresher) == GHCLI_OK,
      "only memory can fail");
  ghttp_headers_destroy(fresher);
  ghttp_headers_destroy(kept);
}

void Record(const uint8_t * data, size_t len) {
  const GHCLI_Allocator * a = ghcli_allocator_default();
  GHCLI_CacheRecord record;
  if (ghcli_cache_record_read(a, data, len, &record) != GHCLI_OK) {
    return;
  }
  uint8_t * once = nullptr;
  size_t once_len = 0;
  Require(ghcli_cache_record_write(a, &record, &once, &once_len) == GHCLI_OK, "written");
  ghcli_cache_record_clear(&record);
  Require(ghcli_cache_record_read(a, once, once_len, &record) == GHCLI_OK, "read again");
  uint8_t * twice = nullptr;
  size_t twice_len = 0;
  Require(ghcli_cache_record_write(a, &record, &twice, &twice_len) == GHCLI_OK, "written");
  Require(once_len == twice_len && std::memcmp(once, twice, once_len) == 0, "the same");
  ghcli_cache_record_clear(&record);
  gcu_allocator_free(a, once);
  gcu_allocator_free(a, twice);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  Record(data, size);
  if (size < 4) {
    return 0;
  }
  const char * text = reinterpret_cast<const char *>(data) + 4;
  const size_t len = size - 4;
  const size_t cut = len == 0 ? 0 : (static_cast<size_t>(data[0]) * 7) % (len + 1);
  static const int statuses[] = {200, 203, 204, 206, 301, 302, 304, 404, 500, 503, 599};
  Rules(Fields(text, cut), Fields(text + cut, len - cut),
      statuses[data[1] % (sizeof statuses / sizeof *statuses)],
      (static_cast<int64_t>(data[2]) - 128) * (data[3] + 1));
  return 0;
}

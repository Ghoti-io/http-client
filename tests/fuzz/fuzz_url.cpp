/**
 * @file
 *
 * Fuzz the URL reader.
 *
 * The first byte is the options byte: its lowest bit picks how strictly the
 * reference is read. The rest is a URL up to the first line feed, and a
 * reference after it. What has to hold:
 *
 * - whatever is accepted is printable ASCII, with a path that starts with "/"
 *   and has no dot segments, and a host that is not empty;
 * - written and read again, it is the same URL;
 * - resolving leaves the base's origin only for a reference with a scheme or an
 *   authority of its own.
 *
 * A failed check aborts, which libFuzzer reports as a crash with the input.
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

namespace {

void Require(bool held, const char * what) {
  if (!held) {
    std::fprintf(stderr, "invariant: %s\n", what);
    std::abort();
  }
}

std::string Write(const GHCLI_Url * u) {
  std::string s(GHCLI_URL_MAX + 1, '\0');
  size_t n = 0;
  Require(ghcli_url_write(u, 0, s.data(), s.size(), &n) == GHCLI_OK,
      "an accepted URL can be written");
  s.resize(n);
  return s;
}

void Check(const GHCLI_Url * u) {
  const std::string text = Write(u);
  Require(std::all_of(text.begin(), text.end(),
              [](char c) { return c > 0x20 && c < 0x7F && c != '\\'; }),
      "only printable octets");
  Require(u->host_len > 0 && u->path_len > 0 && u->path[0] == '/',
      "a host and a path");
  const std::string path = std::string(u->path, u->path_len) + "/";
  Require(path.find("/./") == std::string::npos &&
          path.find("/../") == std::string::npos,
      "no dot segments");
  GHCLI_Url * again = nullptr;
  const GHCLI_Result r = ghcli_url_parse(text.data(), text.size(), nullptr, &again);
  if (r == GHCLI_ERR_OOM) {
    return;
  }
  Require(r == GHCLI_OK && Write(again) == text &&
          ghcli_url_origin_equal(u, again),
      "read again, the same URL");
  ghcli_url_free(again);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  if (size == 0) {
    return 0;
  }
  const auto mode = (data[0] & 1) != 0 ? GHCLI_REFERENCE_LOCATION
                                       : GHCLI_REFERENCE_STRICT;
  const std::string all(reinterpret_cast<const char *>(data) + 1, size - 1);
  const size_t line = all.find('\n');
  const std::string first = all.substr(0, line);
  const std::string reference =
      line == std::string::npos ? std::string() : all.substr(line + 1);
  GHCLI_Url * base = nullptr;
  if (ghcli_url_parse(first.data(), first.size(), nullptr, &base) != GHCLI_OK) {
    static const char standard[] = "https://base.example:8443/a/b?q";
    if (ghcli_url_parse(standard, sizeof standard - 1, nullptr, &base) != GHCLI_OK) {
      return 0; // an allocation was refused
    }
  }
  Check(base);
  GHCLI_Url * u = nullptr;
  if (ghcli_url_resolve(base, reference.data(), reference.size(), mode, nullptr,
          &u) == GHCLI_OK) {
    Check(u);
    const size_t stop = reference.find_first_of(":/?#");
    const bool own = reference.compare(0, 2, "//") == 0 ||
        (stop != std::string::npos && reference[stop] == ':');
    Require(own || ghcli_url_origin_equal(base, u),
        "a relative reference stays at its origin");
    ghcli_url_free(u);
  }
  ghcli_url_free(base);
  return 0;
}

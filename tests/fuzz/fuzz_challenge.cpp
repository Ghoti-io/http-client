/**
 * @file
 *
 * Fuzz the reader of challenges, and what is answered to them.
 *
 * Each line is a `WWW-Authenticate` field, the first an `Authentication-Info` as well.
 * What has to hold:
 *
 * - schemes and names are tokens in lower case, and a challenge has no name twice;
 * - what was read, written in the plainest way and read again, is the same;
 * - a broken field changes nothing of the others;
 * - whatever is answered is one field value, for a challenge that was there.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <ghoti.io/http-client/http-client.h>
#include <ghoti.io/http/rules.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

#include "../../src/auth/auth.h"

namespace {

void Require(bool held, const char * what) {
  if (!held) {
    std::fprintf(stderr, "invariant: %s\n", what);
    std::abort();
  }
}

struct Fields {
  GHTTP_Headers * h = nullptr;
  explicit Fields(const std::vector<std::string> & lines) {
    Require(ghttp_headers_create(nullptr, &h) == GHTTP_OK, "fields can be made");
    for (const std::string & line : lines) {
      // What is no field value never gets here from a server either.
      if (ghttp_field_is_sendable("www-authenticate", 16, line.data(), line.size())) {
        (void)ghttp_headers_add(h, "www-authenticate", line.c_str());
      }
    }
  }
  ~Fields() {
    ghttp_headers_destroy(h);
  }
};

struct Read {
  GHCLI_Challenges c;
  explicit Read(const std::vector<std::string> & lines) {
    Fields f(lines);
    Require(ghcli_challenges_read(
                f.h, "www-authenticate", ghcli_allocator_default(), &c) == GHCLI_OK,
        "only memory can fail");
  }
  ~Read() {
    ghcli_challenges_free(&c);
  }
  Read(const Read &) = delete;
  Read & operator=(const Read &) = delete;
};

bool IsWord(const std::string & s) {
  return !s.empty() && std::none_of(s.begin(), s.end(), [](char c) {
    return c <= ' ' || c == 0x7F || (c >= 'A' && c <= 'Z') || c == '"' || c == ',' || c == '=';
  });
}

std::string Write(const GHCLI_Challenges & c) {
  std::string s;
  for (size_t i = 0; i < c.count; i++) {
    const GHCLI_ReadChallenge & one = c.list[i];
    Require(IsWord(one.scheme), "a scheme is a word");
    s += (i ? ", " : "") + std::string(one.scheme);
    if (one.token68 != nullptr) {
      Require(one.count == 0, "it has the one or the other");
      s += " " + std::string(one.token68);
    }
    for (size_t k = 0; k < one.count; k++) {
      const GHCLI_AuthParam & p = c.params[one.first + k];
      Require(IsWord(p.name), "a name is a word");
      Require(ghcli_challenge_param(&c, i, p.name) == p.value, "a name is there once");
      s += (k ? ", " : " ") + std::string(p.name) + "=\"";
      for (const char * v = p.value; *v != '\0'; v++) {
        s += *v == '"' || *v == '\\' ? "\\" : "";
        s += *v;
      }
      s += "\"";
    }
  }
  return s;
}

void Answer(const GHCLI_Challenges & c, const GHTTP_Headers * fields) {
  const std::string text = "http://a.example/x/y?q";
  GHCLI_Url * u = nullptr;
  GHCLI_Credentials * s = nullptr;
  Require(ghcli_url_parse(text.data(), text.size(), nullptr, &u) == GHCLI_OK &&
          ghcli_credentials_create(nullptr, &s) == GHCLI_OK,
      "a store can be made");
  GHCLI_Credential k{};
  k.origin = u;
  k.username = "n\xC3\xA4me \"q\"";
  k.password = "p";
  k.token = "tok";
  k.allow_old_digest = 1;
  Require(ghcli_credentials_add(s, &k) == GHCLI_OK, "a credential can be added");
  GHCLI_AuthAsk ask{};
  ask.url = u;
  ask.method = "GET";
  ask.method_len = 3;
  ask.target = "/x/y?q";
  ask.target_len = 6;
  GHCLI_AuthAnswer a{};
  uint64_t space = 0;
  Require(ghcli_credentials_choose(s, &ask, &c, &a, 0, &space) == GHCLI_OK, "one is picked");
  GHCLI_Challenge told[GHCLI_CHALLENGES_MAX];
  const size_t count = ghcli_challenges_tell(&c, told);
  Require((space != 0) == (count > 0), "what can be answered is told, and the other way round");
  Require(ghcli_credentials_answer(s, &ask, space, ghcli_allocator_default(), &a) == GHCLI_OK,
      "it is answered");
  if (space != 0) {
    Require(a.value != nullptr &&
            ghttp_field_is_sendable("authorization", 13, a.value, a.len),
        "an answer is a field value");
    Require(std::any_of(told, told + count,
                [&](const GHCLI_Challenge & t) { return t.scheme == a.scheme; }),
        "an answer is to what was asked");
    const GHCLI_Result r = ghcli_credentials_learn(s, &a, fields, "authentication-info");
    Require(r == GHCLI_OK || r == GHCLI_ERR_CORRUPT, "what follows it is read");
  }
  ghcli_auth_answer_clear(&a);
  ghcli_credentials_release(s);
  ghcli_url_free(u);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  std::vector<std::string> lines(1);
  for (size_t i = 0; i < size; i++) {
    if (data[i] == '\n') {
      lines.emplace_back();
    } else {
      lines.back() += static_cast<char>(data[i]);
    }
  }
  Read c(lines);
  Require(c.c.count <= GHCLI_CHALLENGES_MAX, "there are only so many");
  const std::string plain = Write(c.c);
  Read again({plain});
  Require(Write(again.c) == plain, "read again it is the same");
  lines.insert(lines.begin(), "Basic realm=\"open");
  Read beside(lines);
  Require(Write(beside.c) == plain, "a broken field is as if it were not there");
  Fields info({});
  if (ghttp_field_is_sendable("authentication-info", 19, lines[1].data(), lines[1].size())) {
    (void)ghttp_headers_add(info.h, "authentication-info", lines[1].c_str());
  }
  Answer(c.c, info.h);
  return 0;
}

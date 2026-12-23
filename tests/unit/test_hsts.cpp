/**
 * @file
 *
 * Hosts that want TLS. Sections are those of RFC 6797.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-client/http-client.h>

#include <string>

#include "../../src/state/state.h"
#include "client_world.h"
#include "counting_allocator.h"

using page::Url;

namespace {

const char A[] = "https://a.example/";

struct Store {
  GHCLI_Hsts * s = nullptr;
  int64_t now = ghcli_state_now();
  explicit Store(size_t most = 0) {
    EXPECT_EQ(ghcli_hsts_create(nullptr, most, &s), GHCLI_OK);
  }
  Store(const Store &) = delete;
  ~Store() {
    ghcli_hsts_release(s);
  }
  GHCLI_Result say(const std::string & url, const std::string & text) {
    const Url u(url);
    return ghcli_hsts_receive_at(s, u.u, text.data(), text.size(), now);
  }
  bool covers(const std::string & host) {
    const Url u("http://" + host + "/");
    return ghcli_hsts_covers_at(s, u.u, now) != 0;
  }
  std::string save() {
    std::string text;
    EXPECT_EQ(ghcli_hsts_save(s,
                  [](void * to, const void * data, size_t len) {
                    static_cast<std::string *>(to)->assign(
                        static_cast<const char *>(data), len);
                    return 1;
                  },
                  &text),
        GHCLI_OK);
    return text;
  }
  GHCLI_Result load(const std::string & text, size_t * line = nullptr) {
    return ghcli_hsts_load_at(s, text.data(), text.size(), line, now);
  }
};

} // namespace

TEST(Hsts, ReadsTheFieldAsItIsWritten) {
  const struct {
    const char * text;
    int is; // 0: refused, 1: the host, 2: and those below
  } all[] = {
      // Those of section 6.2,
      {"max-age=31536000", 1},
      {"max-age=15768000 ; includeSubDomains", 2},
      {"max-age=\"31536000\"", 1},
      // and others.
      {"includesubdomains;MAX-AGE=5", 2},
      {";; max-age = 5 ;", 1},
      {"max-age=5; preload; other=\"a;b\\\"c\"", 1},
      {"max-age=99999999999999999999999", 1},
      {"", 0},
      {"includeSubDomains", 0},
      {"max-age", 0},
      {"max-age=", 0},
      {"max-age=\"\"", 0},
      {"max-age=-1", 0},
      {"max-age=1.5", 0},
      {"max-age=5 6", 0},
      {"max-age=5, includeSubDomains", 0},
      {"max-age=\"5", 0},
      {"max-age=5; x=\"\\\"", 0},
      {"max-age=5; max-age=6", 0},
      {"max-age=5; x; X", 0},
      {"max-age=5; includeSubDomains=1", 0},
      {"max-age=5; =1", 0},
      {"max-age=5; a b", 0},
  };
  for (const auto & one : all) {
    Store s;
    EXPECT_EQ(s.say(A, one.text), one.is ? GHCLI_OK : GHCLI_ERR_REFUSED)
        << one.text << " [check: hsts-grammar]";
    EXPECT_EQ(s.covers("a.example"), one.is > 0) << one.text;
    EXPECT_EQ(s.covers("b.a.example"), one.is > 1) << one.text << " [check: hsts-below]";
  }
  std::string many = "max-age=5";
  for (int i = 0; i < 31; i++) {
    many += ";d" + std::to_string(i);
  }
  Store s;
  EXPECT_EQ(s.say(A, many), GHCLI_OK);
  EXPECT_EQ(s.say(A, many + ";e"), GHCLI_ERR_REFUSED);
}

TEST(Hsts, IsTakenOverTlsOnlyAndOfNames) {
  Store s;
  EXPECT_EQ(s.say("http://a.example/", "max-age=5"), GHCLI_ERR_REFUSED)
      << "[check: hsts-cleartext]";
  EXPECT_EQ(s.say("https://10.0.0.1/", "max-age=5"), GHCLI_ERR_REFUSED)
      << "[check: hsts-address]";
  EXPECT_EQ(s.say("https://[::1]/", "max-age=5"), GHCLI_ERR_REFUSED);
  EXPECT_EQ(ghcli_hsts_count(s.s), 0u);
  EXPECT_EQ(ghcli_hsts_add(s.s, "10.0.0.1", 5, 0), GHCLI_OK);
  EXPECT_FALSE(s.covers("10.0.0.1"));
}

TEST(Hsts, CoversAHostAndWhatIsBelowOneThatSaysSo) {
  Store s;
  EXPECT_EQ(s.say(A, "max-age=5; includeSubDomains"), GHCLI_OK);
  EXPECT_EQ(s.say("https://b.example/", "max-age=5"), GHCLI_OK);
  EXPECT_TRUE(s.covers("a.example"));
  EXPECT_TRUE(s.covers("A.Example"));
  EXPECT_TRUE(s.covers("a.example.")) << "[check: hsts-root]";
  EXPECT_TRUE(s.covers("x.y.a.example"));
  EXPECT_FALSE(s.covers("xa.example"));
  EXPECT_FALSE(s.covers("example"));
  EXPECT_TRUE(s.covers("b.example"));
  EXPECT_FALSE(s.covers("x.b.example"));
  // The nearest does not hide one above it (section 8.2).
  EXPECT_EQ(s.say("https://x.a.example/", "max-age=5"), GHCLI_OK);
  EXPECT_TRUE(s.covers("y.x.a.example")) << "[check: hsts-nearest]";
  EXPECT_EQ(s.say("https://x.a.example/", "max-age=0"), GHCLI_OK);
  EXPECT_TRUE(s.covers("x.a.example"));
}

TEST(Hsts, LastsAsLongAsWasSaidLast) {
  Store s;
  EXPECT_EQ(s.say(A, "max-age=10; includeSubDomains"), GHCLI_OK);
  s.now += 9;
  EXPECT_TRUE(s.covers("a.example"));
  EXPECT_EQ(s.say(A, "max-age=5"), GHCLI_OK);
  EXPECT_FALSE(s.covers("x.a.example")) << "[check: hsts-replaced]";
  s.now += 4;
  EXPECT_TRUE(s.covers("a.example"));
  s.now += 1;
  EXPECT_FALSE(s.covers("a.example")) << "[check: hsts-expired]";
  EXPECT_EQ(ghcli_hsts_count(s.s), 0u);
  EXPECT_EQ(s.say(A, "max-age=10"), GHCLI_OK);
  EXPECT_EQ(s.say(A, "max-age=0"), GHCLI_OK);
  EXPECT_FALSE(s.covers("a.example")) << "[check: hsts-zero]";
  EXPECT_EQ(s.say(A, "max-age=99999999999999999999999"), GHCLI_OK);
  s.now += int64_t{1} << 39;
  EXPECT_TRUE(s.covers("a.example"));
}

TEST(Hsts, WhenItIsFullTheOldestWordGoes) {
  Store s(2);
  EXPECT_EQ(s.say(A, "max-age=5"), GHCLI_OK);
  EXPECT_EQ(s.say("https://b.example/", "max-age=5"), GHCLI_OK);
  EXPECT_EQ(s.say(A, "max-age=5"), GHCLI_OK);
  EXPECT_EQ(s.say("https://c.example/", "max-age=5"), GHCLI_OK);
  EXPECT_EQ(ghcli_hsts_count(s.s), 2u);
  EXPECT_FALSE(s.covers("b.example")) << "[check: hsts-oldest]";
  EXPECT_TRUE(s.covers("a.example"));
  EXPECT_TRUE(s.covers("c.example"));
  ghcli_hsts_clear(s.s);
  EXPECT_EQ(ghcli_hsts_count(s.s), 0u);
}

TEST(Hsts, HostsCanBeSaid) {
  Store s;
  EXPECT_EQ(ghcli_hsts_add(s.s, "a.example", 60, 1), GHCLI_OK);
  const Url below("http://x.a.example/"), other("http://b.example/");
  EXPECT_EQ(ghcli_hsts_covers(s.s, below.u), 1);
  EXPECT_EQ(ghcli_hsts_covers(s.s, other.u), 0);
  EXPECT_EQ(ghcli_hsts_receive(s.s, below.u, "max-age=1", 9), GHCLI_ERR_REFUSED);
  EXPECT_EQ(ghcli_hsts_add(s.s, "a.example", 0, 0), GHCLI_OK);
  EXPECT_EQ(ghcli_hsts_count(s.s), 0u);
  for (const char * const bad : {"", "A.example", "a b", "::1", "a/b"}) {
    EXPECT_EQ(ghcli_hsts_add(s.s, bad, 60, 0), GHCLI_ERR_INVALID) << bad;
  }
  EXPECT_EQ(ghcli_hsts_add(s.s, nullptr, 60, 0), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_hsts_add(nullptr, "a", 60, 0), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_hsts_create(nullptr, 0, nullptr), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_hsts_covers(nullptr, below.u), 0);
  EXPECT_EQ(ghcli_hsts_covers(s.s, nullptr), 0);
  EXPECT_EQ(ghcli_hsts_count(nullptr), 0u);
  ghcli_hsts_clear(nullptr);
  ghcli_hsts_release(nullptr);
}

TEST(Hsts, AUrlIsUpgradedWithItsPort) {
  const struct {
    const char * from;
    const char * to;
  } all[] = {
      {"http://a.example/x?y=1#z", "https://a.example/x?y=1#z"},
      {"http://a.example:80/", "https://a.example/"},
      {"http://a.example:443/", "https://a.example/"},
      {"http://a.example:8080/", "https://a.example:8080/"},
  };
  for (const auto & one : all) {
    const Url u(one.from);
    GHCLI_Url * to = nullptr;
    ASSERT_EQ(ghcli_hsts_upgrade(u.u, ghcli_allocator_default(), &to), GHCLI_OK);
    char text[100];
    EXPECT_EQ(ghcli_url_write(to, GHCLI_URL_WHOLE, text, sizeof text, nullptr), GHCLI_OK);
    EXPECT_STREQ(text, one.to) << "[check: hsts-port]";
    ghcli_url_free(to);
  }
}

TEST(Hsts, WhatIsSavedIsLoadedAsItWas) {
  Store a, b(2);
  EXPECT_EQ(a.say("https://b.example/", "max-age=60"), GHCLI_OK);
  EXPECT_EQ(a.say(A, "max-age=70; includeSubDomains"), GHCLI_OK);
  const std::string text = a.save();
  EXPECT_EQ(text, "ghoti.io hsts 1\nb.example\t0\t" + std::to_string(a.now + 60) +
          "\na.example\t1\t" + std::to_string(a.now + 70) + "\n");
  EXPECT_EQ(b.say(A, "max-age=5"), GHCLI_OK);
  size_t line = 9;
  EXPECT_EQ(b.load(text, &line), GHCLI_OK);
  EXPECT_EQ(line, 0u);
  EXPECT_TRUE(b.covers("b.example"));
  EXPECT_FALSE(b.covers("x.a.example")) << "[check: hsts-load-keeps]";
  b.now += 60;
  EXPECT_FALSE(b.covers("b.example"));
  EXPECT_EQ(b.load(text), GHCLI_OK);
  EXPECT_EQ(ghcli_hsts_count(b.s), 1u) << "what is over is left out";
  EXPECT_TRUE(b.covers("x.a.example")) << "and what was there had ended";
}

TEST(Hsts, TextThatIsNotWhatWasWrittenChangesNothing) {
  const std::string title = "ghoti.io hsts 1\n", good = "a.example\t0\t9999999999\n";
  const struct {
    std::string text;
    size_t line;
  } all[] = {
      {"", 1},
      {"hsts\n", 1},
      {title + good + "b", 3},
      {title + good + "\n", 3},
      {title + good + "b.example\t0\n", 3},
      {title + good + "b.example\t0\t1\t\n", 3},
      {title + good + "B.example\t0\t1\n", 3},
      {title + good + "::1\t0\t1\n", 3},
      {title + good + "b.example\t2\t1\n", 3},
      {title + good + "b.example\t0\tx\n", 3},
      {title + good + "b.example\t0\t\n", 3},
  };
  for (const auto & one : all) {
    Store s;
    size_t line = 0;
    EXPECT_EQ(s.load(one.text, &line), GHCLI_ERR_INVALID) << one.text;
    EXPECT_EQ(line, one.line) << one.text;
    EXPECT_EQ(ghcli_hsts_count(s.s), 0u) << one.text << " [check: hsts-load-whole]";
  }
  Store s;
  EXPECT_EQ(s.load("ghoti.io hsts 2\nmore"), GHCLI_ERR_UNSUPPORTED);
  EXPECT_EQ(ghcli_hsts_load(s.s, nullptr, 1, nullptr), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_hsts_load(nullptr, "", 0, nullptr), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_hsts_save(s.s, nullptr, nullptr), GHCLI_ERR_INVALID);
}

TEST(Hsts, NothingIsLostWithoutMemory) {
  const Url u(A);
  for (long at = 0;; at++) {
    counting_allocator::Counting counting;
    counting.fail_at = at;
    GHCLI_Hsts * s = nullptr;
    GHCLI_Result r = ghcli_hsts_create(&counting.allocator, 0, &s);
    if (r == GHCLI_OK) {
      r = ghcli_hsts_receive(s, u.u, "max-age=5", 9);
      EXPECT_EQ(ghcli_hsts_count(s), r == GHCLI_OK ? 1u : 0u);
    }
    ghcli_hsts_release(s);
    ASSERT_EQ(counting.in_use, 0u) << at;
    if (r == GHCLI_OK) {
      EXPECT_GE(at, 3);
      break;
    }
    ASSERT_EQ(r, GHCLI_ERR_OOM) << at;
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

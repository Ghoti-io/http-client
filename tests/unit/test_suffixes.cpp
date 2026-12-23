/**
 * @file
 *
 * The list of public suffixes.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-client/http-client.h>

#include <string>

#include "client_world.h"
#include "counting_allocator.h"

using page::Url;

namespace {

const char RULES[] = "// The form of the list.\n"
                     "\n"
                     "// ===BEGIN ICANN DOMAINS===\n"
                     "com\n"
                     "uk\n"
                     "co.uk what follows a space is no rule\n"
                     "*.ck\n"
                     "!www.ck\r\n"
                     "\t JP\n"
                     "*.kobe.jp\n"
                     "!city.kobe.jp\n"
                     "cn\n"
                     "\xE5\x85\xAC\xE5\x8F\xB8.cn\n"
                     "xn--fiqs8s\n"
                     "// ===BEGIN PRIVATE DOMAINS===\n"
                     "a.*.deep.com\n"
                     "blog.co.uk";

struct List {
  GHCLI_Suffixes * s = nullptr;
  size_t line = 99;
  GHCLI_Result result;
  explicit List(const std::string & text, const GHCLI_Allocator * a = nullptr) :
      result(ghcli_suffixes_parse(text.data(), text.size(), a, &s, &line)) {}
  List(const List &) = delete;
  ~List() {
    ghcli_suffixes_release(s);
  }
  // What somebody registered, or "-".
  std::string of(const std::string & host) const {
    const size_t at = ghcli_suffixes_registrable(s, host.data(), host.size());
    return at == GHCLI_SUFFIXES_NONE ? "-" : host.substr(at);
  }
  bool is_public(const std::string & host) const {
    return ghcli_suffixes_is_public(s, host.data(), host.size()) != 0;
  }
};

} // namespace

TEST(Suffixes, FindsWhatIsRegistered) {
  const List l(RULES);
  ASSERT_EQ(l.result, GHCLI_OK) << l.line;
  EXPECT_EQ(l.line, 0u);
  const struct {
    const char * host;
    const char * registered;
  } all[] = {
      {"com", "-"},
      {"example.com", "example.com"},
      {"a.b.example.com", "example.com"},
      {"co.uk", "-"},
      {"example.co.uk", "example.co.uk"},
      {"www.example.co.uk", "example.co.uk"},
      {"example.uk", "example.uk"},
      {"blog.co.uk", "-"},
      {"me.blog.co.uk", "me.blog.co.uk"},
      {"jp", "-"},
      {"kobe.jp", "kobe.jp"},
      {"x.kobe.jp", "-"},
      {"b.x.kobe.jp", "b.x.kobe.jp"},
      {"xn--55qx5d.cn", "-"},
      {"a.xn--55qx5d.cn", "a.xn--55qx5d.cn"},
      {"xn--fiqs8s", "-"},
      {"a.b.deep.com", "-"},
      {"x.a.b.deep.com", "x.a.b.deep.com"},
      {"b.deep.com", "deep.com"},
  };
  for (const auto & one : all) {
    EXPECT_EQ(l.of(one.host), one.registered) << one.host << " [check: psl-longest]";
  }
}

TEST(Suffixes, AStarIsAnyOneLabelAndAnExceptionGoesBeforeIt) {
  const List l(RULES);
  EXPECT_EQ(l.of("ck"), "-");
  EXPECT_EQ(l.of("any.ck"), "-") << "[check: psl-star]";
  EXPECT_EQ(l.of("a.any.ck"), "a.any.ck");
  EXPECT_EQ(l.of("www.ck"), "www.ck") << "[check: psl-exception]";
  EXPECT_EQ(l.of("a.www.ck"), "www.ck");
  EXPECT_EQ(l.of("city.kobe.jp"), "city.kobe.jp");
  EXPECT_EQ(l.of("a.b.city.kobe.jp"), "city.kobe.jp");
}

TEST(Suffixes, ANameWithoutARuleHasOneOfOneLabel) {
  const List l(RULES);
  EXPECT_TRUE(l.is_public("localhost"));
  EXPECT_TRUE(l.is_public("unheard-of"));
  EXPECT_EQ(l.of("a.b.unheard-of"), "b.unheard-of") << "[check: psl-default]";
}

TEST(Suffixes, WhatIsNoNameHasNone) {
  const List l(RULES);
  for (const char * const host : {"", ".", ".com", "a..com", "example.com.."}) {
    EXPECT_EQ(l.of(host), "-") << host;
    EXPECT_FALSE(l.is_public(host)) << host;
  }
  EXPECT_EQ(l.of("a.example.com."), "example.com.") << "the DNS's root changes nothing";
  EXPECT_TRUE(l.is_public("com."));
  EXPECT_EQ(ghcli_suffixes_registrable(nullptr, "a.b", 3), GHCLI_SUFFIXES_NONE);
  EXPECT_EQ(ghcli_suffixes_registrable(l.s, nullptr, 0), GHCLI_SUFFIXES_NONE);
}

TEST(Suffixes, ALineThatIsNoRuleIsNamed) {
  const std::string long_label(64, 'a');
  std::string long_name;
  for (int i = 0; i < 128; i++) {
    long_name += "a.";
  }
  for (const std::string & bad : {std::string(".com"), std::string("a..b"),
           std::string("com."), std::string("!com"), std::string("!"), std::string("a/b"),
           std::string("a*.b"), std::string("\xFF.b"), long_label, long_name + "a"}) {
    const List l("com\n// one\n" + bad + "\nnet\n");
    EXPECT_EQ(l.result, GHCLI_ERR_INVALID) << bad << " [check: psl-bad-line]";
    EXPECT_EQ(l.line, 3u) << bad;
    EXPECT_EQ(l.s, nullptr);
  }
  for (const char * const none : {"", "\n\n", "// only words\n"}) {
    const List l(none);
    EXPECT_EQ(l.result, GHCLI_ERR_INVALID) << "[check: psl-empty]";
    EXPECT_EQ(l.line, 0u);
  }
  GHCLI_Suffixes * s = nullptr;
  EXPECT_EQ(ghcli_suffixes_parse(nullptr, 1, nullptr, &s, nullptr), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_suffixes_parse("a", 1, nullptr, nullptr, nullptr), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_suffixes_parse("a..b", 4, nullptr, &s, nullptr), GHCLI_ERR_INVALID);
  ghcli_suffixes_release(nullptr);
}

TEST(Suffixes, TakesAsManyAsThereAre) {
  std::string text;
  for (int i = 0; i < 20000; i++) {
    text += "s" + std::to_string(i) + ".com\n";
  }
  const List l(text);
  ASSERT_EQ(l.result, GHCLI_OK);
  for (int i = 0; i < 20000; i += 37) {
    const std::string name = "s" + std::to_string(i) + ".com";
    ASSERT_TRUE(l.is_public(name)) << name;
    ASSERT_EQ(l.of("x.y." + name), "y." + name);
  }
  EXPECT_EQ(l.of("x.s20000.com"), "s20000.com");
}

TEST(Suffixes, ASiteIsASchemeAndWhatIsRegistered) {
  const List l(RULES);
  const struct {
    const char * a;
    const char * b;
    int with;
    int without;
  } all[] = {
      {"https://a.example.com/", "https://b.example.com:8443/x", 1, 0},
      {"https://example.com/", "https://b.example.com/", 1, 0},
      {"https://a.example.com/", "http://a.example.com/", 0, 0},
      {"https://a.co.uk/", "https://b.co.uk/", 0, 0},
      {"https://a.example.com/", "https://a.example.org/", 0, 0},
      {"https://co.uk/", "https://co.uk/", 1, 1},
      {"https://localhost/", "https://localhost:1/", 1, 1},
      {"https://10.0.0.1/", "https://10.0.0.1:1/", 1, 1},
      {"https://10.0.0.1/", "https://11.0.0.1/", 0, 0},
      {"https://[::1]/", "https://[::2]/", 0, 0},
  };
  for (const auto & one : all) {
    const Url a(one.a), b(one.b);
    EXPECT_EQ(ghcli_suffixes_same_site(l.s, a.u, b.u), one.with)
        << one.a << " " << one.b << " [check: same-site]";
    EXPECT_EQ(ghcli_suffixes_same_site(l.s, b.u, a.u), one.with);
    EXPECT_EQ(ghcli_suffixes_same_site(nullptr, a.u, b.u), one.without) << one.a;
  }
  const Url a("https://a.example.com/");
  EXPECT_EQ(ghcli_suffixes_same_site(l.s, a.u, nullptr), 0);
  EXPECT_EQ(ghcli_suffixes_same_site(l.s, nullptr, a.u), 0);
}

TEST(Suffixes, FailsWholeWithoutMemory) {
  for (long at = 0;; at++) {
    counting_allocator::Counting counting;
    counting.fail_at = at;
    {
      const List l(RULES, &counting.allocator);
      if (l.result == GHCLI_OK) {
        EXPECT_GT(at, 3);
        break;
      }
      ASSERT_EQ(l.result, GHCLI_ERR_OOM) << at;
      EXPECT_EQ(l.line, 0u);
    }
    ASSERT_EQ(counting.in_use, 0u) << at;
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

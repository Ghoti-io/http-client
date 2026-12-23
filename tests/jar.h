/**
 * @file
 *
 * A jar of cookies whose time the test says.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHCLI_TESTS_JAR_H
#define GHCLI_TESTS_JAR_H

#include <gtest/gtest.h>

#include <ghoti.io/http-client/http-client.h>

#include <cstring>
#include <functional>
#include <string>
#include <vector>

#include "../src/state/state.h"
#include "client_world.h"

namespace page {

inline const char SUFFIXES[] = "com\nuk\nco.uk\ntest\n*.ck\n!www.ck\nblog.example.com\n";

struct Jar {
  GHCLI_Suffixes * list = nullptr;
  GHCLI_Cookies * jar = nullptr;
  int64_t now = ghcli_state_now();
  GHCLI_CookieUse use{};

  using Change = std::function<void(GHCLI_CookieConfig &)>;
  explicit Jar(const Change & change = nullptr, const char * rules = SUFFIXES) {
    GHCLI_CookieConfig c;
    ghcli_cookie_config_default(&c);
    if (rules != nullptr) {
      EXPECT_EQ(
          ghcli_suffixes_parse(rules, std::strlen(rules), nullptr, &list, nullptr), GHCLI_OK);
    }
    c.suffixes = list;
    c.without_suffixes = rules == nullptr;
    if (change) {
      change(c);
    }
    EXPECT_EQ(ghcli_cookies_create(&c, &jar), GHCLI_OK);
  }
  Jar(const Jar &) = delete;
  ~Jar() {
    ghcli_cookies_release(jar);
    ghcli_suffixes_release(list);
  }
  GHCLI_Result set(const std::string & url, const std::string & text) {
    const Url u(url);
    return ghcli_cookies_receive_at(jar, u.u, text.data(), text.size(), &use, now);
  }
  // Whether it was kept.
  bool kept(const std::string & url, const std::string & text) {
    const size_t before = count();
    return set(url, text) == GHCLI_OK && count() > before;
  }
  std::string get(const std::string & url) {
    const Url u(url);
    char * value = nullptr;
    size_t len = 0;
    EXPECT_EQ(ghcli_cookies_say(
                  jar, u.u, &use, now, ghcli_allocator_default(), &value, &len),
        GHCLI_OK);
    const std::string s = value ? std::string(value, len) : "";
    EXPECT_EQ(value == nullptr, len == 0);
    gcu_allocator_free(ghcli_allocator_default(), value);
    return s;
  }
  // All of them as the draft has their fields, the longest unused first.
  std::string all() {
    std::string s;
    (void)ghcli_cookies_each(jar,
        [](void * to, const GHCLI_Cookie * c) {
          std::string & t = *static_cast<std::string *>(to);
          static const char * const sites[] = {"", " none", " lax", " strict"};
          t += (t.empty() ? "" : ", ") + std::string(c->name) + "=" + c->value + " " +
              (c->host_only ? "" : ".") + c->domain + c->path + (c->secure ? " secure" : "") +
              (c->http_only ? " http" : "") + sites[c->same_site] +
              (c->session ? "" : " till");
          EXPECT_EQ(c->session != 0, c->expires == 0);
          return GHCLI_COOKIE_KEEP;
        },
        &s);
    return s;
  }
  size_t count() {
    return ghcli_cookies_each(
        jar, [](void *, const GHCLI_Cookie *) { return GHCLI_COOKIE_KEEP; }, nullptr);
  }
  void clear() {
    (void)ghcli_cookies_each(
        jar, [](void *, const GHCLI_Cookie *) { return GHCLI_COOKIE_DROP; }, nullptr);
  }
  std::string save(bool with_session = true) {
    std::string s;
    EXPECT_EQ(ghcli_cookies_save(jar, with_session,
                  [](void * to, const void * data, size_t len) {
                    static_cast<std::string *>(to)->assign(
                        static_cast<const char *>(data), len);
                    return 1;
                  },
                  &s),
        GHCLI_OK);
    return s;
  }
  GHCLI_Result load(const std::string & s, size_t * line = nullptr) {
    return ghcli_cookies_load_at(jar, s.data(), s.size(), line, now);
  }
};

} // namespace page

#endif // GHCLI_TESTS_JAR_H

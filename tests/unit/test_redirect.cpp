/**
 * @file
 *
 * Which responses are followed, where to, and with what of the request.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <cstring>
#include <string>
#include <vector>

#include "../../src/client/redirect.h"

namespace {

struct Url {
  GHCLI_Url * u = nullptr;
  explicit Url(const std::string & s) {
    EXPECT_EQ(ghcli_url_parse(s.data(), s.size(), nullptr, &u), GHCLI_OK) << s;
  }
  Url(const Url &) = delete;
  ~Url() {
    ghcli_url_free(u);
  }
};

std::string text(const GHCLI_Url * u) {
  std::string s(GHCLI_URL_MAX + 1, '\0');
  size_t len = 0;
  EXPECT_EQ(ghcli_url_write(u, GHCLI_URL_WHOLE, s.data(), s.size(), &len), GHCLI_OK);
  s.resize(len);
  return s;
}

// A response, and the request it answers.
struct Step {
  int status = 302;
  std::string method = "GET";
  std::string from = "https://one.test/a/b?q";
  std::vector<std::string> location = {"/c"};
  bool content = false;
  bool repeatable = true;
  bool secure = true;
  uint32_t followed = 0;
  GHCLI_RedirectPolicy policy{};
  Step() {
    ghcli_redirect_policy_default(&policy);
  }
  // "METHOD URL [other]", or why it is not followed.
  std::string run() const {
    Url url(from);
    GHTTP_Headers * fields = nullptr;
    EXPECT_EQ(ghttp_headers_create(nullptr, &fields), GHTTP_OK);
    for (const std::string & l : location) {
      EXPECT_EQ(ghttp_headers_add(fields, "Location", l.c_str()), GHTTP_OK);
    }
    const GHCLI_RedirectFacts f = {status, fields, url.u, method.data(), method.size(),
        content, repeatable, secure, followed, nullptr, &policy};
    GHCLI_RedirectHow how;
    EXPECT_EQ(ghcli_redirect_decide(&f, ghcli_allocator_default(), &how), GHCLI_OK);
    ghttp_headers_destroy(fields);
    if (how.to == nullptr) {
      return ghcli_redirect_stop_string(how.stop);
    }
    EXPECT_EQ(how.stop, GHCLI_REDIRECT_NONE);
    const std::string s = (how.becomes_get ? "GET" : method) + " " + text(how.to) +
        (how.other_origin ? " other" : "");
    ghcli_url_free(how.to);
    return s;
  }
};

std::string method_after(int status, const std::string & method, bool keep_post = false) {
  Step s;
  s.status = status;
  s.method = method;
  s.content = method != "GET" && method != "HEAD";
  s.policy.keep_post = keep_post;
  const std::string all = s.run();
  return all.substr(0, all.find(' '));
}

std::string leads(const std::string & from, const std::string & location) {
  Step s;
  s.from = from;
  s.location = {location};
  return s.run();
}

// The names that are left of a request's fields.
std::string kept(bool other_origin, bool becomes_get, std::vector<std::string> names,
    const std::string & secret = "") {
  std::vector<GHCLI_EngineField> f;
  for (const std::string & n : names) {
    f.push_back({n.data(), n.size(), "v", 1, n == secret});
  }
  GHCLI_RedirectHow how{};
  how.other_origin = other_origin;
  how.becomes_get = becomes_get;
  const size_t count = ghcli_redirect_keep_fields(&how, f.data(), f.size());
  std::string s;
  for (size_t i = 0; i < count; i++) {
    s += (i ? " " : "") + std::string(f[i].name, f[i].name_len);
  }
  return s;
}

} // namespace

TEST(Redirect, TheMethodThatFollows) {
  for (const int status : {301, 302, 303, 307, 308}) {
    SCOPED_TRACE(status);
    EXPECT_EQ(method_after(status, "GET"), "GET");
    EXPECT_EQ(method_after(status, "HEAD"), "HEAD") << "[check: redirect-head-kept]";
  }
  for (const int status : {301, 302}) {
    SCOPED_TRACE(status);
    EXPECT_EQ(method_after(status, "POST"), "GET") << "[check: redirect-post]";
    EXPECT_EQ(method_after(status, "POST", true), "POST")
        << "[check: redirect-keep-post]";
    // RFC 10008 section 2.5 says so of QUERY.
    for (const char * method : {"PUT", "DELETE", "PATCH", "QUERY", "post"}) {
      EXPECT_EQ(method_after(status, method), method)
          << "[check: redirect-others-kept]";
    }
  }
  for (const char * method : {"POST", "PUT", "DELETE", "QUERY"}) {
    EXPECT_EQ(method_after(303, method), "GET") << "[check: redirect-see-other]";
    EXPECT_EQ(method_after(307, method), method);
    EXPECT_EQ(method_after(308, method), method);
  }
  EXPECT_EQ(method_after(303, "POST", true), "GET");
}

TEST(Redirect, OtherResponsesLeadNowhere) {
  for (const int status : {200, 201, 300, 304, 305, 306, 309, 399, 404}) {
    Step s;
    s.status = status;
    EXPECT_EQ(s.run(), "none") << status << " [check: redirect-status]";
  }
}

TEST(Redirect, WhereItLeads) {
  const std::string from = "https://one.test/a/b?q";
  EXPECT_EQ(leads(from, "c"), "GET https://one.test/a/c");
  EXPECT_EQ(leads(from, "?x"), "GET https://one.test/a/b?x");
  EXPECT_EQ(leads(from, ""), "GET https://one.test/a/b?q");
  EXPECT_EQ(leads(from, "//two.test/"), "GET https://two.test/ other");
  EXPECT_EQ(leads(from, "HTTPS://ONE.test:443/z"), "GET https://one.test/z");
  EXPECT_EQ(leads(from, "https://one.test:444/"), "GET https://one.test:444/ other")
      << "[check: redirect-port-is-other]";
  EXPECT_EQ(leads("http://one.test/", "https://one.test/"), "GET https://one.test/ other");
}

TEST(Redirect, AFragmentStaysUnlessThereIsANewOne) {
  EXPECT_EQ(leads("http://one.test/#top", "/x"), "GET http://one.test/x#top")
      << "[check: redirect-fragment]";
  EXPECT_EQ(leads("http://one.test/#top", "/x#end"), "GET http://one.test/x#end");
  EXPECT_EQ(leads("http://one.test/#top", "/x#"), "GET http://one.test/x#");
  EXPECT_EQ(leads("http://one.test/#", "/x"), "GET http://one.test/x#");
  // Where it would make the URL too long, it is left out.
  const std::string path(GHCLI_URL_MAX - 20, 'p');
  EXPECT_EQ(leads("http://one.test/#" + std::string(40, 'f'), "/" + path),
      "GET http://one.test/" + path);
}

TEST(Redirect, ALocationThatCannotBeAskedIsNotFollowed) {
  Step s;
  s.location = {};
  EXPECT_EQ(s.run(), "location");
  s.location = {"/one", "/two"};
  EXPECT_EQ(s.run(), "location") << "[check: redirect-two-locations]";
  s.location = {"/one", "/one"};
  EXPECT_EQ(s.run(), "location");
  for (const char * bad : {"ftp://one.test/", "javascript:alert(1)", "file:///etc/passwd",
           "https://", "https://one.test:99999/", "https://user:pw@one.test/"}) {
    EXPECT_EQ(leads("https://one.test/", bad), "location") << bad;
  }
  s.location = {"https://one.test/"};
  s.from = "http://one.test/";
  s.secure = false;
  EXPECT_EQ(s.run(), "location") << "[check: redirect-no-tls]";
}

TEST(Redirect, WhatThePolicyStops) {
  Step s;
  s.followed = 9;
  EXPECT_EQ(s.run(), "GET https://one.test/c");
  s.followed = 10;
  EXPECT_EQ(s.run(), "count") << "[check: redirect-count]";
  s.followed = 0;
  s.policy.count = 0;
  EXPECT_EQ(s.run(), "count");

  Step down;
  down.location = {"http://one.test/"};
  EXPECT_EQ(down.run(), "downgrade") << "[check: redirect-downgrade]";
  down.policy.allow_downgrade = 1;
  EXPECT_EQ(down.run(), "GET http://one.test/ other");
}

TEST(Redirect, ContentThatCannotBeRepeatedIsNotWantedAgain) {
  Step s;
  s.method = "POST";
  s.content = true;
  s.repeatable = false;
  s.status = 307;
  EXPECT_EQ(s.run(), "content") << "[check: redirect-unrepeatable]";
  s.status = 303;
  EXPECT_EQ(s.run(), "GET https://one.test/c");
  s.status = 308;
  s.content = false;
  EXPECT_EQ(s.run(), "POST https://one.test/c");
}

TEST(Redirect, WhatIsNotForAnotherOrigin) {
  const std::vector<std::string> all = {"Accept", "Authorization", "PROXY-authorization",
      "cookie", "Referer", "Origin", "X-Key", "Content-Type", "Cookies", "Authorizatio"};
  EXPECT_EQ(kept(true, false, all, "X-Key"), "Accept Content-Type Cookies Authorizatio")
      << "[check: redirect-credentials]";
  EXPECT_EQ(kept(true, false, {"Accept", "X-Key"}, "X-Key"), "Accept")
      << "[check: redirect-sensitive]";
  EXPECT_EQ(kept(false, false, all, "X-Key"),
      "Accept Authorization PROXY-authorization cookie Referer Origin X-Key Content-Type "
      "Cookies Authorizatio");
}

TEST(Redirect, WhatIsAboutContentThatIsNotSent) {
  EXPECT_EQ(kept(false, true,
                {"Accept", "content-type", "Content-Encoding", "Content-Digest", "Digest",
                    "Repr-Digest", "Last-Modified", "Contented", "Authorization"}),
      "Accept Contented Authorization")
      << "[check: redirect-content-fields]";
}

TEST(Redirect, PoliciesAreChecked) {
  GHCLI_RedirectPolicy p;
  ghcli_redirect_policy_default(&p);
  EXPECT_EQ(p.count, 10u);
  EXPECT_EQ(p.keep_post, 0);
  EXPECT_EQ(p.allow_downgrade, 0);
  const char * field = "unset";
  EXPECT_EQ(ghcli_redirect_policy_validate(&p, &field), GHCLI_OK);
  EXPECT_EQ(field, nullptr);
  p.count = GHCLI_REDIRECT_COUNT_MAX + 1;
  EXPECT_EQ(ghcli_redirect_policy_validate(&p, &field), GHCLI_ERR_INVALID);
  EXPECT_STREQ(field, "redirect.count");
  EXPECT_EQ(ghcli_redirect_policy_validate(nullptr, nullptr), GHCLI_ERR_INVALID);
  EXPECT_STREQ(ghcli_redirect_stop_string(GHCLI_REDIRECT_STOPS), "unknown");
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

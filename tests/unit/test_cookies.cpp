/**
 * @file
 *
 * The cookie jar. Sections are those of draft-ietf-httpbis-rfc6265bis-22.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-client/http-client.h>

#include <string>

#include "counting_allocator.h"
#include "jar.h"

using page::Jar;
using page::Url;

namespace {

const char A[] = "https://a.example.com/";
const int64_t DAY = 86400;

// When a cookie with this `Expires` ends, seen a hundred days before @p around; -1 when it
// says nothing.
int64_t Until(const std::string & date, int64_t around) {
  Jar j;
  j.now = around - 100 * DAY;
  EXPECT_EQ(j.set(A, "a=b; Expires=" + date), GHCLI_OK);
  int64_t end = -2;
  (void)ghcli_cookies_each(j.jar,
      [](void * to, const GHCLI_Cookie * c) {
        *static_cast<int64_t *>(to) = c->session ? -1 : c->expires;
        return GHCLI_COOKIE_KEEP;
      },
      &end);
  return end;
}

} // namespace

// ---- Reading (section 5.6) ------------------------------------------------------------------

TEST(Cookies, ReadsNamesAndValues) {
  const struct {
    const char * text;
    const char * said;
  } all[] = {
      {"a=b", "a=b"},
      {" a\t= \"b c\" \t; Path=/", "a=\"b c\""},
      {"a=b=c", "a=b=c"},
      {"a=", "a="},
      {"b", "b"},
      {"=b", "b"},
      {"=a=b", "a=b"},
      {"a=b;", "a=b"},
      {"a=b;;;c=d", "a=b"},
      {"a=b,c=d", "a=b,c=d"},
      {"a=%41\xC3\xA9", "a=%41\xC3\xA9"},
      {"a\tb=c\td", "a\tb=c\td"},
  };
  for (const auto & one : all) {
    Jar j;
    EXPECT_EQ(j.set(A, one.text), GHCLI_OK) << one.text;
    EXPECT_EQ(j.get(A), one.said) << one.text << " [check: cookie-pair]";
  }
  Jar j;
  for (const char * const none : {"", "=", " ; Path=/", ";a=b"}) {
    EXPECT_EQ(j.set(A, none), GHCLI_ERR_REFUSED) << none;
  }
  EXPECT_EQ(j.count(), 0u);
}

TEST(Cookies, AControlAnywhereRefusesAllOfIt) {
  Jar j;
  for (int c = 0; c < 256; c++) {
    const std::string s(1, static_cast<char>(c));
    const bool bad = (c < 0x20 && c != '\t') || c == 0x7F;
    j.clear();
    EXPECT_EQ(j.set(A, "a=b" + s + "c"), bad ? GHCLI_ERR_REFUSED : GHCLI_OK)
        << c << " [check: cookie-controls]";
    EXPECT_EQ(j.set(A, "d=e; unknown=" + s), bad ? GHCLI_ERR_REFUSED : GHCLI_OK) << c;
  }
}

TEST(Cookies, NameAndValueHaveALimitTogether) {
  Jar j;
  const std::string half(2048, 'a');
  EXPECT_EQ(j.set(A, half + "=" + half), GHCLI_OK);
  EXPECT_EQ(j.set(A, half + "=" + half + "a"), GHCLI_ERR_REFUSED) << "[check: cookie-size]";
  EXPECT_EQ(j.set(A, half + half), GHCLI_OK);
  EXPECT_EQ(j.set(A, half + half + "a"), GHCLI_ERR_REFUSED);
}

TEST(Cookies, AnAttributeThatIsTooLongIsNotThere) {
  Jar j;
  const std::string deep = "/" + std::string(1022, 'p');
  EXPECT_EQ(j.set(A, "a=b; Path=" + deep + "/"), GHCLI_OK);
  EXPECT_EQ(j.set(A, "c=d; Path=/x; Path=" + deep + "/p"), GHCLI_OK);
  EXPECT_EQ(j.get(A), "");
  EXPECT_EQ(j.get(A + std::string("x")), "c=d") << "[check: cookie-attribute-size]";
  EXPECT_EQ(j.get(A + deep.substr(1) + "/"), "a=b");
}

TEST(Cookies, TheLastAttributeOfANameCounts) {
  Jar j;
  EXPECT_EQ(j.set(A, "a=b; pAtH=/x; SECURE; httponly=what; path = /y ; samesite=Lax; "
                     "SameSite=STRICT; domain=other.test; Domain=.Example.COM"),
      GHCLI_OK);
  EXPECT_EQ(j.all(), "a=b .example.com/y secure http strict") << "[check: cookie-last]";
  j.clear();
  EXPECT_EQ(j.set(A, "a=b; Path=/x; Path=; SameSite=Strict; SameSite=what"), GHCLI_OK);
  EXPECT_EQ(j.all(), "a=b a.example.com/") << "one that says nothing resets it";
  j.clear();
  EXPECT_EQ(j.set(A, "a=b; Domain=example.com; Domain="), GHCLI_OK);
  EXPECT_EQ(j.all(), "a=b a.example.com/");
}

// ---- When it ends -------------------------------------------------------------------------------

TEST(Cookies, ReadsDatesLikeEveryoneElse) {
  const int64_t y2100 = 4102444800;
  const struct {
    const char * date;
    int64_t at;
  } all[] = {
      {"Fri, 01 Jan 2100 00:00:00 GMT", y2100},
      {"Fri, 01-Jan-2100 00:00:00 GMT", y2100},
      {"Fri Jan  1 00:00:00 2100", y2100},
      {"2100 jan 1 0:0:0", y2100},
      {"00:00:00 1 2100 January", y2100},
      {"1 Jan 2100 00:00:59", y2100 + 59},
      {"1 Jan 2100 01:02:03x", y2100 + 3723},
      {"1 Jan 2100 01:02:03 04:05:06", y2100 + 3723},
      {"1st Jan 2100AD 01:02:03", y2100 + 3723},
      {"Mon, 01 Mar 2100 00:00:00 GMT", y2100 + 59 * DAY},
      {"Thu, 31 Dec 2099 23:59:59 GMT", y2100 - 1},
      {"1 Jan 2100", -1},
      {"Jan 2100 00:00:00", -1},
      {"1 2100 00:00:00", -1},
      {"1 Jan 00:00:00", -1},
      {"29 Feb 2100 00:00:00", -1},
      {"31 Apr 2100 00:00:00", -1},
      {"0 Jan 2100 00:00:00", -1},
      {"32 Jan 2100 00:00:00", -1},
      {"1 Jan 2100 24:00:00", -1},
      {"1 Jan 2100 00:60:00", -1},
      {"1 Jan 2100 00:00:60", -1},
      {"1 Jan 2100 00:00", -1},
      {"1 Jan 2100 000:00:00", -1},
      {"1 Jan 2100 00:00:000", -1},
      {"001 Jan 2100 00:00:00", -1},
      {"1 Jan 21000 00:00:00", -1},
      {"1 Jan 1600 00:00:00", -1},
      {"1 Ja 2100 00:00:00", -1},
      {"", -1},
  };
  for (const auto & one : all) {
    EXPECT_EQ(Until(one.date, y2100), one.at) << one.date << " [check: cookie-date]";
  }
  EXPECT_EQ(Until("29 Feb 2096 00:00:00", 3981312000), 3981312000 - 0);
  EXPECT_EQ(Until("1 Jan 69 00:00:00", 3124224000), 3124224000) << "[check: cookie-century]";
  EXPECT_EQ(Until("1 Jan 70 00:00:00", 3124224000), -2) << "1970, which is over";
}

TEST(Cookies, MaxAgeGoesBeforeExpires) {
  Jar j;
  EXPECT_EQ(j.set(A, "a=b; Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:01 GMT"), GHCLI_OK);
  EXPECT_EQ(j.get(A), "a=b") << "[check: cookie-age-first]";
  j.now += 59;
  EXPECT_EQ(j.get(A), "a=b");
  j.now += 1;
  EXPECT_EQ(j.get(A), "") << "[check: cookie-expires]";
  for (const char * const odd : {"", "x", "1x", "-", "+1", "1.5", " "}) {
    EXPECT_EQ(j.set(A, "c=d; Max-Age=60; Max-Age=" + std::string(odd)), GHCLI_OK);
    EXPECT_EQ(j.all(), "c=d a.example.com/ till") << odd;
    j.clear();
  }
}

TEST(Cookies, OneThatIsOverTakesTheOldOneAway) {
  Jar j;
  for (const char * const gone : {"Max-Age=0", "Max-Age=-5", "Expires=1 Jan 1980 0:0:0",
           "Max-Age=99999999999999999999; Max-Age=-99999999999999999999"}) {
    EXPECT_EQ(j.set(A, "a=b"), GHCLI_OK);
    EXPECT_EQ(j.set(A, std::string("a=c; ") + gone), GHCLI_OK);
    EXPECT_EQ(j.count(), 0u) << gone << " [check: cookie-removed]";
  }
}

TEST(Cookies, NoneIsKeptForLongerThan400Days) {
  Jar j;
  EXPECT_EQ(j.set(A, "a=b; Max-Age=99999999999999999999"), GHCLI_OK);
  EXPECT_EQ(j.set(A, "c=d; Expires=1 Jan 9999 00:00:00"), GHCLI_OK);
  const int64_t start = j.now;
  j.now = start + 400 * DAY - 1;
  EXPECT_EQ(j.get(A), "a=b; c=d");
  j.now = start + 400 * DAY;
  EXPECT_EQ(j.get(A), "") << "[check: cookie-400]";
  Jar less([](GHCLI_CookieConfig & c) { c.max_age_s = 10; });
  EXPECT_EQ(less.set(A, "a=b; Max-Age=11"), GHCLI_OK);
  less.now += 10;
  EXPECT_EQ(less.get(A), "");
}

// ---- Whose it is ---------------------------------------------------------------------------------

TEST(Cookies, GoesToItsHostOrToTheNamesBelowItsDomain) {
  Jar j;
  EXPECT_EQ(j.set(A, "host=1"), GHCLI_OK);
  EXPECT_EQ(j.set(A, "all=1; Domain=example.com"), GHCLI_OK);
  EXPECT_EQ(j.get(A), "host=1; all=1");
  EXPECT_EQ(j.get("https://b.example.com/"), "all=1");
  EXPECT_EQ(j.get("https://x.a.example.com/"), "all=1") << "[check: cookie-host-only]";
  EXPECT_EQ(j.get("https://example.com/"), "all=1");
  EXPECT_EQ(j.get("https://badexample.com/"), "");
  EXPECT_EQ(j.get("https://com/"), "");
  EXPECT_EQ(j.get("https://a.example.com:8443/"), "host=1; all=1") << "ports are no matter";
}

TEST(Cookies, OnlyAHostsOwnNamesCanBeItsDomain) {
  Jar j;
  for (const char * const other : {"b.example.com", "x.a.example.com", "ample.com",
           "example.org", ".example.com.", "..example.com", "a.example.com\xC3\xA9", "*"}) {
    EXPECT_EQ(j.set(A, std::string("a=b; Domain=") + other), GHCLI_ERR_REFUSED)
        << other << " [check: cookie-foreign-domain]";
  }
  EXPECT_EQ(j.set(A, "a=b; Domain=" + std::string(300, 'a')), GHCLI_ERR_REFUSED);
  EXPECT_EQ(j.set("https://10.0.0.1/", "a=b; Domain=0.0.1"), GHCLI_ERR_REFUSED)
      << "[check: cookie-address]";
  EXPECT_EQ(j.set("https://10.0.0.1/", "a=b; Domain=10.0.0.1"), GHCLI_OK);
  EXPECT_EQ(j.get("https://10.0.0.1/"), "a=b");
  EXPECT_EQ(j.set("https://[::1]/", "c=d"), GHCLI_OK);
  EXPECT_EQ(j.get("https://[::1]/"), "c=d");
  EXPECT_EQ(j.count(), 2u);
}

TEST(Cookies, NoPublicSuffixIsADomain) {
  Jar j;
  EXPECT_EQ(j.set("https://a.co.uk/", "a=b; Domain=co.uk"), GHCLI_ERR_REFUSED)
      << "[check: cookie-public]";
  EXPECT_EQ(j.set("https://a.any.ck/", "a=b; Domain=any.ck"), GHCLI_ERR_REFUSED);
  EXPECT_EQ(j.set("https://a.www.ck/", "a=b; Domain=www.ck"), GHCLI_OK);
  // Section 5.7, step 9: the suffix itself may have cookies of its own.
  EXPECT_EQ(j.set("https://blog.example.com/", "c=d; Domain=blog.example.com"), GHCLI_OK);
  EXPECT_EQ(j.get("https://blog.example.com/"), "c=d");
  EXPECT_EQ(j.get("https://me.blog.example.com/"), "") << "[check: cookie-public-host]";
}

TEST(Cookies, WithoutAListItGoesToTheHostAlone) {
  Jar j(nullptr, nullptr);
  EXPECT_EQ(j.set("https://a.co.uk/", "a=b; Domain=co.uk; Secure"), GHCLI_OK);
  EXPECT_EQ(j.get("https://a.co.uk/"), "a=b");
  EXPECT_EQ(j.get("https://b.co.uk/"), "");
  EXPECT_EQ(j.get("https://b.a.co.uk/"), "") << "[check: cookie-no-list]";
  EXPECT_EQ(j.set("https://a.co.uk/", "a=b; Domain=b.co.uk"), GHCLI_ERR_REFUSED);
  EXPECT_EQ(j.set("https://a.co.uk/", "__Host-a=b; Domain=a.co.uk; Secure; Path=/"),
      GHCLI_ERR_REFUSED)
      << "[check: cookie-no-list-prefix]";
}

TEST(Cookies, GoesToItsPathAndBelow) {
  Jar j;
  EXPECT_EQ(j.set("https://a.example.com/x/y?q=/z/", "a=b"), GHCLI_OK);
  EXPECT_EQ(j.all(), "a=b a.example.com/x") << "[check: cookie-default-path]";
  EXPECT_EQ(j.get("https://a.example.com/x"), "a=b");
  EXPECT_EQ(j.get("https://a.example.com/x/"), "a=b");
  EXPECT_EQ(j.get("https://a.example.com/x/z/w"), "a=b");
  EXPECT_EQ(j.get("https://a.example.com/xy"), "") << "[check: cookie-path-part]";
  EXPECT_EQ(j.get("https://a.example.com/"), "");
  EXPECT_EQ(j.get("https://a.example.com/X"), "");
  EXPECT_EQ(j.set("https://a.example.com/x/y", "c=d; Path=/x/"), GHCLI_OK);
  EXPECT_EQ(j.get("https://a.example.com/x/z"), "c=d; a=b");
  EXPECT_EQ(j.get("https://a.example.com/x"), "a=b");
  EXPECT_EQ(j.set("https://a.example.com/x/y", "e=f; Path=no"), GHCLI_OK);
  EXPECT_EQ(j.get("https://a.example.com/x"), "a=b; e=f");
  EXPECT_EQ(j.set("https://a.example.com/x/y", "g=h; Path=/elsewhere"), GHCLI_OK)
      << "a path keeps nothing out";
}

// ---- What protects it --------------------------------------------------------------------------------

TEST(Cookies, SecureOnesNeedTls) {
  Jar j;
  const char clear[] = "http://a.example.com/";
  EXPECT_EQ(j.set(clear, "a=b; Secure"), GHCLI_ERR_REFUSED) << "[check: cookie-secure-set]";
  EXPECT_EQ(j.set(A, "a=b; Secure"), GHCLI_OK);
  EXPECT_EQ(j.set(A, "c=d"), GHCLI_OK);
  EXPECT_EQ(j.get(clear), "c=d") << "[check: cookie-secure-sent]";
  EXPECT_EQ(j.get(A), "a=b; c=d");
}

TEST(Cookies, ThisMachineIsSecureOnlyIfThatIsSaid) {
  Jar j, local([](GHCLI_CookieConfig & c) { c.local_is_secure = 1; });
  for (const char * const here :
      {"http://localhost/", "http://a.localhost:81/", "http://127.1.2.3/", "http://[::1]/"}) {
    EXPECT_EQ(j.set(here, "a=b; Secure"), GHCLI_ERR_REFUSED) << "[check: cookie-local]";
    EXPECT_EQ(local.set(here, "a=b; Secure"), GHCLI_OK) << here;
    EXPECT_EQ(local.get(here), "a=b") << here;
  }
  EXPECT_EQ(local.set("http://a.example.com/", "a=b; Secure"), GHCLI_ERR_REFUSED);
}

TEST(Cookies, WhatComesInTheClearHidesNothingThatIsSecure) {
  const struct {
    const char * url;
    const char * text;
    bool refused;
  } all[] = {
      {"http://a.example.com/login/x", "a=evil", true},
      {"http://a.example.com/", "a=evil; Path=/login/en", true},
      {"http://a.example.com/", "a=evil; Path=/login/en; Domain=example.com", true},
      {"http://x.a.example.com/", "a=evil; Path=/login", true},
      {"http://a.example.com/", "a=evil", false},
      {"http://a.example.com/", "a=evil; Path=/foo", false},
      {"http://a.example.com/login/x", "b=other", false},
      {"http://b.example.com/", "a=evil; Path=/login", false},
      {"https://a.example.com/login/x", "a=mine", false},
  };
  for (const auto & one : all) {
    Jar j;
    EXPECT_EQ(j.set(A, "a=good; Secure; Path=/login"), GHCLI_OK);
    EXPECT_EQ(j.set(one.url, one.text), one.refused ? GHCLI_ERR_REFUSED : GHCLI_OK)
        << one.url << " " << one.text << " [check: cookie-hides-secure]";
  }
}

TEST(Cookies, APrefixPromisesWhatItSays) {
  const struct {
    const char * text;
    bool good;
  } all[] = {
      // Those of section 5.4,
      {"__Secure-SID=12345; Domain=example.com", false},
      {"__secure-SID=12345; Domain=example.com", false},
      {"__SECURE-SID=12345; Domain=example.com", false},
      {"__Host-SID=12345", false},
      {"__host-SID=12345; Secure", false},
      {"__host-SID=12345; Domain=example.com", false},
      {"__HOST-SID=12345; Domain=example.com; Path=/", false},
      {"__Host-SID=12345; Secure; Domain=example.com; Path=/", false},
      {"__host-SID=12345; Secure; Domain=example.com; Path=/", false},
      {"__HOST-SID=12345; Secure; Domain=example.com; Path=/", false},
      {"__Secure-SID=12345; Domain=example.com; Secure", true},
      {"__secure-SID=12345; Domain=example.com; Secure", true},
      {"__SECURE-SID=12345; Domain=example.com; Secure", true},
      {"__Host-SID=12345; Secure; Path=/", true},
      {"__host-SID=12345; Secure; Path=/", true},
      {"__HOST-SID=12345; Secure; Path=/", true},
      // and others.
      {"__Host-SID=12345; Secure; Path=/x", false},
      {"__Host-=12345; Secure; Path=/", true},
      {"__Host=12345", true},
      {"=__Host-a=b", false},
      {"__secure-a", false},
      {"=__Http-a=b", false},
      {"=__Host-Http-a=b", false},
      {"__Http-a=b; HttpOnly", false},
      {"__Http-a=b; Secure", false},
      {"__HTTP-a=b; Secure; HttpOnly; Path=/x; Domain=example.com", true},
      {"__Host-Http-a=b; Secure; Path=/", false},
      {"__HOST-HTTP-a=b; Secure; HttpOnly; Path=/x", false},
      {"__Host-Http-a=b; Secure; HttpOnly; Path=/", true},
      {"=__SeCuRe-a=b; Secure; Path=/", false},
  };
  for (const auto & one : all) {
    Jar j;
    EXPECT_EQ(j.kept(A, one.text), one.good) << one.text << " [check: cookie-prefix]";
  }
}

TEST(Cookies, AHostsOwnSaysItsPath) {
  for (const char * const path : {"", "; Path", "; Path=", "; Path=/; Path=", "; Path=x"}) {
    Jar j;
    // Without one the path is `/` here.
    EXPECT_FALSE(j.kept("https://a.com/", "__Host-a=b; Secure" + std::string(path)))
        << path << " [check: cookie-host-path]";
  }
}

TEST(Cookies, ADotAloneIsNoDomain) {
  Jar j;
  EXPECT_FALSE(j.kept(A, "a=b; Domain=.")) << "[check: cookie-domain-dot]";
  EXPECT_TRUE(j.kept(A, "a=b; Domain=.; Domain=example.com"));
  EXPECT_FALSE(j.kept(A, "c=d; Domain=example.com; Domain=."));
  EXPECT_TRUE(j.kept(A, "e=f; Domain=.; Domain="));
}

TEST(Cookies, AScriptHasNothingToDoWithHttpOnly) {
  Jar j;
  EXPECT_EQ(j.set(A, "a=b; HttpOnly"), GHCLI_OK);
  EXPECT_EQ(j.set(A, "c=d"), GHCLI_OK);
  j.use.script = 1;
  EXPECT_EQ(j.get(A), "c=d") << "[check: cookie-http-only-read]";
  EXPECT_EQ(j.set(A, "a=c"), GHCLI_ERR_REFUSED) << "[check: cookie-http-only-replaced]";
  EXPECT_EQ(j.set(A, "a=c; Max-Age=0"), GHCLI_ERR_REFUSED);
  EXPECT_EQ(j.set(A, "e=f; HttpOnly"), GHCLI_ERR_REFUSED) << "[check: cookie-http-only-set]";
  j.use.script = 0;
  EXPECT_EQ(j.get(A), "a=b; c=d");
}

// ---- Which requests it goes with --------------------------------------------------------------------------

TEST(Cookies, SameSiteSaysWhichRequestsOfOthersItGoesWith) {
  Jar j;
  EXPECT_EQ(j.set(A, "strict=1; SameSite=Strict"), GHCLI_OK);
  EXPECT_EQ(j.set(A, "lax=1; SameSite=Lax"), GHCLI_OK);
  EXPECT_EQ(j.set(A, "plain=1"), GHCLI_OK);
  EXPECT_EQ(j.set(A, "none=1; SameSite=None; Secure"), GHCLI_OK);
  const Url same("https://b.example.com/"), other("https://other.test/"),
      clear("http://a.example.com/");
  const char all[] = "strict=1; lax=1; plain=1; none=1";
  EXPECT_EQ(j.get(A), all);
  j.use.site = same.u;
  EXPECT_EQ(j.get(A), all);
  j.use.site = clear.u;
  EXPECT_EQ(j.get(A), "none=1") << "a site is of one scheme";
  j.use.site = other.u;
  EXPECT_EQ(j.get(A), "none=1") << "[check: same-site-lax]";
  j.use.navigation = 1;
  EXPECT_EQ(j.get(A), "lax=1; plain=1; none=1") << "[check: same-site-strict]";
  for (const char * const method : {"HEAD", "OPTIONS", "QUERY"}) {
    j.use.method = method;
    EXPECT_EQ(j.get(A), "lax=1; plain=1; none=1") << method;
  }
  for (const char * const method : {"POST", "get", "DELETE", "CONNECT"}) {
    j.use.method = method;
    EXPECT_EQ(j.get(A), "none=1") << method << " [check: same-site-method]";
  }
  j.use.method = nullptr;
  j.use.script = 1;
  EXPECT_EQ(j.get(A), "none=1") << "a script opens no page";
}

TEST(Cookies, OnesOfAnotherSitesRequestsAreKeptOnlyAsNoneOrOfAPage) {
  const Url other("https://other.test/");
  Jar j;
  j.use.site = other.u;
  EXPECT_EQ(j.set(A, "a=b"), GHCLI_ERR_REFUSED) << "[check: same-site-set]";
  EXPECT_EQ(j.set(A, "a=b; SameSite=Strict"), GHCLI_ERR_REFUSED);
  EXPECT_EQ(j.set(A, "a=b; SameSite=None"), GHCLI_ERR_REFUSED) << "[check: same-site-none]";
  EXPECT_EQ(j.set(A, "a=b; SameSite=None; Secure"), GHCLI_OK);
  j.use.navigation = 1;
  j.use.method = "POST";
  EXPECT_EQ(j.set(A, "c=d; SameSite=Strict"), GHCLI_OK);
  j.use.script = 1;
  EXPECT_EQ(j.set(A, "e=f"), GHCLI_ERR_REFUSED);
}

// ---- Keeping ----------------------------------------------------------------------------------------------

TEST(Cookies, LongerPathsGoFirstThenOlderOnes) {
  Jar j;
  EXPECT_EQ(j.set(A, "a=1"), GHCLI_OK);
  EXPECT_EQ(j.set(A, "b=1; Path=/x"), GHCLI_OK);
  EXPECT_EQ(j.set(A, "c=1; Domain=example.com"), GHCLI_OK);
  EXPECT_EQ(j.set(A, "a=2"), GHCLI_OK);
  EXPECT_EQ(j.get("https://a.example.com/x"), "b=1; a=2; c=1") << "[check: cookie-order]";
  EXPECT_EQ(j.set(A, "a=3; Path=/x"), GHCLI_OK) << "another path is another cookie";
  EXPECT_EQ(j.set(A, "a=4; Domain=a.example.com"), GHCLI_OK) << "and so is a domain";
  EXPECT_EQ(j.get("https://a.example.com/x"), "b=1; a=3; a=2; c=1; a=4")
      << "[check: cookie-identity]";
}

TEST(Cookies, ADomainWithTooManyLosesTheLongestUnusedAndNotSecureFirst) {
  Jar j([](GHCLI_CookieConfig & c) { c.max_per_domain = 3; });
  EXPECT_EQ(j.set("https://other.test/", "o=1"), GHCLI_OK);
  EXPECT_EQ(j.set(A, "s=1; Secure; Path=/s"), GHCLI_OK);
  EXPECT_EQ(j.set(A, "a=1; Path=/a"), GHCLI_OK);
  EXPECT_EQ(j.set(A, "b=1; Path=/b"), GHCLI_OK);
  EXPECT_EQ(j.get("https://a.example.com/a"), "a=1"); // so `b` is the longest unused
  EXPECT_EQ(j.set(A, "c=1; Path=/c"), GHCLI_OK);
  EXPECT_EQ(j.all(), "o=1 other.test/, s=1 a.example.com/s secure, a=1 a.example.com/a, "
                     "c=1 a.example.com/c")
      << "[check: cookie-evicted-domain]";
  EXPECT_EQ(j.set(A, "t=1; Secure"), GHCLI_OK);
  EXPECT_EQ(j.set(A, "u=1; Secure"), GHCLI_OK);
  EXPECT_EQ(j.set(A, "v=1; Secure"), GHCLI_OK);
  EXPECT_EQ(j.all(), "o=1 other.test/, t=1 a.example.com/ secure, u=1 a.example.com/ secure, "
                     "v=1 a.example.com/ secure");
  EXPECT_EQ(j.set(A, "w=1"), GHCLI_OK);
  EXPECT_EQ(j.get(A), "t=1; u=1; v=1") << "the new one is the least of them";
}

TEST(Cookies, WhenThereAreTooManyInAllTheLongestUnusedGoes) {
  Jar j([](GHCLI_CookieConfig & c) { c.max_cookies = 3; });
  EXPECT_EQ(j.set("https://a.test/", "a=1; Secure"), GHCLI_OK);
  EXPECT_EQ(j.set("https://b.test/", "b=1"), GHCLI_OK);
  EXPECT_EQ(j.set("https://c.test/", "c=1; Max-Age=5"), GHCLI_OK);
  EXPECT_EQ(j.get("https://a.test/"), "a=1");
  EXPECT_EQ(j.set("https://d.test/", "d=1"), GHCLI_OK);
  EXPECT_EQ(j.all(), "c=1 c.test/ till, a=1 a.test/ secure, d=1 d.test/")
      << "[check: cookie-evicted-all]";
  j.now += 5;
  EXPECT_EQ(j.set("https://e.test/", "e=1"), GHCLI_OK);
  EXPECT_EQ(j.get("https://a.test/"), "a=1") << "what is over goes before any";
}

TEST(Cookies, ASessionEndsWhenTheProgramSaysSo) {
  Jar j;
  EXPECT_EQ(j.set(A, "a=b"), GHCLI_OK);
  EXPECT_EQ(j.set(A, "c=d; Max-Age=60"), GHCLI_OK);
  ghcli_cookies_end_session(j.jar);
  EXPECT_EQ(j.get(A), "c=d") << "[check: cookie-session]";
  ghcli_cookies_end_session(nullptr);
}

TEST(Cookies, WritesWhatFits) {
  Jar j;
  const Url u(A);
  char text[16] = "x";
  size_t len = 99;
  EXPECT_EQ(ghcli_cookies_write(j.jar, u.u, nullptr, text, sizeof text, &len), GHCLI_OK);
  EXPECT_EQ(len, 0u);
  EXPECT_STREQ(text, "");
  EXPECT_EQ(ghcli_cookies_receive(j.jar, u.u, "name=value", 10, nullptr), GHCLI_OK);
  EXPECT_EQ(ghcli_cookies_write(j.jar, u.u, nullptr, text, 11, &len), GHCLI_OK);
  EXPECT_STREQ(text, "name=value");
  EXPECT_EQ(ghcli_cookies_write(j.jar, u.u, nullptr, text, 10, &len), GHCLI_ERR_LIMIT)
      << "[check: cookie-write-room]";
  EXPECT_EQ(len, 10u);
  EXPECT_STREQ(text, "");
  EXPECT_EQ(ghcli_cookies_write(j.jar, u.u, nullptr, nullptr, 0, &len), GHCLI_ERR_LIMIT);
  EXPECT_EQ(ghcli_cookies_write(j.jar, u.u, nullptr, nullptr, 1, &len), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_cookies_write(nullptr, u.u, nullptr, text, 1, &len), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_cookies_write(j.jar, nullptr, nullptr, text, 1, &len), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_cookies_receive(j.jar, nullptr, "a", 1, nullptr), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_cookies_receive(j.jar, u.u, nullptr, 1, nullptr), GHCLI_ERR_INVALID);
}

TEST(Cookies, SettingsThatCannotWorkAreRefused) {
  GHCLI_Suffixes * list = nullptr;
  ASSERT_EQ(ghcli_suffixes_parse("com", 3, nullptr, &list, nullptr), GHCLI_OK);
  GHCLI_CookieConfig c;
  ghcli_cookie_config_default(&c);
  GHCLI_Cookies * jar = nullptr;
  EXPECT_EQ(ghcli_cookies_create(&c, &jar), GHCLI_ERR_INVALID)
      << "neither a list nor a word [check: cookie-list-needed]";
  c.suffixes = list;
  c.without_suffixes = 1;
  EXPECT_EQ(ghcli_cookies_create(&c, &jar), GHCLI_ERR_INVALID);
  c.without_suffixes = 0;
  for (int i = 0; i < 4; i++) {
    GHCLI_CookieConfig bad = c;
    bad.max_cookies = i == 0 ? 0 : 1;
    bad.max_per_domain = i == 1 ? 0 : 1;
    bad.max_age_s = i == 2 ? 0 : i == 3 ? GHCLI_COOKIE_AGE_MAX + 1 : 1;
    EXPECT_EQ(ghcli_cookies_create(&bad, &jar), GHCLI_ERR_INVALID) << i;
  }
  EXPECT_EQ(ghcli_cookies_create(nullptr, &jar), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_cookies_create(&c, nullptr), GHCLI_ERR_INVALID);
  EXPECT_EQ(jar, nullptr);
  EXPECT_EQ(ghcli_cookies_create(&c, &jar), GHCLI_OK);
  ghcli_suffixes_release(list); // The jar has its own hold.
  const Url u("https://a.com/");
  EXPECT_EQ(ghcli_cookies_receive(jar, u.u, "a=b; Domain=com", 15, nullptr),
      GHCLI_ERR_REFUSED);
  ghcli_cookies_release(jar);
  ghcli_cookies_release(nullptr);
  ghcli_cookie_config_default(nullptr);
}

// ---- Saving and loading --------------------------------------------------------------------------------------

TEST(Cookies, WhatIsSavedIsLoadedAsItWas) {
  Jar a, b;
  EXPECT_EQ(a.set("https://a.example.com/x;y/z", "n=\"v%\tw\"; Max-Age=60"), GHCLI_OK);
  EXPECT_EQ(a.set(A, "all=1; Domain=example.com; Secure; HttpOnly; SameSite=Strict"), GHCLI_OK);
  EXPECT_EQ(a.set(A, "nameless; Path=/%25; SameSite=Lax"), GHCLI_OK);
  EXPECT_EQ(a.set(A, "=a=b; SameSite=None; Secure"), GHCLI_OK);
  EXPECT_EQ(a.set("https://[::1]/", "six=1; Max-Age=60"), GHCLI_OK);
  EXPECT_EQ(a.get("https://example.com/"), "all=1"); // the last that was used
  const std::string saved = a.save();
  size_t line = 9;
  EXPECT_EQ(b.load(saved, &line), GHCLI_OK) << line;
  EXPECT_EQ(line, 0u);
  EXPECT_EQ(b.all(), a.all()) << "[check: cookie-round-trip]";
  EXPECT_EQ(b.get("https://a.example.com/x;y/"), a.get("https://a.example.com/x;y/"))
      << "in the same order [check: cookie-loaded-order]";
  a.now += 60;
  b.now += 60;
  EXPECT_EQ(b.get("https://[::1]/"), "") << "it ends when it would have";

  Jar c;
  EXPECT_EQ(c.load(a.save(false)), GHCLI_OK);
  EXPECT_EQ(c.all(), "six=1 ::1/ till, n=\"v%\tw\" a.example.com/x;y till")
      << "the last used is the last [check: cookie-session-saved]";
}

TEST(Cookies, LoadingAddsAndReplacesNothing) {
  Jar a, b;
  EXPECT_EQ(a.set(A, "a=old"), GHCLI_OK);
  EXPECT_EQ(a.set(A, "b=old"), GHCLI_OK);
  EXPECT_EQ(b.set(A, "a=new"), GHCLI_OK);
  EXPECT_EQ(b.load(a.save()), GHCLI_OK);
  EXPECT_EQ(b.get(A), "a=new; b=old") << "[check: cookie-load-keeps]";
  EXPECT_EQ(b.set(A, "c=1"), GHCLI_OK);
  EXPECT_EQ(b.get(A), "a=new; b=old; c=1");
}

TEST(Cookies, SavedAndLoadedForeverAJarCanStillBeRead) {
  Jar j;
  for (int i = 0; i < 70; i++) {
    EXPECT_EQ(j.set(A, "a=; Max-Age=0"), GHCLI_OK);
    EXPECT_EQ(j.set(A, "a=1"), GHCLI_OK);
    ASSERT_EQ(j.load(j.save()), GHCLI_OK) << i << " [check: cookie-load-number]";
  }
}

TEST(Cookies, WhatTheListRefusesNowIsNotLoaded) {
  Jar old(nullptr, "com\n"), now(nullptr, "com\nexample.com\n"), none(nullptr, nullptr);
  EXPECT_EQ(old.set(A, "a=b; Domain=example.com"), GHCLI_OK);
  EXPECT_EQ(old.set(A, "c=d"), GHCLI_OK);
  EXPECT_EQ(now.load(old.save()), GHCLI_OK);
  EXPECT_EQ(now.all(), "c=d a.example.com/") << "[check: cookie-load-public]";
  EXPECT_EQ(none.load(old.save()), GHCLI_OK);
  EXPECT_EQ(none.all(), "c=d a.example.com/");
}

TEST(Cookies, TextThatIsNotWhatWasWrittenChangesNothing) {
  const std::string title = "ghoti.io cookies 1\n";
  const std::string good = "a.com\t1\t/\t0\t0\t0\t0\t1\ta\tb\n";
  const struct {
    std::string text;
    size_t line;
  } all[] = {
      {"", 1},
      {"ghoti.io cookies 1", 1},
      {"cookies\n", 1},
      {"ghoti.io cookies 0\n", 1},
      {"ghoti.io cookies 1 \n", 1},
      {"ghoti.io cookies \n", 1},
      {title + good + "x", 3},
      {title + good + good.substr(0, good.size() - 1), 3},
      {title + good + "\n", 3},
      {title + good + "A.com\t1\t/\t0\t0\t0\t0\t1\ta\tb\n", 3},
      {title + "a.com\t2\t/\t0\t0\t0\t0\t1\ta\tb\n", 2},
      {title + "a.com\t1\tx\t0\t0\t0\t0\t1\ta\tb\n", 2},
      {title + "a.com\t1\t\t0\t0\t0\t0\t1\ta\tb\n", 2},
      {title + "a.com\t1\t/\t0\t0\t4\t0\t1\ta\tb\n", 2},
      {title + "a.com\t1\t/\t0\t0\t0\t-1\t1\ta\tb\n", 2},
      {title + "a.com\t1\t/\t0\t0\t0\t9007199254740993\t1\ta\tb\n", 2},
      {title + "a.com\t1\t/\t0\t0\t0\t99999999999999999999\t1\ta\tb\n", 2},
      {title + "a.com\t1\t/\t0\t0\t0\t0\t1\ta\tb\tc\n", 2},
      {title + "a.com\t1\t/\t0\t0\t0\t0\t1\ta\n", 2},
      {title + "a.com\t1\t/\t0\t0\t0\t0\t1\ta\tb;c\n", 2},
      {title + "a.com\t1\t/\t0\t0\t0\t0\t1\ta=c\tb\n", 2},
      {title + "a.com\t1\t/\t0\t0\t0\t0\t1\ta\tb \n", 2},
      {title + "a.com\t1\t/\t0\t0\t0\t0\t1\ta\tb%\n", 2},
      {title + "a.com\t1\t/\t0\t0\t0\t0\t1\ta\tb%41\n", 2},
      {title + "a.com\t1\t/\t0\t0\t0\t0\t1\ta\tb\r\n", 2},
      {title + "a.com\t1\t/\t0\t0\t0\t0\t1\t\t\n", 2},
      {title + "a.com\t1\t/\t0\t0\t1\t0\t1\ta\tb\n", 2},
      {title + "a.com\t0\t/\t1\t0\t0\t0\t1\t__Host-a\tb\n", 2},
  };
  for (const auto & one : all) {
    Jar j;
    EXPECT_EQ(j.set(A, "keep=1"), GHCLI_OK);
    size_t line = 0;
    EXPECT_EQ(j.load(one.text, &line), GHCLI_ERR_INVALID) << one.text;
    EXPECT_EQ(line, one.line) << one.text << " [check: cookie-load-line]";
    EXPECT_EQ(j.all(), "keep=1 a.example.com/") << one.text << " [check: cookie-load-whole]";
  }
  Jar j;
  EXPECT_EQ(j.load(title + good), GHCLI_OK);
  EXPECT_EQ(j.load("ghoti.io cookies 2\nwhat it may say\n"), GHCLI_ERR_UNSUPPORTED)
      << "[check: cookie-load-version]";
  EXPECT_EQ(ghcli_cookies_load(j.jar, nullptr, 1, nullptr), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_cookies_load(nullptr, "", 0, nullptr), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_cookies_save(j.jar, 1, nullptr, nullptr), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_cookies_save(
                j.jar, 1, [](void *, const void *, size_t) { return 0; }, nullptr),
      GHCLI_ERR_IO)
      << "[check: cookie-save-failed]";
}

TEST(Cookies, LoadingKeepsToTheLimits) {
  Jar a, b([](GHCLI_CookieConfig & c) {
    c.max_cookies = 2;
    c.max_age_s = 10;
  });
  EXPECT_EQ(a.set("https://a.test/", "a=1; Max-Age=60"), GHCLI_OK);
  EXPECT_EQ(a.set("https://b.test/", "b=1; Max-Age=60"), GHCLI_OK);
  EXPECT_EQ(a.set("https://c.test/", "c=1; Max-Age=60"), GHCLI_OK);
  EXPECT_EQ(b.load(a.save()), GHCLI_OK);
  EXPECT_EQ(b.all(), "b=1 b.test/ till, c=1 c.test/ till") << "[check: cookie-load-limits]";
  b.now += 10;
  EXPECT_EQ(b.get("https://b.test/"), "") << "[check: cookie-load-age]";
}

// ---- Without memory ------------------------------------------------------------------------------------------

TEST(Cookies, FailsWholeWithoutMemory) {
  const Url a(A), b("https://b.test/");
  std::string saved;
  {
    Jar j;
    EXPECT_EQ(j.set("https://c.test/", "c=1"), GHCLI_OK);
    EXPECT_EQ(j.set("https://d.test/", "d=1"), GHCLI_OK);
    saved = j.save();
  }
  int steps[4] = {0};
  for (long at = 0; steps[3] == 0; at++) {
    counting_allocator::Counting counting;
    counting.fail_at = at;
    GHCLI_CookieConfig c;
    ghcli_cookie_config_default(&c);
    c.allocator = &counting.allocator;
    c.without_suffixes = 1;
    GHCLI_Cookies * jar = nullptr;
    GHCLI_Result r = ghcli_cookies_create(&c, &jar);
    if (r != GHCLI_OK) {
      ASSERT_EQ(r, GHCLI_ERR_OOM);
      continue;
    }
    steps[0]++;
    r = ghcli_cookies_receive(jar, a.u, "a=1", 3, nullptr);
    if (r == GHCLI_OK) {
      steps[1]++;
      char text[16];
      r = ghcli_cookies_write(jar, a.u, nullptr, text, sizeof text, nullptr);
      if (r == GHCLI_OK) {
        steps[2]++;
        r = ghcli_cookies_load(jar, saved.data(), saved.size(), nullptr);
        steps[3] += r == GHCLI_OK;
        const size_t count = ghcli_cookies_each(
            jar, [](void *, const GHCLI_Cookie *) { return GHCLI_COOKIE_KEEP; }, nullptr);
        EXPECT_EQ(count, r == GHCLI_OK ? 3u : 1u) << at << " [check: cookie-load-oom]";
      }
    }
    if (steps[3] == 0) {
      ASSERT_EQ(r, GHCLI_ERR_OOM) << at;
    }
    ghcli_cookies_release(jar);
    ASSERT_EQ(counting.in_use, 0u) << at;
  }
  EXPECT_GT(steps[0], steps[1]);
  EXPECT_GT(steps[1], steps[2]);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

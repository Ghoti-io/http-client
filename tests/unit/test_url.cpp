/**
 * @file
 *
 * URLs: reading, resolving, comparing and writing.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-client/http-client.h>

#include "counting_allocator.h"

#include <cstring>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace {

struct Free {
  void operator()(GHCLI_Url * u) const {
    ghcli_url_free(u);
  }
};
using Url = std::unique_ptr<GHCLI_Url, Free>;

GHCLI_Result Parse(const std::string & text, Url * out) {
  // A copy of its own size, so that a read past the end is seen.
  const std::vector<char> exact(text.begin(), text.end());
  GHCLI_Url * u = nullptr;
  const char none = 0;
  const GHCLI_Result r = ghcli_url_parse(
      exact.empty() ? &none : exact.data(), exact.size(), nullptr, &u);
  EXPECT_EQ(u != nullptr, r == GHCLI_OK) << text;
  out->reset(u);
  return r;
}

std::string Write(const Url & u, unsigned without = GHCLI_URL_WHOLE) {
  if (!u) {
    return "(none)";
  }
  size_t n = 0;
  EXPECT_EQ(ghcli_url_write(u.get(), without, nullptr, 0, &n), GHCLI_ERR_LIMIT);
  std::string s(n + 1, 'x');
  size_t again = 0;
  EXPECT_EQ(ghcli_url_write(u.get(), without, s.data(), s.size(), &again),
      GHCLI_OK);
  EXPECT_EQ(again, n);
  EXPECT_EQ(std::strlen(s.c_str()), n);
  s.resize(n);
  return s;
}

// What a URL reads as: its text again, or the result that refused it.
std::string Read(const std::string & text) {
  Url u;
  const GHCLI_Result r = Parse(text, &u);
  return r == GHCLI_OK ? Write(u) : ghcli_result_string(r);
}

std::string Resolve(const std::string & base, const std::string & reference,
    GHCLI_ReferenceMode mode = GHCLI_REFERENCE_STRICT) {
  Url b;
  EXPECT_EQ(Parse(base, &b), GHCLI_OK) << base;
  GHCLI_Url * u = nullptr;
  const GHCLI_Result r = ghcli_url_resolve(
      b.get(), reference.data(), reference.size(), mode, nullptr, &u);
  Url out(u);
  EXPECT_EQ(u != nullptr, r == GHCLI_OK) << reference;
  return r == GHCLI_OK ? Write(out) : ghcli_result_string(r);
}

const char * const kInvalid = "Invalid argument";
const char * const kUnsupported = "Unsupported feature";

using Pairs = std::vector<std::pair<std::string, std::string>>;

} // namespace

TEST(Url, ItsPartsAreRead) {
  Url u;
  ASSERT_EQ(Parse("HTTPS://Example.COM:8443/a/b;c=1?x=1&y=/?#f/?", &u), GHCLI_OK);
  EXPECT_EQ(u->scheme, GHCLI_SCHEME_HTTPS);
  EXPECT_EQ(u->host_kind, GHCLI_HOST_NAME);
  EXPECT_STREQ(u->host, "example.com") << "[check: url-lowercase]";
  EXPECT_EQ(u->host_len, 11u);
  EXPECT_EQ(u->port, 8443);
  EXPECT_STREQ(u->path, "/a/b;c=1");
  EXPECT_EQ(u->path_len, 8u);
  EXPECT_STREQ(u->query, "x=1&y=/?");
  EXPECT_EQ(u->query_len, 8u);
  EXPECT_STREQ(u->fragment, "f/?");
  EXPECT_EQ(u->fragment_len, 3u);
}

TEST(Url, WhatIsNotWrittenIsMissingAndWhatIsEmptyIsNot) {
  Url u;
  ASSERT_EQ(Parse("http://h", &u), GHCLI_OK);
  EXPECT_EQ(u->port, 80);
  EXPECT_STREQ(u->path, "/");
  EXPECT_EQ(u->query, nullptr);
  EXPECT_EQ(u->fragment, nullptr);
  ASSERT_EQ(Parse("https://h?#", &u), GHCLI_OK);
  EXPECT_EQ(u->port, 443) << "[check: url-https-port]";
  EXPECT_STREQ(u->path, "/");
  ASSERT_NE(u->query, nullptr);
  EXPECT_EQ(u->query_len, 0u);
  ASSERT_NE(u->fragment, nullptr);
  EXPECT_EQ(Write(u), "https://h/?#");
}

TEST(Url, OnlyHttpAndHttps) {
  for (const char * text : {"ftp://h/", "ws://h/", "mailto:a", "file:///x",
           "httpss://h/", "h+t-t.p://h/"}) {
    EXPECT_EQ(Read(text), kUnsupported) << text;
  }
  for (const char * text : {"", "h", "//h/", "/x", "://h/", "1http://h/",
           "ht_tp://h/", "http", "http:", "http:h", "http:/h", "http://",
           "http:///x", "http://?q", "http://:80/"}) {
    EXPECT_EQ(Read(text), kInvalid) << text;
  }
}

// RFC 9110 section 4.2.4.
TEST(Url, UserInformationIsRefused) {
  for (const char * text : {"http://u@h/", "http://u:p@h/", "http://@h/",
           "http://u:80@h/", "http://good.example@evil.example/"}) {
    EXPECT_EQ(Read(text), kInvalid) << text << " [check: url-userinfo]";
  }
  EXPECT_EQ(Read("http://h/u:p@x"), "http://h/u:p@x");
}

TEST(Url, HostNames) {
  const std::string label(63, 'a');
  const std::string longest = label + "." + label + "." + label + "." +
      std::string(61, 'b');
  for (const std::string & host : {std::string("a"), std::string("a.b."),
           std::string("r3---sn-x.example"), std::string("_dmarc.example"),
           std::string("1.example"), std::string("0xg"), std::string("x.0xfg"),
           longest, longest + "."}) {
    EXPECT_EQ(Read("http://" + host), "http://" + host + "/");
  }
  for (const std::string & host : {std::string("."), std::string("a..b"),
           std::string(".a"), std::string("a.."), std::string("a%62"),
           std::string("a b"), std::string("a\\b"), std::string("a\tb"),
           std::string("a,b"), std::string("a;b"), std::string("a!b"),
           std::string("a[b]"), std::string("a\0b", 3), std::string("a\nb")}) {
    EXPECT_EQ(Read("http://" + host + "/"), kInvalid)
        << host << " [check: url-host-octets]";
  }
  EXPECT_EQ(Read("http://" + label + "a/"), kInvalid) << "[check: url-label]";
  EXPECT_EQ(Read("http://" + longest + "b/"), kInvalid) << "[check: url-name]";
}

// A host in Unicode is read as the ASCII name the DNS has for it, and then held
// to every rule a name in ASCII is held to.
TEST(Url, HostsInUnicode) {
  const std::string bucher = "b\xC3\xBC" "cher";
  EXPECT_EQ(Read("http://B\xC3\x9C" "cher.Example/"),
      "http://xn--bcher-kva.example/")
      << "[check: url-host-unicode]";
  // What a name in ASCII may have, one in Unicode may have too.
  EXPECT_EQ(Read("http://" + bucher + ".example./"),
      "http://xn--bcher-kva.example./")
      << "[check: url-host-unicode-dot]";
  EXPECT_EQ(Read("http://_a." + bucher + "/"), "http://_a.xn--bcher-kva/")
      << "[check: url-host-unicode-underscore]";
  EXPECT_EQ(Read("http://a--b.r3---s." + bucher + "/"),
      "http://a--b.r3---s.xn--bcher-kva/")
      << "[check: url-host-unicode-hyphens]";
  // Full-width digits and dots are an address once they are converted.
  Url u;
  ASSERT_EQ(Parse("http://\xEF\xBC\x91\xE3\x80\x82"
                  "2.3.4/",
                &u),
      GHCLI_OK);
  EXPECT_EQ(u->host_kind, GHCLI_HOST_IPV4);
  EXPECT_EQ(std::string(u->host), "1.2.3.4");

  for (const std::string & host : {
           std::string("a\xEF\xBC\x8F" "b"), // a full-width solidus
           std::string("a\xEF\xBC\xA0" "b"), // a full-width @
           std::string("\xEF\xBC\x91\xEF\xBC\x92\xEF\xBC\x97.1"), // 127.1
           std::string("\xC2\xAD"),         // a soft hyphen, and nothing else
           std::string("a.\xC2\xAD.b"),     // an empty label
           std::string("\xCC\x81" "a"),     // a mark in the first place
           std::string("a\xE2\x80\x8D" "b"), // a joiner that joins nothing
           bucher + ".xn--X",               // a label that encodes nothing
           std::string("a\xFF"),           // not UTF-8
       }) {
    EXPECT_EQ(Read("http://" + host + "/"), kInvalid)
        << host << " [check: url-host-unicode-rules]";
  }
  // The lengths are those of the ASCII form.
  std::string label;
  for (int i = 0; i < 57; i++) {
    label += "\xC3\xBC";
  }
  EXPECT_NE(Read("http://" + label + "/"), kInvalid);
  EXPECT_EQ(Read("http://" + label + "\xC3\xBC/"), kInvalid);
  std::string name;
  for (int i = 0; i < 4; i++) {
    name += label + ".";
  }
  EXPECT_EQ(Read("http://" + name + "/"), kInvalid);
}

// What a resolver reads as an address has to be one in its ordinary form.
TEST(Url, HostsThatAreAddresses) {
  Url u;
  ASSERT_EQ(Parse("http://127.0.0.1/", &u), GHCLI_OK);
  EXPECT_EQ(u->host_kind, GHCLI_HOST_IPV4);
  EXPECT_EQ(std::memcmp(u->address, "\x7F\0\0\1", 4), 0);
  for (const char * host : {"127.1", "2130706433", "0x7f.1", "0x7f000001",
           "0177.0.0.1", "127.0.0.01", "1.2.3.256", "1.2.3.4.5", "1.2.3.4.",
           "a.1", "a.0x1", "a.0X1", "0x", "1.2.3", "00.0.0.0"}) {
    EXPECT_EQ(Read(std::string("http://") + host + "/"), kInvalid)
        << host << " [check: url-number-host]";
  }
  ASSERT_EQ(Parse("http://[2001:DB8:0:0::0001]:8080/", &u), GHCLI_OK);
  EXPECT_EQ(u->host_kind, GHCLI_HOST_IPV6);
  EXPECT_STREQ(u->host, "2001:db8::1") << "[check: url-ipv6-form]";
  EXPECT_EQ(u->address[0], 0x20);
  EXPECT_EQ(u->address[15], 1);
  EXPECT_EQ(Write(u), "http://[2001:db8::1]:8080/") << "[check: url-brackets]";
  for (const char * host : {"[]", "[::1", "::1", "[127.0.0.1]", "[::1%25eth0]",
           "[::1%eth0]", "[v1.a]", "[:::1]", "[::1]x", "[1:2:3:4:5:6:7]",
           "[::1]]"}) {
    EXPECT_EQ(Read(std::string("http://") + host + "/"), kInvalid) << host;
  }
  EXPECT_EQ(Read(std::string("http://[::1\0]/", 14)), kInvalid)
      << "[check: url-ipv6-zero]";
}

TEST(Url, Ports) {
  for (const auto & [in, out] : Pairs{{"http://h:80/", "http://h/"},
           {"http://h:443/", "http://h:443/"}, {"https://h:443/", "https://h/"},
           {"https://h:80/", "https://h:80/"}, {"http://h:/", "http://h/"},
           {"http://h:65535/", "http://h:65535/"},
           {"http://h:0008/", "http://h:8/"}, {"http://[::1]:/", "http://[::1]/"}}) {
    EXPECT_EQ(Read(in), out) << "[check: url-port]";
  }
  for (const char * port : {"0", "00", "65536", "4294967376", "8x", "-1", "+1",
           " 80", "80:80", "99999999999999999999"}) {
    EXPECT_EQ(Read(std::string("http://h:") + port + "/"), kInvalid)
        << port << " [check: url-port-range]";
  }
}

TEST(Url, OctetsThatAreNotAllowedAreRefused) {
  for (int c = 0; c < 256; c++) {
    const char o = static_cast<char>(c);
    const bool pchar = o != 0 && std::strchr("-._~!$&'()*+,;=:@/"
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", o);
    const std::string tail = std::string("x") + o + "y";
    EXPECT_EQ(Read("http://h/" + tail) == "http://h/" + tail,
        pchar || o == '?' || o == '#') << c << " [check: url-octets]";
    EXPECT_EQ(Read("http://h/?" + tail) == "http://h/?" + tail,
        pchar || o == '?' || o == '#') << c;
    EXPECT_EQ(Read("http://h/#" + tail) == "http://h/#" + tail,
        pchar || o == '?') << c;
  }
  for (const char * bad : {"%", "%2", "%2g", "%g2", "a%"}) {
    EXPECT_EQ(Read(std::string("http://h/") + bad), kInvalid)
        << bad << " [check: url-percent]";
    EXPECT_EQ(Read(std::string("http://h/?") + bad), kInvalid) << bad;
  }
  EXPECT_EQ(Read("http://h/%2F%c3?%20"), "http://h/%2F%c3?%20");
}

TEST(Url, DotSegmentsAreRemoved) {
  for (const auto & [in, out] : Pairs{{"/a/b/c/./../../g", "/a/g"},
           {"/a/../../c", "/c"}, {"/.", "/"}, {"/..", "/"}, {"/a/.", "/a/"},
           {"/a/..", "/"}, {"/a/b/..", "/a/"}, {"/a//../b", "/a/b"},
           {"/a/%2e%2E/b", "/b"}, {"/a/.%2e/b", "/b"}, {"/%2e/b", "/b"},
           {"/...", "/..."}, {"/.a/..b/c.", "/.a/..b/c."},
           {"/%2ea", "/%2ea"}, {"//..//x", "//x"}, {"/a?/../b", "/a?/../b"}}) {
    EXPECT_EQ(Read("http://h" + in), "http://h" + out)
        << in << " [check: url-dots]";
  }
}

// RFC 3986 section 5.4, every example. A URL here has a "/" where its path
// would be empty, and "g:h" is of a scheme this library does not speak.
TEST(Url, ResolvesTheExamplesOfTheRfc) {
  for (const auto & [in, out] : Pairs{
           {"g", "http://a/b/c/g"}, {"./g", "http://a/b/c/g"},
           {"g/", "http://a/b/c/g/"}, {"/g", "http://a/g"}, {"//g", "http://g/"},
           {"?y", "http://a/b/c/d;p?y"}, {"g?y", "http://a/b/c/g?y"},
           {"#s", "http://a/b/c/d;p?q#s"}, {"g#s", "http://a/b/c/g#s"},
           {"g?y#s", "http://a/b/c/g?y#s"}, {";x", "http://a/b/c/;x"},
           {"g;x", "http://a/b/c/g;x"}, {"g;x?y#s", "http://a/b/c/g;x?y#s"},
           {"", "http://a/b/c/d;p?q"}, {".", "http://a/b/c/"},
           {"./", "http://a/b/c/"}, {"..", "http://a/b/"},
           {"../", "http://a/b/"}, {"../g", "http://a/b/g"},
           {"../..", "http://a/"}, {"../../", "http://a/"},
           {"../../g", "http://a/g"}, {"../../../g", "http://a/g"},
           {"../../../../g", "http://a/g"}, {"/./g", "http://a/g"},
           {"/../g", "http://a/g"}, {"g.", "http://a/b/c/g."},
           {".g", "http://a/b/c/.g"}, {"g..", "http://a/b/c/g.."},
           {"..g", "http://a/b/c/..g"}, {"./../g", "http://a/b/g"},
           {"./g/.", "http://a/b/c/g/"}, {"g/./h", "http://a/b/c/g/h"},
           {"g/../h", "http://a/b/c/h"}, {"g;x=1/./y", "http://a/b/c/g;x=1/y"},
           {"g;x=1/../y", "http://a/b/c/y"},
           {"g?y/./x", "http://a/b/c/g?y/./x"},
           {"g?y/../x", "http://a/b/c/g?y/../x"},
           {"g#s/./x", "http://a/b/c/g#s/./x"},
           {"g#s/../x", "http://a/b/c/g#s/../x"}, {"g:h", kUnsupported},
           // Strictly it is a URL with no host; section 5.4.2 lets an old
           // reader take it as "g".
           {"http:g", kInvalid}}) {
    EXPECT_EQ(Resolve("http://a/b/c/d;p?q", in), out)
        << in << " [check: url-resolve]";
  }
}

TEST(Url, WhatAReferenceKeepsOfItsBase) {
  const std::string base = "https://h:8443/a?q#f";
  EXPECT_EQ(Resolve(base, ""), "https://h:8443/a?q") << "[check: url-base-fragment]";
  EXPECT_EQ(Resolve(base, "?"), "https://h:8443/a?");
  EXPECT_EQ(Resolve(base, "b"), "https://h:8443/b");
  EXPECT_EQ(Resolve(base, "//i"), "https://i/") << "[check: url-base-port]";
  EXPECT_EQ(Resolve(base, "http://i"), "http://i/");
  EXPECT_EQ(Resolve("http://[::1]:81", "x"), "http://[::1]:81/x");
  EXPECT_EQ(Resolve(base, "a:b"), kUnsupported);
  EXPECT_EQ(Resolve(base, "1:b"), kInvalid);
  EXPECT_EQ(Resolve(base, "./1:b"), "https://h:8443/1:b");
  EXPECT_EQ(Resolve(base, "//u@i/"), kInvalid);
}

TEST(Url, ALocationMayHaveSpacesAndOctetsThatAreNotAscii) {
  const std::string base = "http://h/a/b";
  const auto location = GHCLI_REFERENCE_LOCATION;
  EXPECT_EQ(Resolve(base, "x y\xC3\xBC?\xFF #\x80", location),
      "http://h/a/x%20y%C3%BC?%FF%20#%80") << "[check: url-lenient]";
  EXPECT_EQ(Resolve(base, "http://i/x y", location), "http://i/x%20y");
  EXPECT_EQ(Resolve(base, "x y"), kInvalid) << "[check: url-strict]";
  for (const char * text : {"x\\y", "x\ty", "x\x7F", "x\"y", "x<y", "x%y",
           "http://i i/", "\\\\i/x"}) {
    EXPECT_EQ(Resolve(base, text, location), kInvalid)
        << text << " [check: url-lenient-only]";
  }
}

TEST(Url, OriginsAreSchemeHostAndPort) {
  const auto same = [](const char * a, const char * b) {
    Url x;
    Url y;
    EXPECT_EQ(Parse(a, &x), GHCLI_OK);
    EXPECT_EQ(Parse(b, &y), GHCLI_OK);
    EXPECT_EQ(ghcli_url_origin_equal(x.get(), y.get()),
        ghcli_url_origin_equal(y.get(), x.get()));
    return ghcli_url_origin_equal(x.get(), y.get()) != 0;
  };
  EXPECT_TRUE(same("http://h/a?b", "HTTP://H:80/c"));
  EXPECT_TRUE(same("https://h", "https://h:443"));
  EXPECT_TRUE(same("http://[::1]", "http://[0:0::1]"));
  EXPECT_FALSE(same("http://h:443", "https://h")) << "[check: url-origin-scheme]";
  EXPECT_FALSE(same("http://h", "http://h:81")) << "[check: url-origin-port]";
  EXPECT_FALSE(same("http://h", "http://i")) << "[check: url-origin-host]";
  EXPECT_FALSE(same("http://h", "http://h."));
  EXPECT_FALSE(same("http://h", "http://hh"));
  Url u;
  ASSERT_EQ(Parse("http://h", &u), GHCLI_OK);
  EXPECT_FALSE(ghcli_url_origin_equal(u.get(), nullptr));
  EXPECT_FALSE(ghcli_url_origin_equal(nullptr, u.get()));
  EXPECT_FALSE(ghcli_url_origin_equal(nullptr, nullptr));
}

TEST(Url, WritingLeavesOutWhatIsAskedAndNeverCutsShort) {
  Url u;
  ASSERT_EQ(Parse("http://h:81/p?secret#f", &u), GHCLI_OK);
  EXPECT_EQ(Write(u, GHCLI_URL_NO_FRAGMENT), "http://h:81/p?secret");
  EXPECT_EQ(Write(u, GHCLI_URL_NO_QUERY), "http://h:81/p")
      << "[check: url-no-query]";
  EXPECT_EQ(Write(u, GHCLI_URL_NO_QUERY | GHCLI_URL_NO_FRAGMENT), "http://h:81/p");
  const std::string whole = Write(u);
  for (size_t size = 0; size <= whole.size(); size++) {
    std::vector<char> buffer(size, 'x');
    size_t n = 0;
    EXPECT_EQ(ghcli_url_write(u.get(), 0, buffer.data(), size, &n), GHCLI_ERR_LIMIT);
    EXPECT_EQ(n, whole.size());
    if (size > 0) {
      EXPECT_EQ(buffer[0], '\0') << "[check: url-write-cut]";
    }
  }
  char host[16];
  size_t n = 0;
  EXPECT_EQ(ghcli_url_write_host(u.get(), host, sizeof host, &n), GHCLI_OK);
  EXPECT_STREQ(host, "h:81");
  EXPECT_EQ(n, 4u);
  EXPECT_EQ(ghcli_url_write_host(u.get(), host, 4, nullptr), GHCLI_ERR_LIMIT);
}

TEST(Url, HowLongItMayBe) {
  const std::string start = "http://h/";
  const std::string most = start + std::string(GHCLI_URL_MAX - start.size(), 'a');
  EXPECT_EQ(Read(most), most);
  EXPECT_EQ(Read(most + "a"), "Limit exceeded");
  // Too long as it was given, though not once its dots are removed.
  std::string dots = start;
  while (dots.size() <= GHCLI_URL_MAX) {
    dots += "./";
  }
  EXPECT_EQ(Read(dots), "Limit exceeded") << "[check: url-long]";
  // Encoded, or with the base before it, it is longer than it was given.
  EXPECT_EQ(Resolve("http://h/", std::string(30000, ' '), GHCLI_REFERENCE_LOCATION),
      "Limit exceeded") << "[check: url-long-encoded]";
}

TEST(Url, ArgumentsThatAreWrongAndMemoryThatRunsOut) {
  GHCLI_Url * u = nullptr;
  EXPECT_EQ(ghcli_url_parse(nullptr, 0, nullptr, &u), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_url_parse("http://h", 8, nullptr, nullptr), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_url_resolve(nullptr, "", 0, GHCLI_REFERENCE_STRICT, nullptr, &u),
      GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_url_write(nullptr, 0, nullptr, 0, nullptr), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_url_write_host(nullptr, nullptr, 0, nullptr), GHCLI_ERR_INVALID);
  ghcli_url_free(nullptr);
  counting_allocator::Counting memory;
  memory.fail_at = 0;
  EXPECT_EQ(ghcli_url_parse("http://h", 8, &memory.allocator, &u), GHCLI_ERR_OOM);
  EXPECT_EQ(u, nullptr);
  memory.fail_at = -1;
  // Refused after it was allocated: nothing stays behind.
  EXPECT_EQ(ghcli_url_parse("http://h/ ", 10, &memory.allocator, &u),
      GHCLI_ERR_INVALID);
  EXPECT_EQ(memory.in_use, 0u) << "[check: url-leak]";
  ASSERT_EQ(ghcli_url_parse("http://h", 8, &memory.allocator, &u), GHCLI_OK);
  EXPECT_EQ(ghcli_url_resolve(u, "", 0, GHCLI_REFERENCE_STRICT, nullptr, nullptr),
      GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_url_resolve(u, nullptr, 0, GHCLI_REFERENCE_STRICT, nullptr, &u),
      GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_url_write(u, 4, nullptr, 0, nullptr), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_url_write(u, 0, nullptr, 5, nullptr), GHCLI_ERR_INVALID);
  ghcli_url_free(u);
  EXPECT_EQ(memory.in_use, 0u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

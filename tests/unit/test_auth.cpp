/**
 * @file
 *
 * Authentication without a connection: challenges, Digest, and the store.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <cstring>
#include <string>
#include <vector>

#include "../../src/auth/auth.h"
#include "counting_allocator.h"

namespace {

struct Url {
  GHCLI_Url * u = nullptr;
  explicit Url(const std::string & s) {
    EXPECT_EQ(ghcli_url_parse(s.data(), s.size(), nullptr, &u), GHCLI_OK) << s;
  }
  ~Url() {
    ghcli_url_free(u);
  }
};

struct Fields {
  GHTTP_Headers * h = nullptr;
  Fields(const char * name, const std::vector<std::string> & values) {
    EXPECT_EQ(ghttp_headers_create(nullptr, &h), GHTTP_OK);
    for (const std::string & v : values) {
      EXPECT_EQ(ghttp_headers_add(h, name, v.c_str()), GHTTP_OK) << v;
    }
  }
  ~Fields() {
    ghttp_headers_destroy(h);
  }
};

struct Read {
  GHCLI_Challenges c;
  explicit Read(const std::vector<std::string> & values) {
    Fields f("WWW-Authenticate", values);
    EXPECT_EQ(
        ghcli_challenges_read(f.h, "www-authenticate", ghcli_allocator_default(), &c),
        GHCLI_OK);
  }
  ~Read() {
    ghcli_challenges_free(&c);
  }
  std::string text() const {
    std::string s;
    for (size_t i = 0; i < c.count; i++) {
      s += (i ? "; " : "") + std::string(c.list[i].scheme);
      if (c.list[i].token68 != nullptr) {
        s += "(" + std::string(c.list[i].token68) + ")";
      }
      for (size_t k = 0; k < c.list[i].count; k++) {
        const GHCLI_AuthParam & p = c.params[c.list[i].first + k];
        s += " " + std::string(p.name) + "=" + p.value;
      }
    }
    return s;
  }
};

std::string read(const std::vector<std::string> & values) {
  return Read(values).text();
}

// A store, a place that is asked, and the last answer.
struct Store {
  GHCLI_Credentials * s = nullptr;
  Url at;
  GHCLI_AuthAsk ask{};
  GHCLI_AuthAnswer answer{};
  uint64_t space = 0;
  explicit Store(const std::string & url = "https://a.example/docs/index.html") : at(url) {
    EXPECT_EQ(ghcli_credentials_create(nullptr, &s), GHCLI_OK);
    ask = ask_of(at);
  }
  ~Store() {
    ghcli_auth_answer_clear(&answer);
    ghcli_credentials_release(s);
  }
  static GHCLI_AuthAsk ask_of(const Url & u) {
    GHCLI_AuthAsk a{};
    a.url = u.u;
    a.method = "GET";
    a.method_len = 3;
    a.target = u.u->path;
    a.target_len = u.u->path_len;
    return a;
  }
  GHCLI_Credential credential(const char * name, const char * password,
      const char * token = nullptr, const char * realm = nullptr) const {
    GHCLI_Credential c{};
    c.origin = at.u;
    c.username = name;
    c.password = password;
    c.token = token;
    c.realm = realm;
    return c;
  }
  void add(const GHCLI_Credential & c) {
    EXPECT_EQ(ghcli_credentials_add(s, &c), GHCLI_OK);
  }
  std::string say(uint64_t which, const GHCLI_AuthAsk & a) {
    ghcli_auth_answer_clear(&answer);
    const int would = ghcli_credentials_would(s, &a, which);
    EXPECT_EQ(
        ghcli_credentials_answer(s, &a, which, ghcli_allocator_default(), &answer),
        GHCLI_OK);
    EXPECT_EQ(would != 0, answer.value != nullptr);
    return answer.value ? std::string(answer.value, answer.len) : "";
  }
  // What a challenge is answered with.
  std::string challenged(const std::vector<std::string> & values, int stale_only = 0,
      bool as_refused = false) {
    Read c(values);
    GHCLI_AuthAnswer nothing{};
    EXPECT_EQ(ghcli_credentials_choose(
                  s, &ask, &c.c, as_refused ? &answer : &nothing, stale_only, &space),
        GHCLI_OK);
    return space ? say(space, ask) : "";
  }
  // What is sent to a place without being asked.
  std::string unasked(const std::string & url) {
    Url u(url);
    return say(0, ask_of(u));
  }
};

// One value of an answer, as it is written.
std::string part(const std::string & answer, const std::string & name) {
  const size_t at = answer.find(" " + name + "=");
  if (at == std::string::npos) {
    return "";
  }
  const size_t from = at + name.size() + 2;
  return answer.substr(from, answer.find(',', from) - from);
}

const char DIGEST[] = "Digest realm=\"r\", qop=\"auth\", algorithm=SHA-256, nonce=\"n1\"";

} // namespace

TEST(Challenge, AFieldIsAListOfThem) {
  EXPECT_EQ(read({}), "");
  EXPECT_EQ(read({"Basic"}), "basic");
  EXPECT_EQ(read({"Basic realm=\"a \\\"b\\\\ c\""}), "basic realm=a \"b\\ c")
      << "[check: challenge-quoted]";
  EXPECT_EQ(read({"Basic realm=\"x, y=z\", charset=\"UTF-8\""}),
      "basic realm=x, y=z charset=UTF-8");
  EXPECT_EQ(read({"NEWAUTH Realm = \"apps\" , type=1 , title=\"Log in\", Basic realm=simple"}),
      "newauth realm=apps type=1 title=Log in; basic realm=simple")
      << "[check: challenge-next]";
  EXPECT_EQ(read({"Negotiate, Digest realm=\"r\""}), "negotiate; digest realm=r");
  EXPECT_EQ(read({"Negotiate YWJj==, Basic realm=\"\""}), "negotiate(YWJj==); basic realm=")
      << "[check: challenge-token68]";
  EXPECT_EQ(read({",, Basic ,, realm=a ,", "Bearer"}), "basic realm=a; bearer");
  EXPECT_EQ(read({"Basic realm=a,,, x=y ,"}), "basic realm=a x=y");
  EXPECT_EQ(read({"Basic realm=\"\xC3\xA9\""}), "basic realm=\xC3\xA9");
}

TEST(Challenge, WhatIsBrokenIsLeftOut) {
  for (const char * bad : {"Basic realm=\"open", "Basic realm=\"a\" x=y", "Basic realm=\"a\\",
           "Basic @", "Basic realm=a, @", "=a", "Basic realm=a b", "Basic;x"}) {
    EXPECT_EQ(read({bad, "Bearer realm=ok"}), "bearer realm=ok")
        << bad << " [check: challenge-broken]";
  }
  EXPECT_EQ(read({"Basic realm=a, REALM=b, Bearer realm=c"}), "bearer realm=c")
      << "[check: challenge-twice]";
}

TEST(Challenge, ThereIsAnEndToThem) {
  std::string many;
  for (int i = 0; i < 100; i++) {
    many += "S" + std::to_string(i) + ",";
  }
  EXPECT_EQ(Read({many}).c.count, GHCLI_CHALLENGES_MAX);
  std::string params = "Digest realm=r";
  for (int i = 0; i < 200; i++) {
    params += ", p" + std::to_string(i) + "=v";
  }
  EXPECT_EQ(read({params, "Basic realm=ok"}), "basic realm=ok");
}

TEST(Challenge, WhatAnApplicationIsTold) {
  Read r({"Negotiate, Basic realm=\"b\", Bearer scope=\"read write\", error=\"invalid_token\"",
      "Digest realm=d, nonce=n, qop=auth", "Digest realm=d, nonce=n, qop=auth, algorithm=SHA-256",
      "Digest realm=d, nonce=n, algorithm=SHA-256", "Digest realm=d, nonce=n, algorithm=NEW"});
  GHCLI_Challenge out[GHCLI_CHALLENGES_MAX];
  const size_t n = ghcli_challenges_tell(&r.c, out);
  std::string s;
  for (size_t i = 0; i < n; i++) {
    s += std::string(ghcli_auth_scheme_string(out[i].scheme)) + ":" + out[i].realm + ":" +
        (out[i].scope ? out[i].scope : "-") + ":" + (out[i].error ? out[i].error : "-") + ":" +
        std::to_string(out[i].old_digest) + " ";
  }
  EXPECT_EQ(s, "basic:b:-:-:0 bearer::read write:invalid_token:0 digest:d:-:-:1 "
               "digest:d:-:-:0 digest:d:-:-:1 ")
      << "[check: challenge-told]";
}

// The first of each is RFC 7616's, section 3.9.1; the others were computed with Python's
// hashlib from section 3.4.
TEST(Digest, KnownAnswers) {
  GHCLI_DigestFacts f{};
  f.username = "Mufasa";
  f.realm = "http-auth@example.org";
  f.password = "Circle of Life";
  f.nonce = "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v";
  f.cnonce = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ";
  f.nc = 1;
  f.method = "GET";
  f.method_len = 3;
  f.target = "/dir/index.html";
  f.target_len = 15;
  f.body = reinterpret_cast<const uint8_t *>("content");
  f.body_len = 7;
  struct Case {
    GHCLI_DigestHash hash;
    int session;
    GHCLI_DigestQop qop;
    const char * response;
    const char * rspauth;
  };
  const Case cases[] = {
      {GHCLI_DIGEST_MD5, 0, GHCLI_DIGEST_AUTH, "8ca523f5e9506fed4657c9700eebdbec",
          "9b712497bc9f91499fbcca1dfc5f09a5"},
      {GHCLI_DIGEST_MD5, 1, GHCLI_DIGEST_AUTH, "e783283f46242139c486a698fec7211d",
          "b9bdf5673282d64412df46ad40660539"},
      {GHCLI_DIGEST_MD5, 0, GHCLI_DIGEST_NO_QOP, "7b2cc3b30e75b4777ea31027084363fd",
          "0ce41fdcf28d7cea59b4fc9db4714a38"},
      {GHCLI_DIGEST_SHA256, 0, GHCLI_DIGEST_AUTH,
          "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1",
          "86d3b25618d41854ca5039a5d7e53ff6355d5134a9b1fb088a78ac3c462195a0"},
      {GHCLI_DIGEST_SHA256, 1, GHCLI_DIGEST_AUTH,
          "2fd51b3a77ad75bad6afad6003e818d767133c46d9e2749e7f5232ae1ea3efd7",
          "d4ad609d150eafce2281da5c3179878fdb37e6a16021272f4bed1a082f5c2324"},
      {GHCLI_DIGEST_SHA256, 0, GHCLI_DIGEST_AUTH_INT,
          "aa440a49ae41e1166233af4ce6ddfd50f9fd61b4b4ad5186dae9b697c6682d94", ""},
      {GHCLI_DIGEST_SHA512_256, 0, GHCLI_DIGEST_AUTH,
          "430d05014cecc49cab6fbe03176d41a1da86cbfe24a16580e22aaad928d960d0",
          "c8f9593a4f49b95ce2c483cc3222ecd360a5c6ec52ca24a530b0aac18478de8c"},
      {GHCLI_DIGEST_SHA512_256, 1, GHCLI_DIGEST_AUTH_INT, nullptr, ""}};
  for (const Case & c : cases) {
    char response[GHCLI_DIGEST_HEX], rspauth[GHCLI_DIGEST_HEX];
    f.hash = c.hash;
    f.session = c.session;
    f.qop = c.qop;
    ghcli_digest_compute(&f, response, rspauth);
    if (c.response != nullptr) {
      EXPECT_STREQ(response, c.response)
          << c.hash << c.session << c.qop << " [check: digest-response]";
    }
    EXPECT_STREQ(rspauth, c.rspauth) << c.hash << c.session << c.qop;
  }
}

// Section 3.9.2 names SHA-512/256 and shows the first half of SHA-512, which is another
// function (FIPS 180-4 section 5.3.6); the values here are of the one that is named.
TEST(Digest, AHashedNameThatIsNotAscii) {
  const char name[] = "J\xC3\xA4s\xC3\xB8n Doe";
  char hashed[GHCLI_DIGEST_HEX], response[GHCLI_DIGEST_HEX], rspauth[GHCLI_DIGEST_HEX];
  ghcli_digest_userhash(GHCLI_DIGEST_SHA512_256, name, "api@example.org", hashed);
  EXPECT_STREQ(hashed, "793263caabb707a56211940d90411ea4a575adeccb7e360aeb624ed06ece9b0b");
  GHCLI_DigestFacts f{};
  f.hash = GHCLI_DIGEST_SHA512_256;
  f.qop = GHCLI_DIGEST_AUTH;
  f.username = name;
  f.realm = "api@example.org";
  f.password = "Secret, or not?";
  f.nonce = "5TsQWLVdgBdmrQ0XsxbDODV+57QdFR34I9HAbC/RVvkK";
  f.cnonce = "NTg6RKcb9boFIAS3KrFK9BGeh+iDa/sm6jUMp2wds69v";
  f.nc = 1;
  f.method = "GET";
  f.method_len = 3;
  f.target = "/doe.json";
  f.target_len = 9;
  ghcli_digest_compute(&f, response, rspauth);
  EXPECT_STREQ(
      response, "3798d4131c277846293534c3edc11bd8a5e4cdcbff78b05db9d95eeb1cec68a5");
}

TEST(Credentials, WhatCanBeAdded) {
  Store t;
  struct Case {
    const char * name;
    const char * password;
    const char * token;
    GHCLI_Result result;
  };
  const Case cases[] = {{nullptr, nullptr, nullptr, GHCLI_ERR_INVALID},
      {"a", nullptr, nullptr, GHCLI_ERR_INVALID}, {"a", "", nullptr, GHCLI_OK},
      {"a\n", "b", nullptr, GHCLI_ERR_INVALID}, {"a", "b\x7F", nullptr, GHCLI_ERR_INVALID},
      {"a", "\xFF", nullptr, GHCLI_ERR_INVALID}, {nullptr, nullptr, "a b", GHCLI_ERR_INVALID},
      {nullptr, nullptr, "", GHCLI_ERR_INVALID}, {nullptr, nullptr, "==", GHCLI_ERR_INVALID},
      {nullptr, nullptr, "a=b", GHCLI_ERR_INVALID}, {nullptr, nullptr, "aZ9-._~+/==", GHCLI_OK}};
  for (const Case & c : cases) {
    const GHCLI_Credential k = t.credential(c.name, c.password, c.token);
    EXPECT_EQ(ghcli_credentials_add(t.s, &k), c.result)
        << (c.name ? c.name : "-") << " " << (c.token ? c.token : "-")
        << " [check: credential-checked]";
  }
  GHCLI_Credential k = t.credential("a", "b");
  k.origin = nullptr;
  EXPECT_EQ(ghcli_credentials_add(t.s, &k), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_credentials_remove(t.s, nullptr, nullptr), 1u) << "each took the other's place";
  EXPECT_EQ(ghcli_credentials_remove(t.s, nullptr, nullptr), 0u);
}

TEST(Credentials, ThereAreOnlySoMany) {
  Store t;
  for (unsigned i = 0; i < GHCLI_CREDENTIALS_MAX; i++) {
    t.add(t.credential("a", "b", nullptr, std::to_string(i).c_str()));
  }
  GHCLI_Credential more = t.credential("a", "b", nullptr, "more");
  EXPECT_EQ(ghcli_credentials_add(t.s, &more), GHCLI_ERR_LIMIT)
      << "[check: credentials-bounded]";
  t.add(t.credential("a", "c", nullptr, "7"));
  EXPECT_EQ(ghcli_credentials_remove(t.s, t.at.u, "7"), 1u);
  EXPECT_EQ(ghcli_credentials_add(t.s, &more), GHCLI_OK);
}

// RFC 7617 sections 2 and 2.1.
TEST(Credentials, Basic) {
  Store t;
  t.add(t.credential("Aladdin", "open sesame"));
  EXPECT_EQ(t.challenged({"Basic realm=\"WallyWorld\""}), "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
  t.add(t.credential("test", "123\xC2\xA3"));
  EXPECT_EQ(t.challenged({"Basic realm=\"foo\", charset=\"UTF-8\""}), "Basic dGVzdDoxMjPCow==");
  // The same letter in two ways: composed when the server says so, else as it was given.
  t.add(t.credential("e\xCC\x81", "p"));
  EXPECT_EQ(t.challenged({"Basic realm=\"foo\", charset=\"utf-8\""}), "Basic w6k6cA==")
      << "[check: basic-composed]";
  EXPECT_EQ(t.challenged({"Basic realm=\"foo\""}), "Basic ZcyBOnA=");
  t.add(t.credential("a:b", "p"));
  EXPECT_EQ(t.challenged({"Basic realm=\"foo\""}), "") << "[check: basic-colon]";
}

TEST(Credentials, BasicIsSentUnaskedBelowWhereItWasAsked) {
  Store t; // section 2.2, with its examples
  t.add(t.credential("a", "b"));
  EXPECT_EQ(t.unasked("https://a.example/docs/"), "");
  const std::string answer = t.challenged({"Basic realm=\"r\""});
  EXPECT_NE(answer, "");
  EXPECT_EQ(t.unasked("https://a.example/docs/"), answer);
  EXPECT_EQ(t.unasked("https://a.example/docs/test.doc"), answer);
  EXPECT_EQ(t.unasked("https://a.example/docs/?page=1"), answer);
  EXPECT_EQ(t.unasked("https://a.example/other/"), "") << "[check: basic-place]";
  EXPECT_EQ(t.unasked("http://a.example/docs/"), "") << "[check: credential-scheme]";
  EXPECT_EQ(t.unasked("https://a.example:444/docs/"), "") << "[check: credential-port]";
  EXPECT_EQ(t.unasked("https://b.example/docs/"), "");
  ghcli_credentials_refuse(t.s, &t.answer);
  (void)t.unasked("https://a.example/docs/");
  ghcli_credentials_refuse(t.s, &t.answer);
  EXPECT_EQ(t.unasked("https://a.example/docs/"), "") << "[check: refused-not-again]";
}

TEST(Credentials, SentAheadWhenThatIsWished) {
  Store t;
  GHCLI_Credential c = t.credential("a", "b");
  c.ahead = 1;
  t.add(c);
  EXPECT_EQ(t.unasked("https://a.example/other"), "Basic YTpi");
  c.token = "tok";
  t.add(c);
  EXPECT_EQ(t.unasked("https://a.example/other"), "Bearer tok");
  EXPECT_EQ(t.unasked("https://b.example/other"), "");
}

TEST(Credentials, TheStrongestIsPicked) {
  const std::string basic = "Basic realm=r", bearer = "Bearer realm=r",
                    head = "Digest realm=r, nonce=n, qop=auth, algorithm=";
  const std::string md5 = head + "MD5", sha = head + "SHA-256", sha512 = head + "SHA-512-256";
  const std::vector<std::string> all = {basic, md5, bearer, sha, sha512};
  struct Case {
    const char * url;
    std::vector<std::string> offered;
    const char * token;
    int old;
    std::string picked;
  };
  const Case cases[] = {{"https://a.example/", all, "t", 1, "SHA-512-256"},
      {"https://a.example/", {basic, md5, bearer, sha}, "t", 1, "SHA-256"},
      {"https://a.example/", {basic, md5, bearer}, "t", 1, "Bearer"},
      {"https://a.example/", {md5, bearer, basic}, nullptr, 1, "Basic"},
      {"http://a.example/", {md5, bearer, basic}, nullptr, 1, "MD5"},
      {"https://a.example/", {md5}, nullptr, 1, "MD5"},
      {"https://a.example/", {md5}, nullptr, 0, ""},
      {"https://a.example/", {"Digest realm=r, nonce=n, algorithm=SHA-256"}, nullptr, 0, ""},
      {"https://a.example/", {"Digest realm=r, nonce=n, algorithm=SHA-256"}, nullptr, 1,
          "SHA-256"},
      {"https://a.example/", {"Digest realm=r, nonce=n, qop=other"}, nullptr, 1, ""},
      {"https://a.example/", {"Digest realm=r, qop=auth"}, nullptr, 1, ""}};
  for (const Case & c : cases) {
    Store t(c.url);
    GHCLI_Credential k = t.credential("a", "b", c.token);
    k.allow_old_digest = c.old;
    t.add(k);
    const std::string s = t.challenged(c.offered);
    const std::string picked =
        s.rfind("Digest", 0) == 0 ? part(s, "algorithm") : s.substr(0, s.find(' '));
    EXPECT_EQ(picked, c.picked) << c.url << " " << c.offered[0] << " [check: strongest]";
  }
}

TEST(Credentials, ForTheRealmTheyAreFor) {
  Store t;
  t.add(t.credential("any", "x"));
  t.add(t.credential("one", "x", nullptr, "One"));
  EXPECT_EQ(part(t.challenged({"Digest realm=One, nonce=n, qop=auth, algorithm=SHA-256"}),
                "username"),
      "\"one\"")
      << "[check: own-realm]";
  EXPECT_EQ(part(t.challenged({"Digest realm=one, nonce=n, qop=auth, algorithm=SHA-256"}),
                "username"),
      "\"any\"");
  EXPECT_EQ(ghcli_credentials_remove(t.s, t.at.u, nullptr), 1u);
  EXPECT_EQ(t.challenged({"Basic realm=one"}), "");
}

TEST(Credentials, DigestIsWrittenAsServersReadIt) {
  Store t;
  t.add(t.credential("a \"b\\", "p"));
  const std::string s = t.challenged({"Digest realm=\"the \\\"r\\\"\", qop=\"auth-int, auth\", "
                                      "algorithm=sha-256, nonce=\"n1\", opaque=\"o\\\\p\""});
  EXPECT_EQ(s.substr(0, 7), "Digest ");
  EXPECT_EQ(part(s, "realm"), "\"the \\\"r\\\"\"");
  EXPECT_NE(s.find("username=\"a \\\"b\\\\\", "), std::string::npos)
      << s << "[check: digest-quoted]";
  EXPECT_EQ(part(s, "uri"), "\"/docs/index.html\"");
  EXPECT_EQ(part(s, "algorithm"), "SHA-256");
  EXPECT_EQ(part(s, "nonce"), "\"n1\"");
  EXPECT_EQ(part(s, "nc"), "00000001");
  EXPECT_EQ(part(s, "qop"), "auth");
  EXPECT_EQ(part(s, "cnonce").size(), 34u);
  EXPECT_EQ(part(s, "opaque"), "\"o\\\\p\"");
  EXPECT_EQ(part(s, "response").size(), 66u);
  EXPECT_EQ(part(s, "userhash"), "");
  EXPECT_EQ(s.find("domain"), std::string::npos);
  t.add(t.credential("J\xC3\xA4s", "p"));
  EXPECT_NE(t.challenged({DIGEST}).find("Digest username*=UTF-8''J%C3%A4s, "), std::string::npos)
      << "[check: digest-encoded-name]";
  const std::string hashed = t.challenged({std::string(DIGEST) + ", userhash=true"});
  EXPECT_EQ(part(hashed, "userhash"), "true");
  EXPECT_EQ(hashed.find("%C3"), std::string::npos) << "[check: digest-userhash]";
  EXPECT_EQ(hashed.find("Digest username=\""), 0u);
}

TEST(Credentials, DigestCountsItsAnswers) {
  Store t;
  t.add(t.credential("a", "b"));
  const std::string one = t.challenged({DIGEST});
  const std::string two = t.unasked("https://a.example/elsewhere");
  EXPECT_EQ(part(two, "nc"), "00000002") << "[check: digest-count]";
  EXPECT_NE(part(two, "cnonce"), part(one, "cnonce")) << "[check: digest-cnonce]";
  // A new nonce for the same realm starts over, and a request that is about to answer the
  // old one answers this.
  const uint64_t before = t.space;
  const std::string three =
      t.challenged({"Digest realm=\"r\", qop=\"auth\", algorithm=SHA-256, nonce=\"n2\""});
  EXPECT_EQ(t.space, before) << "[check: space-kept]";
  EXPECT_EQ(part(three, "nonce") + part(three, "nc"), "\"n2\"00000001");
  // Of a session the first cnonce is part of the key.
  const std::string s1 = t.challenged({"Digest realm=s, qop=auth, algorithm=SHA-256-sess, nonce=n"});
  const std::string s2 = t.say(t.space, t.ask);
  EXPECT_EQ(part(s1, "algorithm"), "SHA-256-sess");
  EXPECT_EQ(part(s1, "cnonce"), part(s2, "cnonce")) << "[check: digest-session]";
  EXPECT_EQ(part(s2, "nc"), "00000002");
}

TEST(Credentials, DigestGoesWhereItsDomainSays) {
  Store t;
  t.add(t.credential("a", "b"));
  EXPECT_NE(t.challenged({std::string(DIGEST) + ", domain=\"/x /y/z  https://a.example/abs "
                                                "https://b.example/ ../up\""}),
      "")
      << "to the one that was asked in any case";
  for (const char * in : {"/x", "/x/1", "/y/z", "/abs/1", "/up"}) {
    EXPECT_NE(t.unasked(std::string("https://a.example") + in), "") << in;
  }
  for (const char * out : {"/", "/y", "/docs/index.html"}) {
    EXPECT_EQ(t.unasked(std::string("https://a.example") + out), "")
        << out << " [check: digest-domain]";
  }
  EXPECT_EQ(t.unasked("https://b.example/"), "");
}

TEST(Credentials, OnlyAnAgedNonceIsAnsweredTwice) {
  Store t;
  t.add(t.credential("a", "b"));
  EXPECT_NE(t.challenged({DIGEST}), "");
  EXPECT_EQ(t.challenged({DIGEST, "Basic realm=r"}, 1, true), "") << "[check: digest-aged]";
  EXPECT_NE(t.challenged({std::string(DIGEST) + ", stale=TRUE"}, 1, true), "");
  // What went unasked and was refused is not said again; Digest had another nonce.
  EXPECT_NE(t.challenged({"Basic realm=r"}), "");
  EXPECT_EQ(t.challenged({"Basic realm=r"}, 0, true), "") << "[check: basic-refused-once]";
}

TEST(Credentials, IntegrityNeedsTheContent) {
  Store t;
  t.add(t.credential("a", "b"));
  const std::string only = "Digest realm=r, qop=auth-int, algorithm=SHA-256, nonce=n";
  EXPECT_EQ(part(t.challenged({only}), "qop"), "auth-int");
  t.ask.streams = 1;
  EXPECT_EQ(t.challenged({only}), "");
  EXPECT_EQ(t.space, 0u) << "[check: digest-int-streamed] it is not picked in vain";
  EXPECT_EQ(t.say(t.space, t.ask), "");
}

TEST(Credentials, AServerProvesItselfAndGivesTheNextNonce) {
  Store t;
  t.add(t.credential("a", "b"));
  auto learn = [&](const std::string & info) {
    Fields f("Authentication-Info", {info});
    return ghcli_credentials_learn(t.s, &t.answer, f.h, "authentication-info");
  };
  const std::string s = t.challenged({DIGEST});
  const std::string same = "cnonce=" + part(s, "cnonce") + ", nc=00000001, qop=auth, ";
  const std::string proof = "rspauth=\"" + std::string(t.answer.rspauth) + "\"";
  EXPECT_EQ(std::strlen(t.answer.rspauth), 64u);
  EXPECT_EQ(learn(same + proof), GHCLI_OK);
  EXPECT_EQ(learn("qop=auth"), GHCLI_OK);
  EXPECT_EQ(learn("not even that"), GHCLI_OK);
  EXPECT_EQ(learn(same + "rspauth=\"" + std::string(64, '0') + "\""), GHCLI_ERR_CORRUPT)
      << "[check: digest-proof]";
  EXPECT_EQ(learn(same + "rspauth=\"\""), GHCLI_ERR_CORRUPT);
  EXPECT_EQ(learn("cnonce=\"x\", nc=00000001, qop=auth, " + proof), GHCLI_ERR_CORRUPT)
      << "[check: digest-proof-cnonce]";
  EXPECT_EQ(learn("cnonce=" + part(s, "cnonce") + ", nc=00000002, " + proof), GHCLI_ERR_CORRUPT);
  EXPECT_EQ(learn("nextnonce=\"n9\""), GHCLI_OK);
  const std::string next = t.unasked("https://a.example/");
  EXPECT_EQ(part(next, "nonce") + part(next, "nc"), "\"n9\"00000001")
      << "[check: digest-nextnonce]";
}

TEST(Credentials, OldPlacesAreForgotten) {
  Store t;
  t.add(t.credential("a", "b"));
  for (int i = 0; i < 20; i++) {
    EXPECT_NE(t.challenged({"Basic realm=\"" + std::to_string(i) + "\""}), "");
  }
  const uint64_t last = t.space;
  EXPECT_NE(t.say(last, t.ask), "");
  EXPECT_NE(t.say(last - 7, t.ask), "");
  EXPECT_EQ(t.say(last - 8, t.ask), "") << "[check: spaces-bounded]";
}

TEST(Credentials, EveryAllocationMayFail) {
  bool whole = false;
  for (long at = 0; !whole; at++) {
    ASSERT_LT(at, 200);
    counting_allocator::Counting memory;
    memory.fail_at = at;
    Url u("https://a.example/x/y");
    const GHCLI_AuthAsk ask = Store::ask_of(u);
    Fields asked("WWW-Authenticate",
        {std::string(DIGEST) + ", domain=\"/a /b https://a.example/c\", opaque=o"});
    Fields info("Authentication-Info", {"nextnonce=\"next\""});
    GHCLI_Credentials * s = nullptr;
    GHCLI_Challenges c{};
    c.allocator = &memory.allocator;
    GHCLI_AuthAnswer a{};
    uint64_t space = 0;
    GHCLI_Credential k{};
    k.origin = u.u;
    k.username = "a";
    k.password = "b";
    GHCLI_Result r = ghcli_credentials_create(&memory.allocator, &s);
    r = r ? r : ghcli_credentials_add(s, &k);
    r = r ? r : ghcli_challenges_read(asked.h, "www-authenticate", &memory.allocator, &c);
    r = r ? r : ghcli_credentials_choose(s, &ask, &c, &a, 0, &space);
    r = r ? r : ghcli_credentials_answer(s, &ask, space, &memory.allocator, &a);
    r = r ? r : ghcli_credentials_learn(s, &a, info.h, "authentication-info");
    whole = r == GHCLI_OK;
    EXPECT_TRUE(whole || r == GHCLI_ERR_OOM) << at << " " << r;
    EXPECT_TRUE(!whole || a.value != nullptr);
    ghcli_auth_answer_clear(&a);
    ghcli_challenges_free(&c);
    ghcli_credentials_release(s);
    EXPECT_EQ(memory.allocations.load(), memory.frees.load()) << at << " [check: auth-leak]";
    EXPECT_EQ(memory.Damaged(), 0u) << at;
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

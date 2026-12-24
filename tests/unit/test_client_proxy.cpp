/**
 * @file
 *
 * Requests through proxies, over sockets: what each of them is sent, what fails and whose
 * fault it is said to be, and which connections are shared.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-client/http-client.h>

#include <cstdlib>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "../../src/client/internal.h"
#include "client_world.h"
#include "counting_allocator.h"
#include "environment.h"
#include "proxy_side.h"

using namespace page;

namespace {

const std::string BASIC = "Basic realm=\"r\"";
const std::string DIGEST =
    "Digest realm=\"r\", qop=\"auth\", algorithm=SHA-256, nonce=\"n1\"";

std::string response(const std::string & status, const std::string & fields = "",
    const std::string & content = "") {
  return "HTTP/1.1 " + status + "\r\n" + fields +
      "Content-Length: " + std::to_string(content.size()) + "\r\n\r\n" + content;
}

std::string unknown(const std::string & challenge, const std::string & fields = "") {
  return response("407 Who", "Proxy-Authenticate: " + challenge + "\r\n" + fields, "who?");
}

// Lets by whoever has the one answer.
std::function<std::string(const Asked &)> wants(const std::string & answer = "Basic YTpi") {
  return [=](const Asked & a) {
    return value(a, "Proxy-Authorization") == answer ? "" : unknown(BASIC);
  };
}

GHCLI_ClientConfig through(const Chain & chain) {
  GHCLI_ClientConfig c = config();
  c.proxy = chain.c;
  return c;
}

GHCLI_ClientConfig trusting(const Chain & chain) {
  GHCLI_ClientConfig c;
  ghcli_client_config_default(&c);
  c.tls.trust = GHCLI_TLS_TRUST_GIVEN;
  c.tls.trust_store = root();
  c.proxy = chain.c;
  return c;
}

const char * first_of(const GHTTP_Headers * h, const char * name) {
  GHTTP_Field f{};
  const size_t at = ghttp_headers_find(h, name, 0);
  return at < ghttp_headers_count(h) && ghttp_headers_at(h, at, &f) == GHTTP_OK ? f.value : "";
}

GHCLI_Field field(const char * name, const char * value) {
  GHCLI_Field f{};
  f.name = name;
  f.name_len = std::strlen(name);
  f.value = value;
  f.value_len = std::strlen(value);
  return f;
}

using Change = std::function<void(GHCLI_RequestOptions &)>;

// What came, or whose fault it is that nothing did.
std::string sum(const Told & t) {
  if (t.end.result == GHCLI_OK) {
    return std::to_string(t.status) + " " + t.body;
  }
  EXPECT_EQ(t.status, 0) << "a response, and a failure";
  const GHCLI_ProxyReport & p = t.end.proxy;
  std::string s = ghcli_cause_string(t.end.cause);
  if (p.failed) {
    s += " at " + std::to_string(p.failed) + " of " + std::to_string(p.count);
  }
  if (p.cause != GHCLI_CAUSE_NONE) {
    s += std::string(", ") + ghcli_cause_string(p.cause);
  }
  if (p.status) {
    s += ", " + std::to_string(p.status) + " " +
        std::string(reinterpret_cast<const char *>(p.content), p.content_len) +
        (p.content_cut ? " cut" : "");
  }
  if (p.socks_reply) {
    s += ", reply " + std::to_string(p.socks_reply);
  }
  return s;
}

struct Ran : Told {
  Ran(Client & c, const std::string & url, const Change & more = {}) {
    Url u(url);
    GHCLI_RequestOptions o = options(u);
    if (more) {
      more(o);
    }
    start(c, o);
    EXPECT_TRUE(finish(c.loop));
  }
  std::string sum() const {
    return ::sum(*this);
  }
};

GHCLI_TlsIdentity identity(const Pair & p, uint16_t port) {
  GHCLI_TlsIdentity i{};
  i.host = "127.0.0.1";
  i.port = port;
  i.chain = p.chain;
  i.chain_lens = p.lens;
  i.chain_count = 1;
  i.key = p.key;
  return i;
}

} // namespace

// ---- Requests that are passed on --------------------------------------------------------

TEST(ClientForward, AProxyIsSentTheWholeUrl) {
  Loop loop;
  Proxy proxy(loop);
  Chain chain(proxy.url());
  Names names("127.0.0.1");
  GHCLI_ClientConfig cfg = through(chain);
  cfg.resolver = &names.r;
  Client c(loop, cfg);
  Ran t(c, "http://a.example:81/x?y#z");
  EXPECT_EQ(t.sum(), "200 hello");
  ASSERT_EQ(proxy.asked.size(), 1u);
  EXPECT_EQ(proxy.asked[0].line, "GET http://a.example:81/x?y HTTP/1.1");
  EXPECT_EQ(value(proxy.asked[0], "Host"), "a.example:81");
  EXPECT_TRUE(names.asked.empty());
  EXPECT_EQ(t.end.proxy.count, 1u);
  EXPECT_EQ(t.end.proxy.failed, 0u);
}

TEST(ClientForward, ItsConnectionIsForEveryServer) {
  Loop loop;
  Proxy proxy(loop);
  Chain chain(proxy.url());
  Client c(loop, through(chain));
  Ran one(c, "http://a.example/"), two(c, "http://b.example:8/");
  EXPECT_EQ(one.sum() + ", " + two.sum(), "200 hello, 200 hello");
  EXPECT_EQ(proxy.server.peers.size(), 1u);
  EXPECT_EQ(two.end.reused, 1);
}

TEST(ClientForward, AsAServerItHasOtherConnections) {
  Loop loop;
  Proxy proxy(loop);
  Chain chain(proxy.url());
  GHCLI_ClientConfig cfg = config();
  cfg.choose_proxy_user = chain.c;
  cfg.choose_proxy = [](void * user, const GHCLI_Url * u) -> const GHCLI_ProxyChain * {
    return u->host_kind == GHCLI_HOST_NAME ? static_cast<GHCLI_ProxyChain *>(user) : nullptr;
  };
  Client c(loop, cfg);
  Ran one(c, "http://a.example/"), two(c, proxy.server.url("/me"));
  EXPECT_EQ(proxy.lines(), "GET http://a.example/, GET /me");
  EXPECT_EQ(proxy.server.peers.size(), 2u) << "[check: proxy-forward-key]";
  EXPECT_EQ(two.end.proxy.count, 0u);
}

TEST(ClientForward, WhoAsksIsToldToTheProxyAndToTheServer) {
  Loop loop;
  Proxy proxy(loop);
  proxy.says = wants();
  proxy.passes = [](const Asked & a) {
    return value(a, "Authorization") == "Basic Yzpk"
        ? HELLO
        : response("401 Who", "WWW-Authenticate: Basic realm=\"s\"\r\n");
  };
  GHCLI_Proxy p = proxy.as();
  p.username = "a";
  p.password = "b";
  Chain chain({p});
  GHCLI_Credentials * store = nullptr;
  ASSERT_EQ(ghcli_credentials_create(nullptr, &store), GHCLI_OK);
  Url origin("http://a.example/");
  GHCLI_Credential who{};
  who.origin = origin.u;
  who.username = "c";
  who.password = "d";
  ASSERT_EQ(ghcli_credentials_add(store, &who), GHCLI_OK);
  const char * const open[] = {"http://a.example/"};
  GHCLI_ClientConfig cfg = through(chain);
  cfg.credentials = store;
  cfg.cleartext_origins = open;
  cfg.cleartext_origin_count = 1;
  Client c(loop, cfg);
  {
    Ran t(c, "http://a.example/");
    EXPECT_EQ(t.sum(), "200 hello");
    EXPECT_EQ(t.end.attempts, 3u);
    EXPECT_EQ(t.end.auth, GHCLI_AUTH_BASIC);
    EXPECT_EQ(t.end.proxy.auth, GHCLI_AUTH_BASIC);
  }
  EXPECT_EQ(proxy.server.peers.size(), 1u);
  ASSERT_EQ(proxy.asked.size(), 3u);
  EXPECT_FALSE(proxy.asked[1].has("Authorization"));
  EXPECT_EQ(value(proxy.asked[2], "Proxy-Authorization"), "Basic YTpi");
  c.destroy();
  ghcli_credentials_release(store);
}

TEST(ClientForward, DigestIsOfTheWholeUrl) {
  Loop loop;
  Proxy proxy(loop);
  proxy.says = [](const Asked & a) {
    return a.has("Proxy-Authorization") ? "" : unknown(DIGEST);
  };
  GHCLI_Proxy p = proxy.as();
  p.username = "a";
  p.password = "b";
  Chain chain({p});
  Client c(loop, through(chain));
  Ran t(c, "http://a.example/x");
  EXPECT_EQ(t.sum(), "200 hello");
  const std::string said = value(proxy.asked.at(1), "Proxy-Authorization");
  EXPECT_NE(said.find("uri=\"http://a.example/x\""), std::string::npos) << said;
}

TEST(ClientForward, ContentIsSentAgainWithTheAnswer) {
  Loop loop;
  Proxy proxy(loop);
  proxy.says = wants();
  Chain chain("http://a:b@127.0.0.1:" + std::to_string(proxy.server.port));
  Client c(loop, through(chain));
  Ran t(c, "http://a.example/", [](GHCLI_RequestOptions & o) {
    o.method = "POST";
    o.content_kind = GHCLI_CONTENT_BYTES;
    o.content = "data";
    o.content_length = 4;
  });
  EXPECT_EQ(t.sum(), "200 hello");
  ASSERT_EQ(proxy.asked.size(), 2u);
  EXPECT_EQ(proxy.asked[1].body, "data");
}

TEST(ClientForward, A407ThatCannotBeAnsweredIsNoResponse) {
  Loop loop;
  Proxy proxy(loop);
  proxy.says = [](const Asked &) { return unknown(BASIC); };
  Chain open(proxy.url());
  {
    Client c(loop, through(open));
    Ran t(c, "http://a.example/");
    EXPECT_EQ(t.sum(), "proxy-auth at 1 of 1, 407 who?") << "[check: proxy-407]";
    EXPECT_EQ(t.end.result, GHCLI_ERR_REFUSED);
    ASSERT_NE(t.end.proxy.fields, nullptr);
    EXPECT_STREQ(first_of(t.end.proxy.fields, "proxy-authenticate"), BASIC.c_str());
    EXPECT_EQ(t.end.proxy.auth, GHCLI_AUTH_NONE);
  }
  Chain wrong("http://a:c@127.0.0.1:" + std::to_string(proxy.server.port));
  Client c(loop, through(wrong));
  Ran t(c, "http://a.example/");
  EXPECT_EQ(t.sum(), "proxy-auth at 1 of 1, 407 who?");
  EXPECT_EQ(t.end.attempts, 2u);
  EXPECT_EQ(t.end.proxy.auth, GHCLI_AUTH_BASIC);
}

TEST(ClientForward, HowMuchOfARefusalIsKept) {
  Loop loop;
  Proxy proxy(loop);
  const std::string whole(65536, 'x');
  proxy.says = [&](const Asked & a) {
    return response("407 Who", "", whole + (a.line.find("/more") == std::string::npos ? "" : "y"));
  };
  Chain chain(proxy.url());
  Client c(loop, through(chain));
  EXPECT_EQ(Ran(c, "http://a.example/").sum(), "proxy-auth at 1 of 1, 407 " + whole);
  EXPECT_EQ(Ran(c, "http://a.example/more").sum(),
      "proxy-auth at 1 of 1, 407 " + whole + " cut")
      << "[check: proxy-407-bound]";
}

TEST(ClientForward, ATraceSaysNothingOfWhoAsks) {
  Loop loop;
  Proxy proxy(loop);
  proxy.says = wants();
  Chain chain("http://a:b@127.0.0.1:" + std::to_string(proxy.server.port));
  Client c(loop, through(chain));
  Ran t(c, "http://a.example/", [](GHCLI_RequestOptions & o) { o.method = "TRACE"; });
  EXPECT_EQ(t.sum(), "proxy-auth at 1 of 1, 407 who?") << "[check: proxy-trace]";
  EXPECT_EQ(proxy.asked.size(), 1u);
}

TEST(ClientForward, PastAProxyThisMachineIsAnother) {
  Loop loop;
  Proxy proxy(loop);
  Chain chain(proxy.url());
  Client c(loop, through(chain));
  const GHCLI_Field secret = field("Authorization", "Bearer t");
  Ran t(c, "http://localhost/", [&](GHCLI_RequestOptions & o) {
    o.fields = &secret;
    o.field_count = 1;
  });
  EXPECT_EQ(t.sum(), "insecure") << "[check: proxy-localhost-open]";
  EXPECT_TRUE(proxy.asked.empty());
}

TEST(ClientForward, EachRedirectHasItsOwnWay) {
  Loop loop;
  Proxy one(loop), two(loop);
  one.passes = [](const Asked &) {
    return response("302 Go", "Location: http://b.example/\r\n");
  };
  Chain first(one.url()), second(two.url());
  const GHCLI_ProxyChain * chains[] = {first.c, second.c};
  GHCLI_ClientConfig cfg = config();
  cfg.choose_proxy_user = chains;
  cfg.choose_proxy = [](void * user, const GHCLI_Url * u) {
    return static_cast<const GHCLI_ProxyChain **>(user)[u->host[0] == 'b'];
  };
  Client c(loop, cfg);
  Ran t(c, "http://a.example/");
  EXPECT_EQ(t.sum(), "200 hello");
  EXPECT_EQ(one.lines() + " | " + two.lines(),
      "GET http://a.example/ | GET http://b.example/");
}

// ---- Tunnels ----------------------------------------------------------------------------

TEST(ClientTunnel, TlsIsWithTheServerAndTheProxySeesItsPlace) {
  Loop loop;
  TlsSide side("server");
  Site site(loop, [](const Asked &) { return HELLO; }, &side);
  Proxy proxy(loop);
  proxy.says = wants();
  proxy.places["a.server.test"] = site.server.port;
  Chain chain("http://a:b@127.0.0.1:" + std::to_string(proxy.server.port));
  Names names("127.0.0.1");
  GHCLI_ClientConfig cfg = trusting(chain);
  cfg.resolver = &names.r;
  Client c(loop, cfg);
  Ran one(c, "https://a.server.test/x"), two(c, "https://a.server.test/y");
  EXPECT_EQ(one.sum(), "200 hello") << one.end.tls.failure;
  EXPECT_EQ(two.sum(), "200 hello");
  EXPECT_EQ(two.end.reused, 1);
  EXPECT_EQ(one.end.tls.version, 0x0304u);
  EXPECT_EQ(proxy.lines(), "CONNECT a.server.test:443, CONNECT a.server.test:443");
  EXPECT_EQ(proxy.carried.find("GET"), std::string::npos);
  EXPECT_TRUE(names.asked.empty());
  ASSERT_EQ(site.asked.size(), 2u);
  EXPECT_FALSE(site.asked[0].has("Proxy-Authorization")) << "[check: proxy-secret-inside]";
  EXPECT_EQ(site.server.peers.at(0).name, "a.server.test");
}

TEST(ClientTunnel, TheServersNameIsChecked) {
  Loop loop;
  TlsSide side("other");
  Site site(loop, [](const Asked &) { return HELLO; }, &side);
  Proxy proxy(loop);
  proxy.places["a.server.test"] = site.server.port;
  Chain chain(proxy.url());
  Client c(loop, trusting(chain));
  EXPECT_EQ(Ran(c, "https://a.server.test/").sum(), "cert-name")
      << "the server's fault, and not the proxy's";
}

TEST(ClientTunnel, WhatAProxySaysInsteadIsNeverTheServers) {
  Loop loop;
  Proxy proxy(loop);
  const std::string page = response("200 OK", "", "I am the bank");
  proxy.says = [&](const Asked & a) {
    return a.line.find("refused") != std::string::npos ? response("403 No", "X: y\r\n", page)
        : a.line.find("early") != std::string::npos    ? page
                                                        : OPENED + page;
  };
  Chain chain(proxy.url());
  Client c(loop, trusting(chain));
  Ran no(c, "https://refused.example/");
  EXPECT_EQ(no.sum(), "proxy-refused at 1 of 1, 403 " + page) << "[check: proxy-refusal]";
  EXPECT_EQ(no.end.phase, GHCLI_PHASE_CONNECTING);
  EXPECT_EQ(no.end.processed, GHCLI_PROCESSED_NO);
  EXPECT_STREQ(first_of(no.end.proxy.fields, "x"), "y");
  for (const char * url : {"https://after.example/", "https://early.example/"}) {
    Ran t(c, url);
    EXPECT_EQ(t.status, 0) << url;
    EXPECT_EQ(t.body, "") << url;
    EXPECT_EQ(t.end.phase, GHCLI_PHASE_SECURING) << url << " " << t.sum();
    EXPECT_NE(t.end.tls.failure, GTLS_OK) << url;
    EXPECT_EQ(t.end.proxy.failed, 0u) << url;
  }
}

TEST(ClientTunnel, A407FromTheServerIsAResponse) {
  Loop loop;
  TlsSide side("server");
  Site site(loop, [](const Asked &) { return unknown(BASIC); }, &side);
  Proxy proxy(loop);
  Chain chain("http://a:b@127.0.0.1:" + std::to_string(proxy.server.port));
  Client c(loop, trusting(chain));
  Ran t(c, site.server.url("/"));
  EXPECT_EQ(t.sum(), "407 who?");
  EXPECT_EQ(site.asked.size(), 1u) << "[check: proxy-407-inside]";
}

TEST(ClientTunnel, WhoAsksMayNeedAnotherConnection) {
  Loop loop;
  TlsSide side("server");
  Site site(loop, [](const Asked &) { return HELLO; }, &side);
  Proxy proxy(loop);
  proxy.says = [](const Asked & a) {
    return a.has("Proxy-Authorization") ? "" : unknown(BASIC, "Connection: close\r\n");
  };
  Chain chain("http://a:b@127.0.0.1:" + std::to_string(proxy.server.port));
  Client c(loop, trusting(chain));
  Ran t(c, site.server.url("/"));
  EXPECT_EQ(t.sum(), "200 hello") << "[check: proxy-redial]";
  EXPECT_EQ(t.end.attempts, 1u);
  EXPECT_EQ(proxy.server.peers.size(), 2u);
  EXPECT_EQ(t.end.proxy.failed, 0u);
}

TEST(ClientTunnel, AProxyThatAskedIsNotToBlameForTheServer) {
  Loop loop;
  TlsSide side("other");
  Site site(loop, [](const Asked &) { return HELLO; }, &side);
  Proxy proxy(loop);
  proxy.says = [](const Asked & a) {
    return a.has("Proxy-Authorization") ? "" : unknown(BASIC, "Connection: close\r\n");
  };
  Chain chain("http://a:b@127.0.0.1:" + std::to_string(proxy.server.port));
  Client c(loop, trusting(chain));
  Ran t(c, site.server.url("/"));
  EXPECT_EQ(t.sum(), "cert-name") << "[check: proxy-redial-blame]";
  EXPECT_EQ(proxy.server.peers.size(), 2u);
}

TEST(ClientTunnel, AProxyThatAsksForGoodIsGivenUp) {
  Loop loop;
  Proxy proxy(loop);
  int nonce = 0;
  proxy.says = [&](const Asked &) {
    return unknown(
        "Digest realm=\"r\", qop=\"auth\", algorithm=SHA-256, stale=true, nonce=\"" +
            std::to_string(nonce++) + "\"",
        "Connection: close\r\n");
  };
  Chain chain("http://a:b@127.0.0.1:" + std::to_string(proxy.server.port));
  Client c(loop, trusting(chain));
  // Its last words were not waited for: it was to be asked again.
  EXPECT_EQ(Ran(c, "https://a.example/").sum(), "proxy-auth at 1 of 1, 407 ");
  EXPECT_EQ(proxy.asked.size(), 3u) << "[check: proxy-redial-bound]";
}

TEST(ClientTunnel, HttpTwoInTheClearGoesThroughOne) {
  Loop loop;
  Proxy proxy(loop);
  proxy.says = [](const Asked &) { return response("403 No"); };
  Chain chain(proxy.url());
  Client c(loop, through(chain));
  Ran t(c, "http://a.example/", [](GHCLI_RequestOptions & o) {
    o.protocol = GHCLI_PROTOCOL_HTTP2;
  });
  EXPECT_EQ(t.sum(), "proxy-refused at 1 of 1, 403 ");
  EXPECT_EQ(proxy.lines(), "CONNECT a.example:80");
}

// ---- SOCKS5 -----------------------------------------------------------------------------

TEST(ClientSocks, ANameIsLookedUpByTheProxy) {
  Loop loop;
  Site site(loop, [](const Asked &) { return HELLO; });
  Proxy proxy(loop, true);
  proxy.places["a.example"] = proxy.places["localhost"] = proxy.places["address 4"] =
      proxy.places["address 16"] = site.server.port;
  Chain chain(proxy.url());
  Names names("127.0.0.1");
  GHCLI_ClientConfig cfg = through(chain);
  cfg.resolver = &names.r;
  Client c(loop, cfg);
  for (const char * url : {"http://A.example/", "http://localhost/", "http://127.0.0.1/",
           "http://[::1]:8/"}) {
    EXPECT_EQ(Ran(c, url).sum(), "200 hello") << url << " [check: proxy-local-lookup]";
  }
  EXPECT_EQ(proxy.gone(), "a.example:80, localhost:80, address 4:80, address 16:8");
  EXPECT_EQ(site.lines(), "GET /, GET /, GET /, GET /") << "[check: proxy-absolute-inside]";
  EXPECT_TRUE(names.asked.empty());
}

TEST(ClientSocks, WhatItRefusesWith) {
  Loop loop;
  Proxy proxy(loop, true);
  proxy.reply = 5;
  Chain chain(proxy.url());
  Client c(loop, through(chain));
  EXPECT_EQ(Ran(c, "http://a.example/").sum(), "proxy-refused at 1 of 1, reply 5");
  proxy.user = "a";
  proxy.password = "b";
  EXPECT_EQ(Ran(c, "http://a.example/").sum(), "proxy-auth at 1 of 1");
  Chain wrong("socks5://a:c@127.0.0.1:" + std::to_string(proxy.server.port));
  Client d(loop, through(wrong));
  EXPECT_EQ(Ran(d, "http://a.example/").sum(), "proxy-auth at 1 of 1");
}

// ---- TLS with a proxy -------------------------------------------------------------------

TEST(ClientTlsProxy, CarriesBothKinds) {
  Loop loop;
  TlsSide side("server"), front("server");
  Site site(loop, [](const Asked &) { return HELLO; }, &side);
  Proxy proxy(loop, false, &front);
  Chain chain(proxy.url());
  Client c(loop, trusting(chain));
  Ran in(c, site.server.url("/")), past(c, "http://a.example/");
  EXPECT_EQ(in.sum() + ", " + past.sum(), "200 hello, 200 hello");
  EXPECT_EQ(proxy.server.peers.size(), 2u);
  EXPECT_EQ(in.end.tls.version, 0x0304u);
  EXPECT_EQ(past.end.tls.version, 0u) << "there is none with the server";
  EXPECT_EQ(past.end.proxy.tls.version, 0x0304u);
}

TEST(ClientTlsProxy, IsCheckedLikeAServer) {
  Loop loop;
  TlsSide front("expired");
  Proxy proxy(loop, false, &front);
  Chain chain(proxy.url());
  Client c(loop, trusting(chain));
  for (const char * url : {"https://a.example/", "http://a.example/"}) {
    Ran t(c, url);
    EXPECT_EQ(t.sum(), "proxy at 1 of 1, cert-expired") << url << " [check: proxy-whose-tls]";
    EXPECT_NE(t.end.proxy.tls.failure, GTLS_OK) << url;
    EXPECT_NE(t.end.proxy.tls.alert_sent, 0u) << url;
    EXPECT_EQ(t.end.tls.failure, GTLS_OK) << url;
  }
}

TEST(ClientTlsProxy, IsShownOnlyWhatIsForProxies) {
  Loop loop;
  TlsSide front("server", [](GTLS_ContextConfig & c) {
    c.client_auth = GTLS_CLIENT_AUTH_REQUEST;
  });
  Proxy proxy(loop, false, &front);
  Chain chain(proxy.url());
  Pair mine("client");
  const GHCLI_TlsIdentity ids[] = {identity(mine, proxy.server.port)};
  GHCLI_ClientConfig cfg = trusting(chain);
  cfg.tls.identities = ids;
  cfg.tls.identity_count = 1;
  const GHCLI_TlsSettings same = cfg.tls;
  for (const bool given : {false, true}) {
    cfg.proxy_tls = given ? &same : nullptr;
    Client c(loop, cfg);
    Ran t(c, "http://a.example/");
    EXPECT_EQ(t.sum(), "200 hello");
    EXPECT_EQ(t.end.proxy.tls.client_auth,
        given ? GTLS_CLIENT_AUTH_AUTHENTICATED : GTLS_CLIENT_AUTH_DECLINED_NONE_CONFIGURED)
        << "[check: proxy-identity]";
  }
}

TEST(ClientTlsProxy, NeedsTlsInTheClient) {
  Loop loop;
  Chain chain("https://127.0.0.1:1");
  GHCLI_ClientConfig cfg = through(chain);
  GHCLI_Client * made = nullptr;
  const char * problem = nullptr;
  EXPECT_EQ(ghcli_client_create(&cfg, &made, &problem), GHCLI_ERR_INVALID);
  EXPECT_NE(problem, nullptr);
  GHCLI_TlsSettings none = cfg.tls;
  cfg.proxy = nullptr;
  cfg.proxy_tls = &none;
  EXPECT_EQ(ghcli_client_create(&cfg, &made, &problem), GHCLI_ERR_INVALID);
  cfg.proxy_tls = nullptr;
  cfg.choose_proxy_user = chain.c;
  cfg.choose_proxy = [](void * user, const GHCLI_Url *) -> const GHCLI_ProxyChain * {
    return static_cast<GHCLI_ProxyChain *>(user);
  };
  Client c(loop, cfg);
  Ran t(c, "http://a.example/");
  EXPECT_EQ(t.sum(), "proxy at 1 of 1, tls");
  EXPECT_EQ(t.end.result, GHCLI_ERR_UNSUPPORTED);
}

// ---- More than one ----------------------------------------------------------------------

TEST(ClientProxies, OneAfterAnother) {
  Loop loop;
  TlsSide side("server"), front("server");
  Site site(loop, [](const Asked &) { return HELLO; }, &side);
  Proxy first(loop, true), second(loop, false, &front), third(loop);
  first.places["second.server.test"] = second.server.port;
  second.places["third.example"] = third.server.port;
  Chain chain({first.as(), second.as("second.server.test"), third.as("third.example")});
  Client c(loop, trusting(chain));
  Ran in(c, site.server.url("/")), past(c, "http://a.example/");
  EXPECT_EQ(in.sum(), "200 hello");
  EXPECT_EQ(past.sum(), "200 hello");
  EXPECT_EQ(past.end.proxy.count, 3u);
  const std::string to = "third.example:" + std::to_string(third.server.port);
  EXPECT_EQ(second.lines(), "CONNECT " + to + ", CONNECT " + to);
  EXPECT_EQ(third.lines(),
      "CONNECT 127.0.0.1:" + std::to_string(site.server.port) + ", GET http://a.example/");
}

TEST(ClientProxies, TheOneThatFailsIsNamed) {
  Loop loop;
  Proxy first(loop), second(loop);
  Chain chain({first.as(), second.as()});
  Client c(loop, trusting(chain));
  first.says = [](const Asked &) { return response("502 Gone"); };
  for (const char * url : {"https://a.example/", "http://a.example/"}) {
    EXPECT_EQ(Ran(c, url).sum(), "proxy-refused at 1 of 2, 502 ") << url;
  }
  first.says = nullptr;
  second.says = [](const Asked &) { return "nonsense\r\n\r\n"; };
  EXPECT_EQ(Ran(c, "https://a.example/").sum(), "proxy at 2 of 2, protocol");
}

TEST(ClientProxies, OneThatIsNotThere) {
  Loop loop;
  uint16_t port = 0;
  {
    Server gone(loop, always(HELLO));
    port = gone.port;
  }
  Names names("127.0.0.1");
  for (const char * url : {"https://a.example/", "http://a.example/"}) {
    Chain closed("http://127.0.0.1:" + std::to_string(port)), lost("http://gone.example");
    GHCLI_ClientConfig cfg = trusting(closed);
    cfg.resolver = &names.r;
    Client c(loop, cfg);
    Ran t(c, url);
    EXPECT_EQ(t.sum(), "proxy at 1 of 1, connect") << url;
    EXPECT_EQ(t.end.phase, GHCLI_PHASE_CONNECTING);
    cfg.proxy = lost.c;
    Client d(loop, cfg);
    EXPECT_EQ(Ran(d, url).sum(), "proxy at 1 of 1, resolve") << url;
  }
  EXPECT_EQ(names.asked, (std::vector<std::string>{"gone.example", "gone.example"}));
}

TEST(ClientProxies, OneThatSaysNothing) {
  Loop loop;
  Server silent(loop, [](Peer &) {});
  Chain chain("http://127.0.0.1:" + std::to_string(silent.port));
  GHCLI_ClientConfig cfg = trusting(chain);
  cfg.timeouts.connect_ms = 100;
  Client c(loop, cfg);
  Ran t(c, "https://a.example/");
  EXPECT_EQ(t.sum(), "proxy at 1 of 1, timeout");
  EXPECT_STREQ(t.end.setting, "connect_ms");
}

TEST(ClientProxies, AConnectionIsForItsOwnWay) {
  Loop loop;
  Site site(loop, [](const Asked &) { return HELLO; });
  Proxy one(loop, true), two(loop, true);
  one.places["a.example"] = two.places["a.example"] = site.server.port;
  Chain first(one.url()), second(two.url());
  const GHCLI_ProxyChain * now = first.c;
  GHCLI_ClientConfig cfg = config();
  cfg.choose_proxy_user = &now;
  cfg.choose_proxy = [](void * user, const GHCLI_Url *) {
    return *static_cast<const GHCLI_ProxyChain **>(user);
  };
  Client c(loop, cfg);
  for (int i = 0; i < 4; i++) {
    now = i % 2 ? second.c : first.c;
    EXPECT_EQ(Ran(c, "http://a.example/").sum(), "200 hello");
  }
  EXPECT_EQ(one.gone() + " | " + two.gone(), "a.example:80 | a.example:80")
      << "[check: proxy-key]";
}

TEST(ClientProxies, MoreChainsThanAreRemembered) {
  Loop loop;
  Site site(loop, [](const Asked &) { return HELLO; });
  Proxy proxy(loop, true);
  proxy.places["a.example"] = site.server.port;
  std::vector<std::unique_ptr<Chain>> chains;
  for (int i = 0; i < 70; i++) {
    chains.push_back(std::make_unique<Chain>(proxy.url()));
  }
  const GHCLI_ProxyChain * now = nullptr;
  GHCLI_ClientConfig cfg = config();
  cfg.choose_proxy_user = &now;
  cfg.choose_proxy = [](void * user, const GHCLI_Url *) {
    return *static_cast<const GHCLI_ProxyChain **>(user);
  };
  Client c(loop, cfg);
  for (int i = 0; i < 80; i++) {
    now = chains[static_cast<size_t>(i) % chains.size()]->c;
    ASSERT_EQ(Ran(c, "http://a.example/").sum(), "200 hello") << i;
  }
  EXPECT_LE(c.c->now->way_count, 64u) << "[check: proxy-ways-bound]";
}

// ---- Rules ------------------------------------------------------------------------------

TEST(ClientProxyRule, AnAddressRuleNeedsLeaveToGoThroughOne) {
  Loop loop;
  Proxy proxy(loop);
  Chain chain(proxy.url());
  GHCLI_ClientConfig cfg = through(chain);
  const GNIO_AddressRule strict = {0}, all = {GNIO_ADDRESS_ALL};
  const auto ruled = [&](const GNIO_AddressRule & rule) {
    return [&rule](GHCLI_RequestOptions & o) { o.address_rule = &rule; };
  };
  {
    Client c(loop, cfg);
    EXPECT_EQ(Ran(c, "http://a.example/", ruled(strict)).sum(), "policy")
        << "[check: proxy-rule]";
    EXPECT_EQ(Ran(c, "http://a.example/", ruled(all)).sum(), "200 hello");
  }
  cfg.proxy_past_rule = 1;
  Client c(loop, cfg);
  EXPECT_EQ(Ran(c, "http://a.example/", ruled(strict)).sum(), "200 hello")
      << "and the proxy's own address is not judged";
  for (const char * url : {"http://127.0.0.1/", "http://[::1]/", "http://localhost/",
           "http://a.localhost/", "http://10.0.0.1/", "http://169.254.169.254/"}) {
    EXPECT_EQ(Ran(c, url, ruled(strict)).sum(), "policy") << url << " [check: proxy-rule-literal]";
  }
  EXPECT_EQ(Ran(c, "http://192.0.2.1/", ruled(all)).sum(), "200 hello");
}

TEST(ClientProxyRule, WhatIsForAProxyIsNoField) {
  Loop loop;
  Client c(loop);
  Url u("http://a.example/");
  Told t;
  GHCLI_RequestOptions o = t.options(u);
  const GHCLI_Field f = field("proxy-AUTHORIZATION", "Basic YTpi");
  o.fields = &f;
  o.field_count = 1;
  EXPECT_EQ(ghcli_request_create(c.c, &o, &t.r), GHCLI_ERR_INVALID)
      << "[check: proxy-field]";
}

TEST(ClientProxyRule, TheEnvironmentIsNotReadUnasked) {
  Loop loop;
  Server server(loop, always(HELLO));
#ifdef _WIN32
  _putenv_s("http_proxy", "http://127.0.0.1:1");
#else
  (void)set_environment("http_proxy", "http://127.0.0.1:1");
#endif
  Client c(loop);
  EXPECT_EQ(Ran(c, server.url("/")).sum(), "200 hello");
#ifdef _WIN32
  _putenv_s("http_proxy", "");
#else
  (void)set_environment("http_proxy", nullptr);
#endif
}

// ---- Memory -----------------------------------------------------------------------------

TEST(ClientProxyMemory, EveryAllocationMayFail) {
  counting_allocator::Counting memory;
  Loop loop;
  Site site(loop, [](const Asked &) { return HELLO; });
  Proxy http(loop), socks(loop, true);
  socks.places["a.example"] = site.server.port;
  http.says = [](const Asked & a) {
    return a.line.find("CONNECT") == 0      ? response("403 No", "X: y\r\n", "page")
        : a.has("Proxy-Authorization")      ? ""
        : a.line.find("never") != std::string::npos ? response("407 No", "", "page")
                                            : unknown(DIGEST);
  };
  const std::string port = std::to_string(http.server.port);
  struct Case {
    std::string proxy, url, sum;
    GHCLI_Protocol protocol;
  };
  const Case cases[] = {
      {"http://a:b@127.0.0.1:" + port, "http://a.example/", "200 hello", GHCLI_PROTOCOL_ANY},
      {"http://127.0.0.1:" + port, "http://a.example/never",
          "proxy-auth at 1 of 1, 407 page", GHCLI_PROTOCOL_ANY},
      {"http://a:b@127.0.0.1:" + port, "http://a.example/",
          "proxy-refused at 1 of 1, 403 page", GHCLI_PROTOCOL_HTTP2},
      {socks.url(), "http://a.example/", "200 hello", GHCLI_PROTOCOL_ANY}};
  for (const Case & one : cases) {
    bool whole = false;
    for (long at = 0; !whole; at++) {
      SCOPED_TRACE(one.sum + " at " + std::to_string(at));
      ASSERT_LT(at, 2000);
      {
        GHCLI_ProxyChain * chain = nullptr;
        ASSERT_EQ(ghcli_proxy_chain_parse(
                      one.proxy.data(), one.proxy.size(), &memory.allocator, &chain),
            GHCLI_OK);
        GHCLI_ClientConfig cfg = config();
        cfg.allocator = &memory.allocator;
        cfg.proxy = chain;
        Client c(loop, cfg);
        ghcli_proxy_chain_release(chain);
        Url u(one.url);
        Told t;
        GHCLI_RequestOptions o = t.options(u);
        o.protocol = one.protocol;
        memory.fail_at = static_cast<long>(memory.allocations) + at;
        const GHCLI_Result made = ghcli_request_create(c.c, &o, &t.r);
        if (made == GHCLI_OK) {
          ASSERT_EQ(ghcli_request_start(t.r, loop.gcu), GHCLI_OK);
          ASSERT_TRUE(t.finish(loop));
        }
        whole = memory.fail_at >= 0;
        memory.fail_at = -1;
        if (whole) {
          EXPECT_EQ(sum(t), one.sum);
        } else if (made != GHCLI_OK) {
          EXPECT_EQ(made, GHCLI_ERR_OOM);
        } else if (t.end.result != GHCLI_ERR_OOM && t.end.result != GHCLI_ERR_LIMIT) {
          // What a report cannot hold is left out of it, and a race of dials has another.
          EXPECT_EQ(sum(t).substr(0, 12), one.sum.substr(0, 12));
        }
        t.release();
      }
      EXPECT_EQ(memory.in_use, 0u) << "[check: proxy-leak]";
      EXPECT_EQ(memory.Damaged(), 0u);
      if (HasFailure()) {
        return; // Each client that cannot go is waited for.
      }
    }
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

/**
 * @file
 *
 * Whole requests, from the client to a server over the loopback interface.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-client/http-client.h>

#include <algorithm>
#include <functional>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include "counting_allocator.h"
#include "page_server.h"

namespace {

using page::always;
using page::Loop;
using page::Peer;
using page::Server;

const char HELLO[] = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";

struct Url {
  GHCLI_Url * u = nullptr;
  explicit Url(const std::string & s) {
    EXPECT_EQ(ghcli_url_parse(s.data(), s.size(), nullptr, &u), GHCLI_OK) << s;
  }
  ~Url() {
    ghcli_url_free(u);
  }
};

GHCLI_ClientConfig config() {
  GHCLI_ClientConfig c;
  ghcli_client_config_default(&c);
  return c;
}

// A client, which has to be destroyed whole.
struct Client {
  Loop & loop;
  GHCLI_Client * c = nullptr;
  explicit Client(Loop & l, const GHCLI_ClientConfig & cfg = config()) : loop(l) {
    EXPECT_EQ(ghcli_client_create(&cfg, &c), GHCLI_OK);
  }
  ~Client() {
    destroy();
  }
  void destroy() {
    if (c) {
      EXPECT_TRUE(
          loop.until([this] { return ghcli_client_destroy(c) == GHCLI_OK; }));
      c = nullptr;
    }
  }
};

// What a request was told.
struct Told {
  GHCLI_Request * r = nullptr;
  std::vector<int> interim;
  int status = 0;
  std::string first; // the first field's value
  std::string body;
  std::string trailer;
  int rooms = 0;
  int ends = 0;
  GHCLI_End end{};
  bool consume = true;
  size_t held = 0;
  std::function<void()> on_head, on_room, on_end, on_content;

  ~Told() {
    release();
  }
  void release() {
    ghcli_request_release(r);
    r = nullptr;
  }
  GHCLI_RequestOptions options(const Url & u) {
    GHCLI_RequestOptions o;
    std::memset(&o, 0, sizeof o);
    o.url = u.u;
    o.user = this;
    o.handler.on_interim = [](void * t, GHCLI_Request *, const GHCLI_Head * h) {
      static_cast<Told *>(t)->interim.push_back(h->status);
    };
    o.handler.on_head = [](void * t, GHCLI_Request *, const GHCLI_Head * h) {
      Told * me = static_cast<Told *>(t);
      me->status = h->status;
      GHTTP_Field f;
      if (ghttp_headers_at(h->fields, 0, &f) == GHTTP_OK) {
        me->first = f.value;
      }
      if (me->on_head) {
        me->on_head();
      }
    };
    o.handler.on_content = [](void * t, GHCLI_Request * r, const uint8_t * d,
                               size_t n) {
      Told * me = static_cast<Told *>(t);
      me->body.append(reinterpret_cast<const char *>(d), n);
      if (me->consume) {
        EXPECT_EQ(ghcli_request_consume(r, n), GHCLI_OK);
      } else {
        me->held += n;
      }
      if (me->on_content) {
        me->on_content();
      }
    };
    o.handler.on_trailers = [](void * t, GHCLI_Request *, const GHTTP_Headers * h) {
      GHTTP_Field f;
      if (ghttp_headers_at(h, 0, &f) == GHTTP_OK) {
        static_cast<Told *>(t)->trailer = std::string(f.name) + "=" + f.value;
      }
    };
    o.handler.on_room = [](void * t, GHCLI_Request *) {
      Told * me = static_cast<Told *>(t);
      me->rooms++;
      if (me->on_room) {
        me->on_room();
      }
    };
    o.handler.on_end = [](void * t, GHCLI_Request *, const GHCLI_End * e) {
      Told * me = static_cast<Told *>(t);
      me->ends++;
      me->end = *e;
      if (me->on_end) {
        me->on_end();
      }
    };
    return o;
  }
  void start(Client & c, const GHCLI_RequestOptions & o) {
    ASSERT_EQ(ghcli_request_create(c.c, &o, &r), GHCLI_OK);
    ASSERT_EQ(ghcli_request_start(r, c.loop.gcu), GHCLI_OK);
    EXPECT_EQ(ends, 0) << "told from inside the start";
  }
  bool finish(Loop & l) {
    return l.until([this] { return ends > 0; });
  }
  std::string why() const {
    return std::string(ghcli_cause_string(end.cause)) + " " +
        ghcli_phase_string(end.phase) + " " + std::to_string(end.processed) + " " +
        (end.setting ? end.setting : "-");
  }
};

// Answers from a table, at once; a name it does not have is not found, and
// `silent` is never answered.
struct Names {
  std::string address;
  std::vector<std::string> asked;
  GNIO_Resolver r{};
  int canceled = 0;
  explicit Names(const std::string & a) : address(a) {
    r.ctx = this;
    r.start = [](void * ctx, GNIO_Lookup * l, GCU_Loop *, const char * name,
                  size_t len, uint16_t port) {
      Names * me = static_cast<Names *>(ctx);
      const std::string n(name, len);
      me->asked.push_back(n);
      if (n == "silent.example") {
        return GNIO_OK;
      }
      GCU_Socket_Address a;
      GNIO_ResolveAnswer answer{};
      answer.family = GCU_SOCKET_IPV6;
      answer.status = GNIO_RESOLVE_NOT_FOUND;
      gnio_lookup_deliver(l, &answer);
      answer.family = GCU_SOCKET_IPV4;
      answer.final = true;
      if (n != "gone.example") {
        EXPECT_EQ(gcu_socket_address_parse(&a, me->address.c_str(), port),
            GCU_SOCKET_OK);
        answer.status = GNIO_RESOLVE_OK;
        answer.addresses = &a;
        answer.count = 1;
      }
      gnio_lookup_deliver(l, &answer);
      return GNIO_OK;
    };
    r.cancel = [](void * ctx, GNIO_Lookup *) { static_cast<Names *>(ctx)->canceled++; };
  }
};

} // namespace

// ---- What is sent and told ------------------------------------------------------

TEST(Client, AGetIsSentAndItsResponseTold) {
  Loop loop;
  Server s(loop,
      always("HTTP/1.1 200 OK\r\nX-First: one\r\nTransfer-Encoding: chunked\r\n\r\n"
             "3\r\nabc\r\n2\r\nde\r\n0\r\nX-Sum: 5\r\n\r\n"));
  Client c(loop);
  Told t;
  Url u(s.url("/a/b?q=1#part"));
  t.start(c, t.options(u));
  ASSERT_TRUE(t.finish(loop));
  // The fragment stays here (RFC 9110 section 7.1).
  EXPECT_EQ(s.peers.at(0).seen,
      "GET /a/b?q=1 HTTP/1.1\r\nHost: 127.0.0.1:" + std::to_string(s.port) +
          "\r\nUser-Agent: ghoti.io-http-client\r\n\r\n")
      << "[check: request-as-sent]";
  EXPECT_EQ(t.status, 200);
  EXPECT_EQ(t.first, "one");
  EXPECT_EQ(t.body, "abcde");
  EXPECT_EQ(t.trailer, "X-Sum=5");
  EXPECT_EQ(t.end.result, GHCLI_OK);
  EXPECT_EQ(t.why(), "none receiving 2 -");
  EXPECT_EQ(t.end.dial.peer.port, s.port);
  EXPECT_EQ(t.end.dial.attempts, 1u);
  loop.run_for(20);
  EXPECT_EQ(t.ends, 1);
}

TEST(Client, TheUserAgentIsReplacedOrLeftOut) {
  Loop loop;
  Server s(loop, always(HELLO));
  Url u(s.url("/"));
  const GHCLI_Field own = {"user-agent", 10, "mine/1", 6, 0};
  {
    Client c(loop);
    Told t;
    GHCLI_RequestOptions o = t.options(u);
    o.fields = &own;
    o.field_count = 1;
    t.start(c, o);
    ASSERT_TRUE(t.finish(loop));
    const std::string & seen = s.peers.at(0).seen;
    EXPECT_NE(seen.find("user-agent: mine/1\r\n"), std::string::npos);
    EXPECT_EQ(seen.find("User-Agent"), std::string::npos)
      << "[check: agent-once]";
  }
  GHCLI_ClientConfig cfg = config();
  cfg.user_agent = "";
  Client c(loop, cfg);
  Told t;
  t.start(c, t.options(u));
  ASSERT_TRUE(t.finish(loop));
  EXPECT_EQ(s.peers.at(1).seen.find("gent"), std::string::npos);
}

TEST(Client, WhatWasAskedForIsCopied) {
  Loop loop;
  Server s(loop, [](Peer & p) {
    if (p.stage == 0 && p.seen.find("\r\n\r\ndata") != std::string::npos) {
      p.stage = 1;
      p.write(HELLO);
    }
  });
  Client c(loop);
  Told t;
  {
    Url u(s.url("/copied"));
    std::string method = "PUT", name = "X-Name", value = "value", body = "data";
    GHCLI_Field f = {name.data(), name.size(), value.data(), value.size(), 0};
    GHCLI_RequestOptions o = t.options(u);
    o.method = method.c_str();
    o.fields = &f;
    o.field_count = 1;
    o.content_kind = GHCLI_CONTENT_BYTES;
    o.content = body.data();
    o.content_length = body.size();
    ASSERT_EQ(ghcli_request_create(c.c, &o, &t.r), GHCLI_OK);
    method = "BAD", name = "Y-Eman", value = "eulav", body = "atad";
  }
  ASSERT_EQ(ghcli_request_start(t.r, loop.gcu), GHCLI_OK);
  ASSERT_TRUE(t.finish(loop));
  const std::string & seen = s.peers.at(0).seen;
  EXPECT_EQ(seen.rfind("PUT /copied HTTP/1.1\r\n", 0), 0u) << seen;
  EXPECT_NE(seen.find("X-Name: value\r\n"), std::string::npos) << seen;
  EXPECT_NE(seen.find("Content-Length: 4\r\n"), std::string::npos) << seen;
}

TEST(Client, ALargeBodyArrivesWhole) {
  Loop loop;
  std::string body(3 << 20, '\0');
  for (size_t i = 0; i < body.size(); i++) {
    body[i] = static_cast<char>(i * 31 + (i >> 12));
  }
  Server s(loop, [&](Peer & p) {
    const size_t at = p.seen.find("\r\n\r\n");
    if (p.stage == 0 && at != std::string::npos &&
        p.seen.size() - at - 4 == body.size()) {
      p.stage = 1;
      p.write(HELLO);
    }
  });
  Client c(loop);
  Told t;
  Url u(s.url("/"));
  GHCLI_RequestOptions o = t.options(u);
  o.method = "POST";
  o.content_kind = GHCLI_CONTENT_BYTES;
  o.content = body.data();
  o.content_length = body.size();
  t.start(c, o);
  ASSERT_TRUE(t.finish(loop))
      << "[check: body-carried]";
  EXPECT_EQ(t.end.result, GHCLI_OK) << t.why();
  const std::string & seen = s.peers.at(0).seen;
  EXPECT_TRUE(seen.substr(seen.find("\r\n\r\n") + 4) == body);
  EXPECT_EQ(t.rooms, 0);
}

TEST(Client, ContentIsStreamedWithTrailers) {
  Loop loop;
  Server s(loop, [](Peer & p) {
    if (p.stage == 0 && p.seen.find("X-T: 1\r\n\r\n") != std::string::npos) {
      p.stage = 1;
      p.write(HELLO);
    }
  });
  Client c(loop);
  Told t;
  Url u(s.url("/"));
  GHCLI_RequestOptions o = t.options(u);
  o.method = "POST";
  o.content_kind = GHCLI_CONTENT_STREAMED;
  int parts = 0;
  const std::string part(100000, 'x');
  size_t at = 0;
  t.on_room = [&] {
    while (parts < 10) {
      size_t taken = 0;
      ASSERT_EQ(ghcli_request_send(
                    t.r, part.data() + at, part.size() - at, 0, &taken),
          GHCLI_OK);
      at += taken;
      if (at < part.size()) {
        return;
      }
      at = 0;
      parts++;
    }
    const GHCLI_Field trailer = {"X-T", 3, "1", 1, 0};
    EXPECT_EQ(ghcli_request_send_trailers(t.r, &trailer, 1), GHCLI_OK);
  };
  t.start(c, o);
  size_t taken = 7;
  EXPECT_EQ(ghcli_request_send(t.r, "x", 1, 0, &taken), GHCLI_ERR_INVALID);
  ASSERT_TRUE(t.finish(loop));
  EXPECT_EQ(t.end.result, GHCLI_OK) << t.why();
  EXPECT_GT(t.rooms, 1);
  EXPECT_GT(s.peers.at(0).seen.size(), 1000000u);
}

TEST(Client, RoomIsNeverToldFromInsideASend) {
  Loop loop;
  const size_t size = 3000000;
  Server s(loop, [&](Peer & p) {
    const size_t at = p.seen.find("\r\n\r\n");
    if (p.stage == 0 && at != std::string::npos && p.seen.size() - at - 4 == size) {
      p.stage = 1;
      p.write(HELLO);
    }
  });
  Client c(loop);
  Told t;
  Url u(s.url("/"));
  GHCLI_RequestOptions o = t.options(u);
  o.method = "POST";
  o.content_kind = GHCLI_CONTENT_LENGTH;
  o.content_length = size;
  bool inside = false, room = false;
  int told_inside = 0, shorts = 0;
  t.on_room = [&] {
    room = true;
    told_inside += inside;
  };
  t.start(c, o);
  const std::string body(size, 'b');
  size_t at = 0;
  while (at < size) {
    ASSERT_TRUE(loop.until([&] { return room || t.ends > 0; }));
    ASSERT_EQ(t.ends, 0) << t.why();
    size_t taken = 0;
    inside = true;
    ASSERT_EQ(ghcli_request_send(t.r, body.data() + at, size - at, 1, &taken),
        GHCLI_OK);
    inside = false;
    at += taken;
    room = false;
    shorts += at < size;
    ASSERT_EQ(told_inside, 0)
      << "[check: room-not-inside]";
  }
  EXPECT_GT(shorts, 0);
  ASSERT_TRUE(t.finish(loop));
  EXPECT_EQ(t.end.result, GHCLI_OK) << t.why();
}

TEST(Client, ContentWaitsForTheServersContinue) {
  Loop loop;
  Server s(loop, [](Peer & p) {
    if (p.stage == 0 && p.asked()) {
      p.stage = 1;
      EXPECT_EQ(p.seen.find("body!"), std::string::npos);
      p.write("HTTP/1.1 100 Continue\r\n\r\n");
    } else if (p.stage == 1 && p.seen.find("body!") != std::string::npos) {
      p.stage = 2;
      p.write(HELLO);
    }
  });
  GHCLI_ClientConfig cfg = config();
  cfg.timeouts.expect_ms = 9000;
  Client c(loop, cfg);
  Told t;
  Url u(s.url("/"));
  GHCLI_RequestOptions o = t.options(u);
  o.method = "PUT";
  o.content_kind = GHCLI_CONTENT_BYTES;
  o.content = "body!";
  o.content_length = 5;
  o.expect_continue = 1;
  t.start(c, o);
  ASSERT_TRUE(t.finish(loop));
  EXPECT_EQ(t.interim, std::vector<int>{100});
  EXPECT_EQ(t.status, 200);
}

TEST(Client, AServerIsMadeToWaitForContentNobodyConsumes) {
  Loop loop;
  const size_t size = 8 << 20;
  std::string body(size, 'z');
  Server s(loop,
      always("HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(size) +
          "\r\n\r\n" + body));
  GHCLI_ClientConfig cfg = config();
  cfg.limits.max_stream_buffered_bytes = 65536;
  Client c(loop, cfg);
  Told t;
  t.consume = false;
  Url u(s.url("/"));
  t.start(c, t.options(u));
  ASSERT_TRUE(loop.until([&] { return t.held >= 65536; }));
  loop.run_for(50);
  EXPECT_EQ(t.held, 65536u)
      << "[check: content-bounded]";
  EXPECT_FALSE(s.peers.at(0).pending.empty());
  // What was held back comes when there is room for it.
  while (t.ends == 0) {
    const size_t n = t.held;
    t.held = 0;
    ASSERT_EQ(ghcli_request_consume(t.r, n), GHCLI_OK);
    ASSERT_TRUE(loop.until([&] { return t.held > 0 || t.ends > 0; }));
  }
  EXPECT_EQ(t.end.result, GHCLI_OK) << t.why();
  EXPECT_TRUE(t.body == body);
  EXPECT_EQ(ghcli_request_consume(t.r, 1), GHCLI_OK);
}

TEST(Client, TheEndOfTheConnectionWaitsForContentHeldBack) {
  Loop loop;
  std::string body(300000, 'y');
  Server s(loop, always("HTTP/1.1 200 OK\r\n\r\n" + body, true));
  GHCLI_ClientConfig cfg = config();
  cfg.limits.max_stream_buffered_bytes = 1000;
  Client c(loop, cfg);
  Told t;
  t.consume = false;
  Url u(s.url("/"));
  t.start(c, t.options(u));
  while (t.ends == 0) {
    ASSERT_TRUE(loop.until([&] { return t.held > 0 || t.ends > 0; }));
    const size_t n = t.held;
    t.held = 0;
    ASSERT_EQ(ghcli_request_consume(t.r, n), GHCLI_OK);
  }
  EXPECT_EQ(t.end.result, GHCLI_OK) << t.why();
  EXPECT_TRUE(t.body == body) << t.body.size();
}

TEST(Client, WhatArrivedBeforeAResetIsToldFirst) {
  Loop loop;
  Server s(loop,
      always("HTTP/1.1 200 OK\r\nContent-Length: 9000\r\n\r\n" +
          std::string(4000, 'x')));
  GHCLI_ClientConfig cfg = config();
  cfg.limits.max_stream_buffered_bytes = 1000;
  Client c(loop, cfg);
  Told t;
  t.consume = false;
  Url u(s.url("/"));
  t.start(c, t.options(u));
  ASSERT_TRUE(loop.until([&] { return t.held > 0; }));
  s.peers.at(0).abort();
  loop.run_for(30);
  while (t.ends == 0) {
    const size_t n = t.held;
    t.held = 0;
    ASSERT_EQ(ghcli_request_consume(t.r, n), GHCLI_OK);
    ASSERT_TRUE(loop.until([&] { return t.held > 0 || t.ends > 0; }));
  }
  EXPECT_EQ(t.end.cause, GHCLI_CAUSE_CUT);
  EXPECT_EQ(t.body.size(), 4000u)
      << "[check: held-before-eof]";
}

TEST(Client, AResponseCutShortIsSaidToBe) {
  Loop loop;
  Server s(loop, always("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nhello", true));
  Client c(loop);
  Told t;
  Url u(s.url("/"));
  t.start(c, t.options(u));
  ASSERT_TRUE(t.finish(loop));
  EXPECT_EQ(t.end.result, GHCLI_ERR_IO);
  EXPECT_EQ(t.why(), "cut receiving 2 -");
  EXPECT_EQ(t.body, "hello");
}

TEST(Client, AConnectionDroppedBeforeAResponseMayHaveBeenProcessed) {
  Loop loop;
  Server s(loop, [](Peer & p) {
    if (p.asked()) {
      p.abort();
    }
  });
  Client c(loop);
  Told t;
  Url u(s.url("/"));
  t.start(c, t.options(u));
  ASSERT_TRUE(t.finish(loop));
  EXPECT_EQ(t.why(), "cut waiting 1 -");
}

TEST(Client, NonsenseIsAProtocolError) {
  Loop loop;
  Server s(loop, always("SSH-2.0-other\r\n\r\n"));
  Client c(loop);
  Told t;
  Url u(s.url("/"));
  t.start(c, t.options(u));
  ASSERT_TRUE(t.finish(loop));
  EXPECT_EQ(t.end.cause, GHCLI_CAUSE_PROTOCOL);
  EXPECT_NE(t.end.result, GHCLI_OK);
}

// ---- Where a request may go --------------------------------------------------------

TEST(ClientPlaces, NothingListeningIsAConnectFailure) {
  Loop loop;
  std::string url;
  {
    Server s(loop, always(HELLO));
    url = s.url("/");
  }
  Client c(loop);
  Told t;
  Url u(url);
  t.start(c, t.options(u));
  ASSERT_TRUE(t.finish(loop));
  EXPECT_EQ(t.why(), "connect connecting 0 -");
  EXPECT_EQ(t.end.dial.failure, GNIO_DIAL_REFUSED);
  EXPECT_NE(t.end.dial.os_error, 0);
}

TEST(ClientPlaces, ANameIsLookedUp) {
  Loop loop;
  Server s(loop, always(HELLO));
  Names names("127.0.0.1");
  GHCLI_ClientConfig cfg = config();
  cfg.resolver = &names.r;
  Client c(loop, cfg);
  Told t;
  Url u(s.url("/", "Site.Example"));
  t.start(c, t.options(u));
  ASSERT_TRUE(t.finish(loop));
  EXPECT_EQ(t.body, "hello");
  EXPECT_EQ(names.asked, std::vector<std::string>{"site.example"});
  EXPECT_NE(s.peers.at(0).seen.find("Host: site.example:"), std::string::npos);

  Told gone;
  Url g(s.url("/", "gone.example"));
  gone.start(c, gone.options(g));
  ASSERT_TRUE(gone.finish(loop));
  EXPECT_EQ(gone.why(), "resolve connecting 0 -");
}

TEST(ClientPlaces, LocalhostIsThisMachineWithoutALookup) {
  Loop loop;
  Server s(loop, always(HELLO));
  Names names("192.0.2.1");
  GHCLI_ClientConfig cfg = config();
  cfg.resolver = &names.r;
  Client c(loop, cfg);
  for (const char * host : {"localhost", "localhost.", "app.localhost"}) {
    Told t;
    Url u(s.url("/", host));
    t.start(c, t.options(u));
    ASSERT_TRUE(t.finish(loop)) << host << " [check: localhost-not-asked]";
    EXPECT_EQ(t.body, "hello") << host << ": " << t.why();
  }
  EXPECT_TRUE(names.asked.empty());
  Told t;
  Url u(s.url("/", "notlocalhost"));
  t.start(c, t.options(u));
  ASSERT_TRUE(loop.until([&] { return !names.asked.empty(); }))
      << "[check: localhost-whole-label]";
  EXPECT_EQ(names.asked.at(0), "notlocalhost");
}

TEST(ClientPlaces, ARuleRefusesWhateverLeadsToThisMachine) {
  Loop loop;
  Server s(loop, always(HELLO));
  Names names("127.0.0.1");
  const GNIO_AddressRule zero = {};
  GHCLI_ClientConfig cfg = config();
  cfg.resolver = &names.r;
  cfg.address_rule = &zero;
  Client c(loop, cfg);
  for (const char * host : {"127.0.0.1", "localhost", "site.example"}) {
    Told t;
    Url u(s.url("/", host));
    t.start(c, t.options(u));
    ASSERT_TRUE(t.finish(loop)) << host;
    EXPECT_EQ(t.end.result, GHCLI_ERR_REFUSED) << host;
    EXPECT_EQ(t.why(), "policy connecting 0 -") << host
      << "[check: rule-applied]";
  }
  EXPECT_TRUE(s.peers.empty());
}

TEST(ClientPlaces, ARequestsRuleCanOnlyBeStricter) {
  Loop loop;
  Server s(loop, always(HELLO));
  Url u(s.url("/"));
  const GNIO_AddressRule zero = {};
  GNIO_AddressRule all = {};
  all.allow = GNIO_ADDRESS_ALL;
  {
    Client c(loop);
    Told t;
    GHCLI_RequestOptions o = t.options(u);
    o.address_rule = &zero;
    t.start(c, o);
    ASSERT_TRUE(t.finish(loop));
    EXPECT_EQ(t.end.cause, GHCLI_CAUSE_POLICY)
      << "[check: request-rule-applied]";
    Told ok;
    o = ok.options(u);
    o.address_rule = &all;
    ok.start(c, o);
    ASSERT_TRUE(ok.finish(loop));
    EXPECT_EQ(ok.end.result, GHCLI_OK);
  }
  GHCLI_ClientConfig cfg = config();
  cfg.address_rule = &zero;
  Client c(loop, cfg);
  Told t;
  GHCLI_RequestOptions o = t.options(u);
  o.address_rule = &all;
  t.start(c, o);
  ASSERT_TRUE(t.finish(loop));
  EXPECT_EQ(t.end.cause, GHCLI_CAUSE_POLICY)
      << "[check: request-rule-not-looser]";
}

TEST(ClientPlaces, TheClientsCallbackRefusesAUrl) {
  Loop loop;
  Server s(loop, always(HELLO));
  GHCLI_ClientConfig cfg = config();
  int asked = 0;
  cfg.allow_user = &asked;
  cfg.allow = [](void * n, const GHCLI_Url * url) {
    ++*static_cast<int *>(n);
    return std::string(url->path) == "/yes" ? 1 : 0;
  };
  Client c(loop, cfg);
  Told no, yes;
  Url n(s.url("/no")), y(s.url("/yes"));
  no.start(c, no.options(n));
  yes.start(c, yes.options(y));
  ASSERT_TRUE(no.finish(loop));
  ASSERT_TRUE(yes.finish(loop));
  EXPECT_EQ(no.why(), "policy starting 0 -")
      << "[check: allow-asked]";
  EXPECT_EQ(yes.end.result, GHCLI_OK);
  EXPECT_EQ(asked, 2);
  EXPECT_EQ(s.peers.size(), 1u);
}

// ---- Limits ----------------------------------------------------------------------------

TEST(ClientLimits, EachTimeLimitIsNamed) {
  Loop loop;
  Server s(loop, [](Peer &) {});
  Names names("127.0.0.1");
  GHCLI_ClientConfig cfg = config();
  cfg.resolver = &names.r;
  cfg.timeouts.connect_ms = 60;
  cfg.timeouts.response_head_ms = 400;
  Client c(loop, cfg);
  Url served(s.url("/")), silent(s.url("/", "silent.example"));
  Told head, total, connect, both;
  bool in_time = false;
  total.on_end = [&] { in_time = head.ends == 0; };
  head.start(c, head.options(served));
  GHCLI_RequestOptions o = total.options(served);
  o.request_ms = 30;
  total.start(c, o);
  connect.start(c, connect.options(silent));
  o = both.options(silent);
  o.request_ms = 30;
  both.start(c, o);
  for (Told * t : {&head, &total, &connect, &both}) {
    ASSERT_TRUE(t->finish(loop));
    EXPECT_EQ(t->end.result, GHCLI_ERR_IO);
  }
  EXPECT_EQ(head.why(), "timeout waiting 1 response_head_ms");
  EXPECT_EQ(total.why(), "timeout waiting 1 request_ms");
  EXPECT_TRUE(in_time) << "[check: request-ms]";
  EXPECT_EQ(connect.why(), "timeout connecting 0 connect_ms");
  EXPECT_EQ(both.why(), "timeout connecting 0 request_ms");
  EXPECT_GE(connect.end.dial.duration_ms, 60u);
}

TEST(ClientLimits, ConnectionsAreCounted) {
  Loop loop;
  Server s(loop, [](Peer &) {});
  GHCLI_ClientConfig cfg = config();
  cfg.limits.max_connections = 2;
  cfg.limits.max_connections_per_key = 2;
  Client c(loop, cfg);
  Url u(s.url("/"));
  Told a, b, third;
  a.start(c, a.options(u));
  b.start(c, b.options(u));
  third.start(c, third.options(u));
  ASSERT_TRUE(third.finish(loop)) << "[check: connections-capped]";
  EXPECT_EQ(third.end.result, GHCLI_ERR_LIMIT);
  EXPECT_EQ(third.why(), "limit starting 0 max_connections");
  EXPECT_EQ(a.ends + b.ends, 0);
  ASSERT_EQ(ghcli_request_cancel(a.r), GHCLI_OK);
  ASSERT_TRUE(a.finish(loop));
  loop.run_for(20);
  Told again;
  again.start(c, again.options(u));
  loop.run_for(30);
  EXPECT_EQ(again.ends, 0) << again.why();
}

// ---- Canceling and releasing ----------------------------------------------------------------

TEST(ClientCancel, AnywhereItEndsOnceAndNeverInsideTheCall) {
  Loop loop;
  Server s(loop, [](Peer &) {});
  Names names("127.0.0.1");
  GHCLI_ClientConfig cfg = config();
  cfg.resolver = &names.r;
  Client c(loop, cfg);
  Url u(s.url("/")), silent(s.url("/", "silent.example"));
  Told unstarted, early, looking, waiting;
  GHCLI_RequestOptions o = unstarted.options(u);
  ASSERT_EQ(ghcli_request_create(c.c, &o, &unstarted.r), GHCLI_OK);
  EXPECT_EQ(ghcli_request_cancel(unstarted.r), GHCLI_ERR_INVALID);
  early.start(c, early.options(u));
  EXPECT_EQ(ghcli_request_cancel(early.r), GHCLI_OK);
  looking.start(c, looking.options(silent));
  waiting.start(c, waiting.options(u));
  ASSERT_TRUE(loop.until([&] {
    return !names.asked.empty() && !s.peers.empty() && s.peers.at(0).asked();
  }));
  for (Told * t : {&looking, &waiting}) {
    EXPECT_EQ(ghcli_request_cancel(t->r), GHCLI_OK);
    EXPECT_EQ(ghcli_request_cancel(t->r), GHCLI_OK);
    EXPECT_EQ(t->ends, 0)
      << "[check: cancel-not-inside]";
  }
  for (Told * t : {&early, &looking, &waiting}) {
    ASSERT_TRUE(t->finish(loop));
  }
  loop.run_for(20);
  EXPECT_EQ(early.why(), "canceled starting 0 -");
  EXPECT_EQ(looking.why(), "canceled connecting 0 -");
  EXPECT_EQ(waiting.why(), "canceled waiting 1 -");
  EXPECT_EQ(names.canceled, 1)
      << "[check: dial-canceled]";
  for (Told * t : {&early, &looking, &waiting}) {
    EXPECT_EQ(t->ends, 1);
    EXPECT_EQ(ghcli_request_cancel(t->r), GHCLI_OK);
    EXPECT_EQ(ghcli_request_start(t->r, loop.gcu), GHCLI_ERR_INVALID);
  }
  EXPECT_TRUE(s.peers.at(0).ended);
}

TEST(ClientCancel, FromInsideACallback) {
  Loop loop;
  Server s(loop, always(HELLO));
  Client c(loop);
  Url u(s.url("/"));
  Told head, content;
  head.on_head = [&] {
    EXPECT_EQ(ghcli_request_cancel(head.r), GHCLI_OK);
    EXPECT_EQ(head.ends, 0);
  };
  head.start(c, head.options(u));
  ASSERT_TRUE(head.finish(loop));
  // A release takes effect at once: no callback begins after it.
  content.on_head = [&] { content.release(); };
  content.start(c, content.options(u));
  ASSERT_TRUE(loop.until([&] { return content.status != 0; }));
  loop.run_for(20);
  EXPECT_EQ(content.body, "")
      << "[check: release-silences]";
  EXPECT_EQ(content.ends, 0);
}

TEST(ClientCancel, AReleaseInTheEndIsSafe) {
  Loop loop;
  Server s(loop, always(HELLO));
  Client c(loop);
  Url u(s.url("/"));
  Told t;
  t.on_end = [&] { t.release(); };
  t.start(c, t.options(u));
  ASSERT_TRUE(t.finish(loop));
  EXPECT_EQ(t.end.result, GHCLI_OK);
}

TEST(ClientCancel, FromAnotherThread) {
  Loop loop;
  Server s(loop, [](Peer &) {});
  Client c(loop);
  Url u(s.url("/"));
  for (int i = 0; i < 50; i++) {
    Told canceled, released;
    canceled.start(c, canceled.options(u));
    released.start(c, released.options(u));
    std::thread other([&] {
      if (i % 2) {
        std::this_thread::sleep_for(std::chrono::microseconds(i * 20));
      }
      EXPECT_EQ(ghcli_request_cancel(canceled.r), GHCLI_OK);
      released.release();
    });
    const bool ended = canceled.finish(loop);
    other.join();
    ASSERT_TRUE(ended);
    EXPECT_EQ(canceled.end.cause, GHCLI_CAUSE_CANCELED);
    EXPECT_EQ(canceled.ends, 1);
  }
}

TEST(ClientLife, AClientInUseIsNotDestroyed) {
  Loop loop;
  Server s(loop, [](Peer &) {});
  Client c(loop);
  Url u(s.url("/"));
  Told t;
  GHCLI_RequestOptions o = t.options(u);
  ASSERT_EQ(ghcli_request_create(c.c, &o, &t.r), GHCLI_OK);
  EXPECT_EQ(ghcli_client_destroy(c.c), GHCLI_ERR_REFUSED);
  ASSERT_EQ(ghcli_request_start(t.r, loop.gcu), GHCLI_OK);
  // The refusal took nothing apart.
  ASSERT_TRUE(loop.until([&] { return !s.peers.empty(); }))
      << "[check: client-in-use]";
  t.release();
  EXPECT_EQ(ghcli_client_destroy(c.c), GHCLI_ERR_REFUSED);
  EXPECT_EQ(ghcli_client_destroy(nullptr), GHCLI_OK);
}

// ---- What is refused ---------------------------------------------------------------------------

TEST(ClientRefuses, SettingsItCannotUse) {
  GHCLI_Client * c = nullptr;
  GHCLI_ClientConfig cfg = config();
  EXPECT_EQ(ghcli_client_create(&cfg, nullptr), GHCLI_ERR_INVALID);
  cfg.limits.max_connections = 0;
  EXPECT_EQ(ghcli_client_create(&cfg, &c), GHCLI_ERR_INVALID);
  cfg = config();
  cfg.timeouts.connect_ms = 0;
  EXPECT_EQ(ghcli_client_create(&cfg, &c), GHCLI_ERR_INVALID);
  cfg = config();
  cfg.user_agent = "a\r\nX-Other: 1";
  EXPECT_EQ(ghcli_client_create(&cfg, &c), GHCLI_ERR_INVALID)
      << "[check: agent-checked]";
  EXPECT_EQ(c, nullptr);
  ASSERT_EQ(ghcli_client_create(nullptr, &c), GHCLI_OK);
  EXPECT_EQ(ghcli_client_destroy(c), GHCLI_OK);
}

TEST(ClientRefuses, RequestsThatCannotBeSent) {
  Loop loop;
  Client c(loop);
  Url u("http://127.0.0.1/"), tls("https://127.0.0.1/");
  Told t;
  GHCLI_Request * r = nullptr;
  auto made = [&](const std::function<void(GHCLI_RequestOptions &)> & change) {
    GHCLI_RequestOptions o = t.options(u);
    change(o);
    return ghcli_request_create(c.c, &o, &r);
  };
  const GHCLI_Field host = {"Host", 4, "x", 1, 0};
  const GHCLI_Field split = {"X", 1, "a\r\nb", 4, 0};
  const GHCLI_Field secret = {"Cookie", 6, "a=b", 3, 0};
  EXPECT_EQ(made([&](auto & o) { o.url = tls.u; }), GHCLI_ERR_UNSUPPORTED);
  EXPECT_EQ(made([](auto & o) { o.url = nullptr; }), GHCLI_ERR_INVALID);
  EXPECT_EQ(made([](auto & o) { o.handler.on_end = nullptr; }), GHCLI_ERR_INVALID);
  EXPECT_EQ(made([](auto & o) { o.method = "CONNECT"; }), GHCLI_ERR_INVALID);
  EXPECT_EQ(made([](auto & o) { o.method = "G T"; }), GHCLI_ERR_INVALID);
  EXPECT_EQ(made([](auto & o) { o.method = ""; }), GHCLI_ERR_INVALID);
  EXPECT_EQ(made([](auto & o) { o.field_count = 1; }), GHCLI_ERR_INVALID);
  EXPECT_EQ(made([&](auto & o) { o.fields = &host; o.field_count = 1; }),
      GHCLI_ERR_INVALID);
  EXPECT_EQ(made([&](auto & o) { o.fields = &split; o.field_count = 1; }),
      GHCLI_ERR_INVALID)
      << "[check: request-checked]";
  EXPECT_EQ(made([&](auto & o) {
    o.method = "TRACE";
    o.fields = &secret;
    o.field_count = 1;
  }),
      GHCLI_ERR_INVALID);
  EXPECT_EQ(made([](auto & o) { o.expect_continue = 1; }), GHCLI_ERR_INVALID);
  EXPECT_EQ(made([](auto & o) {
    o.content_kind = GHCLI_CONTENT_BYTES;
    o.content_length = 1;
  }),
      GHCLI_ERR_INVALID);
  EXPECT_EQ(made([](auto & o) {
    o.content_kind = GHCLI_CONTENT_STREAMED;
    o.handler.on_room = nullptr;
  }),
      GHCLI_ERR_INVALID);
  EXPECT_EQ(made([](auto & o) {
    o.content_kind = static_cast<GHCLI_ContentKind>(9);
  }),
      GHCLI_ERR_INVALID);
  EXPECT_EQ(r, nullptr);
  EXPECT_EQ(ghcli_request_start(nullptr, loop.gcu), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_request_cancel(nullptr), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_request_consume(nullptr, 0), GHCLI_ERR_INVALID);
  ghcli_request_release(nullptr);
}

TEST(ClientNames, EveryCauseAndPhaseHasItsOwn) {
  std::vector<std::string> seen;
  for (int i = 0; i < GHCLI_CAUSE_COUNT; i++) {
    seen.push_back(ghcli_cause_string(static_cast<GHCLI_Cause>(i)));
  }
  for (int i = 0; i < GHCLI_PHASE_COUNT; i++) {
    seen.push_back(ghcli_phase_string(static_cast<GHCLI_Phase>(i)));
  }
  seen.push_back(ghcli_cause_string(GHCLI_CAUSE_COUNT));
  std::sort(seen.begin(), seen.end());
  EXPECT_EQ(std::adjacent_find(seen.begin(), seen.end()), seen.end());
  EXPECT_STREQ(ghcli_cause_string(static_cast<GHCLI_Cause>(-1)), "unknown");
  EXPECT_STREQ(ghcli_phase_string(GHCLI_PHASE_COUNT), "unknown");
}

// ---- ghcli_fetch() -----------------------------------------------------------------------------

namespace {

struct Got {
  int calls = 0;
  int status = 0;
  std::string content, field, trailer;
  GHCLI_End end{};
  static void done(void * user, const GHCLI_Fetched * f) {
    Got * g = static_cast<Got *>(user);
    g->calls++;
    g->status = f->status;
    g->end = f->end;
    g->content.assign(reinterpret_cast<const char *>(f->content), f->content_len);
    GHTTP_Field v;
    if (f->fields && ghttp_headers_at(f->fields, 0, &v) == GHTTP_OK) {
      g->field = v.value;
    }
    if (f->trailers && ghttp_headers_at(f->trailers, 0, &v) == GHTTP_OK) {
      g->trailer = v.value;
    }
  }
};

GHCLI_RequestOptions get(const Url & u) {
  GHCLI_RequestOptions o;
  std::memset(&o, 0, sizeof o);
  o.url = u.u;
  return o;
}

const char CHUNKED[] = "HTTP/1.1 404 Not Found\r\nX-A: b\r\n"
                       "Transfer-Encoding: chunked\r\n\r\n"
                       "5\r\nhello\r\n6\r\n world\r\n0\r\nX-T: t\r\n\r\n";

} // namespace

TEST(Fetch, CollectsAWholeResponse) {
  Loop loop;
  Server s(loop, always(CHUNKED));
  Client c(loop);
  Url u(s.url("/"));
  const GHCLI_RequestOptions o = get(u);
  Got g, exact, small;
  ASSERT_EQ(ghcli_fetch(c.c, loop.gcu, &o, 1000, Got::done, &g, nullptr), GHCLI_OK);
  ASSERT_EQ(ghcli_fetch(c.c, loop.gcu, &o, 11, Got::done, &exact, nullptr), GHCLI_OK);
  ASSERT_EQ(ghcli_fetch(c.c, loop.gcu, &o, 10, Got::done, &small, nullptr), GHCLI_OK);
  ASSERT_TRUE(loop.until([&] { return g.calls && exact.calls && small.calls; }));
  EXPECT_EQ(g.end.result, GHCLI_OK);
  EXPECT_EQ(g.status, 404);
  EXPECT_EQ(g.content, "hello world");
  EXPECT_EQ(g.field, "b");
  EXPECT_EQ(g.trailer, "t");
  EXPECT_EQ(exact.end.result, GHCLI_OK);
  EXPECT_EQ(small.end.result, GHCLI_ERR_LIMIT)
      << "[check: fetch-bounded]";
  EXPECT_EQ(small.end.cause, GHCLI_CAUSE_LIMIT);
  EXPECT_STREQ(small.end.setting, "max_bytes");
}

TEST(Fetch, HasNoDefaultBound) {
  Loop loop;
  Client c(loop);
  Url u("http://127.0.0.1/");
  GHCLI_RequestOptions o = get(u);
  Got g;
  EXPECT_EQ(ghcli_fetch(c.c, loop.gcu, &o, 0, Got::done, &g, nullptr),
      GHCLI_ERR_INVALID)
      << "[check: fetch-zero-refused]";
  EXPECT_EQ(ghcli_fetch(c.c, loop.gcu, &o, 1, nullptr, &g, nullptr),
      GHCLI_ERR_INVALID);
  o.content_kind = GHCLI_CONTENT_STREAMED;
  EXPECT_EQ(ghcli_fetch(c.c, loop.gcu, &o, 1, Got::done, &g, nullptr),
      GHCLI_ERR_INVALID);
  o.content_kind = GHCLI_CONTENT_NONE;
  o.method = "CONNECT";
  EXPECT_EQ(ghcli_fetch(c.c, loop.gcu, &o, 1, Got::done, &g, nullptr),
      GHCLI_ERR_INVALID);
  loop.run_for(5);
  EXPECT_EQ(g.calls, 0);
}

TEST(Fetch, ReleasedItSaysNothing) {
  Loop loop;
  Server s(loop, always(CHUNKED));
  Client c(loop);
  Url u(s.url("/"));
  const GHCLI_RequestOptions o = get(u);
  Got g;
  GHCLI_Request * r = nullptr;
  ASSERT_EQ(ghcli_fetch(c.c, loop.gcu, &o, 99, Got::done, &g, &r), GHCLI_OK);
  ghcli_request_release(r);
  loop.run_for(30);
  EXPECT_EQ(g.calls, 0);
}

// Refuse each allocation in turn. Whatever fails, it is told once or not at all,
// and nothing is lost.
TEST(Fetch, EveryAllocationMayFail) {
  Loop loop;
  Server s(loop, always(CHUNKED));
  Url u(s.url("/"));
  GHCLI_RequestOptions o = get(u);
  o.method = "PUT";
  o.content_kind = GHCLI_CONTENT_BYTES;
  o.content = "x";
  o.content_length = 1;
  int whole = 0, told = 0;
  for (long at = 0; whole == 0; at++) {
    ASSERT_LT(at, 1000);
    counting_allocator::Counting memory;
    memory.fail_at = at;
    GHCLI_ClientConfig cfg = config();
    cfg.allocator = &memory.allocator;
    GHCLI_Client * c = nullptr;
    const GHCLI_Result made = ghcli_client_create(&cfg, &c);
    if (made == GHCLI_OK) {
      Got g;
      const GHCLI_Result r =
          ghcli_fetch(c, loop.gcu, &o, 1000, Got::done, &g, nullptr);
      if (r == GHCLI_OK) {
        ASSERT_TRUE(loop.until([&] { return g.calls > 0; })) << at;
        EXPECT_EQ(g.calls, 1);
        if (g.end.result == GHCLI_OK) {
          EXPECT_EQ(g.content, "hello world") << at;
          EXPECT_EQ(g.trailer, "t") << at;
          whole = memory.fail_at.load() >= 0; // nothing was refused
        } else {
          EXPECT_EQ(g.end.result, GHCLI_ERR_OOM) << at << " " << g.end.cause;
          EXPECT_EQ(g.end.cause, GHCLI_CAUSE_MEMORY) << at;
          told++;
        }
      } else {
        EXPECT_EQ(r, GHCLI_ERR_OOM) << at;
      }
      ASSERT_TRUE(
          loop.until([&] { return ghcli_client_destroy(c) == GHCLI_OK; }))
          << at;
    } else {
      EXPECT_EQ(made, GHCLI_ERR_OOM) << at;
    }
    EXPECT_EQ(memory.allocations.load(), memory.frees.load()) << at;
    EXPECT_EQ(memory.Damaged(), 0u) << at;
  }
  EXPECT_GT(told, 3);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

/**
 * @file
 *
 * Responses whose content is coded, over sockets.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-client/http-client.h>

#include <cstring>
#include <functional>
#include <string>
#include <vector>

#include "client_world.h"
#include "coded.h"
#include "counting_allocator.h"

using namespace page;

namespace {

std::string with(const std::string & fields, const std::string & content) {
  return "HTTP/1.1 200 OK\r\n" + fields +
      "Content-Length: " + std::to_string(content.size()) + "\r\n\r\n" + content;
}

using Change = std::function<void(GHCLI_RequestOptions &)>;

// One request; `events` is what was told, in order.
struct Ran : Told {
  std::string events;
  int decoded = -1;
  GHCLI_RequestOptions prepare(const Url & u) {
    GHCLI_RequestOptions o = options(u);
    o.handler.on_head = [](void * t, GHCLI_Request *, const GHCLI_Head * h) {
      Ran * me = static_cast<Ran *>(static_cast<Told *>(t));
      me->status = h->status;
      me->decoded = h->decoded;
      me->events += "h";
    };
    on_content = [this] { events += events.back() == 'c' ? "" : "c"; };
    on_end = [this] { events += "e"; };
    return o;
  }
  Ran() = default;
  Ran(Client & c, Server & s, const Change & more = {}) {
    Url u(s.url("/"));
    GHCLI_RequestOptions o = prepare(u);
    if (more) {
      more(o);
    }
    start(c, o);
    EXPECT_TRUE(finish(c.loop));
  }
};

GHCLI_Field field(const char * name, const char * value) {
  GHCLI_Field f{};
  f.name = name;
  f.name_len = std::strlen(name);
  f.value = value;
  f.value_len = std::strlen(value);
  return f;
}

} // namespace

TEST(ClientDecode, ContentComesDecoded) {
  const std::string text = prose(300000);
  const char * const codings[][2] = {
      {"gzip", "gzip"}, {"deflate", "zlib"}, {"br", "brotli"}, {"zstd", "zstd"}};
  for (const auto & one : codings) {
    SCOPED_TRACE(one[0]);
    Loop loop;
    Server s(loop, always(with(std::string("Content-Encoding: ") + one[0] + "\r\n",
                       coded(one[1], text))));
    Client c(loop);
    Ran t(c, s);
    EXPECT_TRUE(t.body == text) << t.body.size() << " [check: decoded]";
    EXPECT_EQ(t.why(), "none receiving 2 -");
    EXPECT_EQ(t.decoded, 1);
    EXPECT_EQ(t.events, "hce");
    EXPECT_NE(s.peers.at(0).seen.find("\r\nAccept-Encoding: gzip, deflate, br, zstd\r\n"),
        std::string::npos)
        << s.peers.at(0).seen;
    Ran again(c, s);
    EXPECT_EQ(again.end.reused, 1);
  }
}

TEST(ClientDecode, ContentThatIsNotToBeDecodedComesAsItIs) {
  const std::string in = coded("gzip", "text");
  static const GHCLI_Field accept[] = {field("ACCEPT-encoding", "gzip")};
  static const GHCLI_Field range[] = {field("Range", "bytes=0-")};
  struct Case {
    const char * name;
    std::string response;
    Change change;
    bool asks;
  };
  const std::string gz = with("Content-Encoding: gzip\r\n", in);
  const Case cases[] = {
      {"its own field", gz,
          [](GHCLI_RequestOptions & o) {
            o.fields = accept;
            o.field_count = 1;
          },
          false},
      {"a range", gz,
          [](GHCLI_RequestOptions & o) {
            o.fields = range;
            o.field_count = 1;
          },
          false},
      {"as sent", gz, [](GHCLI_RequestOptions & o) { o.as_sent = 1; }, false},
      {"no coding", with("", in), nullptr, true},
      {"another coding", with("Content-Encoding: gzip, exi\r\n", in), nullptr, true},
      {"a part", "HTTP/1.1 206 Partial Content" + gz.substr(15), nullptr, true}};
  for (const Case & one : cases) {
    SCOPED_TRACE(one.name);
    Loop loop;
    Server s(loop, always(one.response));
    Client c(loop);
    Ran t(c, s, one.change);
    EXPECT_EQ(t.why(), "none receiving 2 -");
    EXPECT_EQ(t.body, in) << "[check: as-it-came]";
    EXPECT_EQ(t.decoded, 0);
    EXPECT_EQ(s.peers.at(0).seen.find("gzip, deflate") != std::string::npos, one.asks)
        << s.peers.at(0).seen << "[check: accept-encoding-unasked]";
  }
}

TEST(ClientDecode, AHeadHasNoContentToDecode) {
  Loop loop;
  Server s(loop, always("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n"
                        "Content-Length: 99\r\n\r\n"));
  Client c(loop);
  Ran t(c, s, [](GHCLI_RequestOptions & o) { o.method = "HEAD"; });
  EXPECT_EQ(t.why(), "none receiving 2 -");
  EXPECT_EQ(t.decoded, 0) << "[check: decoded-head]";
}

TEST(ClientDecode, TrailersComeAfterTheContent) {
  const std::string in = coded("gzip", "hello");
  char size[24];
  std::snprintf(size, sizeof size, "%zx", in.size());
  Loop loop;
  Server s(loop, always("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length-Not: 1\r\n"
                        "Transfer-Encoding: chunked\r\n\r\n" +
                     std::string(size) + "\r\n" + in + "\r\n0\r\nX-Sum: 7\r\n\r\n"));
  Client c(loop);
  Url u(s.url("/"));
  Told t;
  t.consume = false;
  t.start(c, t.options(u));
  ASSERT_TRUE(t.finish(loop));
  EXPECT_EQ(t.body, "hello");
  EXPECT_EQ(t.trailer, "X-Sum=7") << "[check: decoded-trailers]";
}

TEST(ClientDecode, WhatIsNotReadIsNotDecoded) {
  const std::string text = prose(3 << 20);
  Loop loop;
  Server s(loop, always(with("Content-Encoding: gzip\r\n", coded("gzip", text))));
  GHCLI_ClientConfig cfg = config();
  cfg.limits.max_stream_buffered_bytes = 65536;
  Client c(loop, cfg);
  Url u(s.url("/"));
  Told t;
  t.consume = false;
  t.start(c, t.options(u));
  ASSERT_TRUE(loop.until([&] { return t.held >= 65536; }));
  loop.run_for(100);
  EXPECT_EQ(t.held, 65536u) << "[check: decoded-held-back]";
#ifndef _WIN32
  // Windows's loopback may take the whole response into its own buffers.
  EXPECT_FALSE(s.peers.at(0).pending.empty()) << "the server has to wait";
#endif
  EXPECT_EQ(ghcli_request_consume(t.r, 65537), GHCLI_ERR_INVALID)
      << "[check: decoded-consume-more]";
  // From outside of any callback, a little at a time.
  while (t.ends == 0) {
    const size_t n = t.held > 5000 ? 5000 : t.held;
    ASSERT_GT(n, 0u);
    t.held -= n;
    ASSERT_EQ(ghcli_request_consume(t.r, n), GHCLI_OK);
    ASSERT_TRUE(loop.until([&] { return t.held > 0 || t.ends > 0; }));
  }
  EXPECT_EQ(t.why(), "none receiving 2 -");
  EXPECT_TRUE(t.body == text);
}

TEST(ClientDecode, ContentThatIsNotWholeOrTooMuch) {
  const std::string hello = coded("gzip", "hello");
  struct Case {
    std::string content;
    const char * why;
    std::string body;
  };
  const Case cases[] = {{"this is no gzip", "content receiving 2 -", ""},
      {hello.substr(0, hello.size() - 1), "content receiving 2 -", "hello"},
      {hello + "x", "content receiving 2 -", "hello"},
      {coded("gzip", std::string(3 << 20, 'a')), "limit receiving 2 max_decoded_ratio", "*"},
      {coded("gzip", prose(3000000)), "limit receiving 2 max_content_bytes", "*"},
      {"", "none receiving 2 -", ""}};
  for (const Case & one : cases) {
    SCOPED_TRACE(one.content.size());
    Loop loop;
    Server s(loop, always(with("Content-Encoding: gzip\r\n", one.content)));
    GHCLI_ClientConfig cfg = config();
    cfg.limits.max_content_bytes = 2000000;
    Client c(loop, cfg);
    Ran t(c, s);
    EXPECT_EQ(t.why(), one.why) << "[check: decoded-failure]";
    if (one.body != "*") {
      EXPECT_EQ(t.body, one.body);
    }
    EXPECT_LE(t.body.size(), 2000000u);
    EXPECT_EQ(t.end.result,
        t.end.cause == GHCLI_CAUSE_NONE          ? GHCLI_OK
            : t.end.cause == GHCLI_CAUSE_CONTENT ? GHCLI_ERR_CORRUPT
                                                 : GHCLI_ERR_LIMIT);
  }
}

TEST(ClientDecode, AConnectionCutTellsWhatCame) {
  const std::string text = prose(200000);
  const std::string whole = with("Content-Encoding: gzip\r\n", coded("gzip", text));
  Loop loop;
  Server s(loop, always(whole.substr(0, whole.size() / 2), true));
  Client c(loop);
  Ran t(c, s);
  EXPECT_EQ(t.why(), "cut receiving 2 -") << "[check: decoded-cut]";
  EXPECT_GT(t.body.size(), 50000u);
  EXPECT_TRUE(text.compare(0, t.body.size(), t.body) == 0);
}

TEST(ClientDecode, CanceledFromInsideItEndsOnce) {
  Loop loop;
  Server s(loop, always(with("Content-Encoding: gzip\r\n", coded("gzip", prose(100000)))));
  Client c(loop);
  Url u(s.url("/"));
  Told t, gone;
  t.on_content = [&] { EXPECT_EQ(ghcli_request_cancel(t.r), GHCLI_OK); };
  t.start(c, t.options(u));
  ASSERT_TRUE(t.finish(loop));
  gone.on_content = [&] { gone.release(); };
  GHCLI_RequestOptions o = gone.options(u);
  o.handler.on_content = [](void * me, GHCLI_Request *, const uint8_t *, size_t) {
    static_cast<Told *>(me)->on_content();
  };
  gone.start(c, o);
  loop.run_for(100);
  EXPECT_EQ(gone.ends, 0);
}

// Refuse each allocation in turn, as for content that is not coded.
TEST(ClientDecode, EveryAllocationMayFail) {
  Loop loop;
  const std::string in = coded("gzip", "hello");
  char size[24];
  std::snprintf(size, sizeof size, "%zx", in.size());
  Server s(loop, [&](Peer & p) {
    while (p.stage < p.requests()) {
      p.stage++;
      p.write(p.seen.rfind("GET / ") == p.seen.rfind("GET ")
              ? std::string("HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n")
              : "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n" +
                  std::string(size) + "\r\n" + in + "\r\n0\r\nT: t\r\n\r\n");
    }
  });
  Url u(s.url("/"));
  struct Got {
    int calls = 0;
    int decoded = 0;
    GHCLI_End end{};
    std::string content, trailer;
  };
  GHCLI_RequestOptions o;
  std::memset(&o, 0, sizeof o);
  o.url = u.u;
  bool whole = false;
  int told = 0;
  for (long at = 0; !whole; at++) {
    ASSERT_LT(at, 1000);
    counting_allocator::Counting memory;
    memory.fail_at = at;
    GHCLI_ClientConfig cfg = config();
    cfg.allocator = &memory.allocator;
    GHCLI_Client * c = nullptr;
    const GHCLI_Result made = ghcli_client_create(&cfg, &c, nullptr);
    if (made == GHCLI_OK) {
      Got g;
      const GHCLI_Result r = ghcli_fetch(
          c, loop.gcu, &o, 1000,
          [](void * user, const GHCLI_Fetched * f) {
            Got * me = static_cast<Got *>(user);
            me->calls++;
            me->end = f->end;
            me->decoded = f->decoded;
            me->content.assign(reinterpret_cast<const char *>(f->content), f->content_len);
            GHTTP_Field t;
            if (f->trailers && ghttp_headers_at(f->trailers, 0, &t) == GHTTP_OK) {
              me->trailer = t.value;
            }
          },
          &g, nullptr);
      if (r == GHCLI_OK) {
        ASSERT_TRUE(loop.until([&] { return g.calls > 0; })) << at;
        EXPECT_EQ(g.calls, 1);
        if (g.end.result == GHCLI_OK) {
          EXPECT_EQ(g.content + g.trailer, "hellot") << at;
          EXPECT_EQ(g.decoded, 1);
          EXPECT_EQ(g.end.redirects, 1u);
          whole = memory.fail_at.load() >= 0;
        } else {
          EXPECT_EQ(g.end.cause, GHCLI_CAUSE_MEMORY)
              << at << " [check: decoded-memory-told]";
          told++;
        }
      } else {
        EXPECT_EQ(r, GHCLI_ERR_OOM) << at;
      }
      ASSERT_TRUE(loop.until([&] { return ghcli_client_destroy(c) == GHCLI_OK; }))
          << at << " [check: decoded-memory-leak] its budget is not empty";
    } else {
      EXPECT_EQ(made, GHCLI_ERR_OOM) << at;
    }
    EXPECT_EQ(memory.allocations.load(), memory.frees.load()) << at;
    EXPECT_EQ(memory.Damaged(), 0u) << at;
  }
  EXPECT_GT(told, 5);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

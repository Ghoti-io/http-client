/**
 * @file
 *
 * WebSockets, over sockets, against a server whose frames these tests write.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-client/http-client.h>

#include <algorithm>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "client_world.h"
#include "counting_allocator.h"
#include "proxy_side.h"
#include "ws_side.h"

using namespace page;

namespace {

GHCLI_ClientConfig trusting() {
  GHCLI_ClientConfig c;
  ghcli_client_config_default(&c);
  c.tls.trust = GHCLI_TLS_TRUST_GIVEN;
  c.tls.trust_store = root();
  return c;
}

// One WebSocket that is open, at a server that does nothing by itself.
struct Quiet {
  Loop loop;
  WsSite site{loop};
  Client c;
  Chat t;
  explicit Quiet(const std::function<void(GHCLI_WsOptions &)> & change = nullptr,
      const GHCLI_ClientConfig & cfg = config()) : c(loop, cfg) {
    site.on_frame = [](Line &, const Frame &) {};
    WsUrl u(site.url());
    GHCLI_WsOptions o = t.options(u);
    if (change) {
      change(o);
    }
    t.open(c, o);
    EXPECT_TRUE(t.is_open(loop));
  }
  Line & line() {
    return *site.lines.at(0);
  }
  bool heard(int op, int count = 1) {
    return loop.until([this, op, count] { return line().count(op) >= count; });
  }
};

GHCLI_Result opening(const GHCLI_WsOptions & o) {
  Loop loop;
  Client c(loop);
  GHCLI_WebSocket * ws = nullptr;
  const GHCLI_Result r = ghcli_ws_open(c.c, loop.gcu, &o, &ws);
  ghcli_ws_release(ws);
  return r;
}

} // namespace

// ---- What is asked for ------------------------------------------------------------------

TEST(WsUrl, IsReadInEitherSpelling) {
  struct Case {
    const char * text;
    GHCLI_Result result;
    const char * whole;
  };
  const Case cases[] = {{"ws://a.test/x?y", GHCLI_OK, "http://a.test/x?y"},
      {"WSS://a.test", GHCLI_OK, "https://a.test/"},
      {"ws://a.test:80/", GHCLI_OK, "http://a.test/"},
      {"wss://a.test:80/", GHCLI_OK, "https://a.test:80/"},
      {"https://a.test/", GHCLI_OK, "https://a.test/"},
      {"http://a.test/", GHCLI_OK, "http://a.test/"},
      {"ws://a.test/#", GHCLI_ERR_INVALID, ""}, {"ws://a.test/#x", GHCLI_ERR_INVALID, ""},
      {"ftp://a.test/", GHCLI_ERR_UNSUPPORTED, ""}, {"//a.test/", GHCLI_ERR_INVALID, ""},
      {"ws:/a", GHCLI_ERR_INVALID, ""}};
  for (const Case & one : cases) {
    SCOPED_TRACE(one.text);
    GHCLI_Url * u = nullptr;
    EXPECT_EQ(ghcli_ws_url_parse(one.text, std::strlen(one.text), nullptr, &u), one.result)
        << "[check: ws-url]";
    if (u) {
      char text[64];
      EXPECT_EQ(ghcli_url_write(u, 0, text, sizeof text, nullptr), GHCLI_OK);
      EXPECT_STREQ(text, one.whole);
    }
    ghcli_url_free(u);
  }
  GHCLI_Url * u = nullptr;
  EXPECT_EQ(ghcli_ws_url_parse(nullptr, 0, nullptr, &u), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_ws_url_parse("ws://a", 6, nullptr, nullptr), GHCLI_ERR_INVALID);
  const std::string longest(GHCLI_URL_MAX + 1, 'a');
  EXPECT_EQ(ghcli_ws_url_parse(longest.data(), longest.size(), nullptr, &u), GHCLI_ERR_LIMIT);
}

TEST(WsOptions, ThatCannotWorkAreRefusedAtOnce) {
  WsUrl u("ws://127.0.0.1:9/");
  Url fragment("http://127.0.0.1:9/#x");
  Chat t;
  const char * bad[] = {"a b"};
  const char * twice[] = {"a", "a"};
  const char * none[] = {nullptr};
  const GHCLI_Field key = {"SEC-websocket-Key", 17, "x", 1, 0};
  const GHCLI_Field start = {"Sec-WebSocket-", 14, "x", 1, 0};
  const std::vector<std::function<void(GHCLI_WsOptions &)>> wrong = {
      [&](GHCLI_WsOptions & o) { o.url = nullptr; },
      [&](GHCLI_WsOptions & o) { o.url = fragment.u; },
      [&](GHCLI_WsOptions & o) { o.handler.on_end = nullptr; },
      [&](GHCLI_WsOptions & o) { o.subprotocols = bad; o.subprotocol_count = 1; },
      [&](GHCLI_WsOptions & o) { o.subprotocols = twice; o.subprotocol_count = 2; },
      [&](GHCLI_WsOptions & o) { o.subprotocols = none; o.subprotocol_count = 1; },
      [&](GHCLI_WsOptions & o) { o.subprotocol_count = 1; },
      [&](GHCLI_WsOptions & o) { o.fields = &key; o.field_count = 1; },
      [&](GHCLI_WsOptions & o) { o.fields = &start; o.field_count = 1; },
      [&](GHCLI_WsOptions & o) { o.field_count = 1; },
      [&](GHCLI_WsOptions & o) { o.close_ms = 0; },
      [&](GHCLI_WsOptions & o) { o.max_message_bytes = 0; },
      [&](GHCLI_WsOptions & o) { o.max_frame_bytes = 0; },
      [&](GHCLI_WsOptions & o) { o.max_fragments = 0; },
      [&](GHCLI_WsOptions & o) { o.part_bytes = 3; }};
  for (size_t i = 0; i < wrong.size(); i++) {
    GHCLI_WsOptions o = t.options(u);
    wrong[i](o);
    EXPECT_EQ(opening(o), GHCLI_ERR_INVALID) << i << " [check: ws-options]";
  }
  EXPECT_EQ(opening(t.options(u)), GHCLI_OK);
  Loop loop;
  Client c(loop);
  const GHCLI_WsOptions o = t.options(u);
  GHCLI_WebSocket * ws = nullptr;
  EXPECT_EQ(ghcli_ws_open(nullptr, loop.gcu, &o, &ws), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_ws_open(c.c, nullptr, &o, &ws), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_ws_open(c.c, loop.gcu, nullptr, &ws), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_ws_open(c.c, loop.gcu, &o, nullptr), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_ws_cancel(nullptr), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_ws_unsent(nullptr), 0u);
  EXPECT_EQ(ghcli_ws_ping(nullptr, nullptr, 0), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_ws_close(nullptr, 0, nullptr, 0), GHCLI_ERR_INVALID);
  ghcli_ws_pause(nullptr);
  ghcli_ws_resume(nullptr);
  ghcli_ws_release(nullptr);
  ghcli_ws_options_default(nullptr);
}

// ---- One that goes well --------------------------------------------------------------------

TEST(WebSocket, OpensTalksAndCloses) {
  Loop loop;
  WsSite site(loop);
  site.answer = [](const Asked & a) {
    return switched(a, "Sec-WebSocket-Protocol: chat.2\r\n");
  };
  Client c(loop);
  WsUrl u(site.url("/x?y"));
  Chat t;
  GHCLI_WsOptions o = t.options(u);
  const char * protocols[] = {"chat.1", "chat.2"};
  o.subprotocols = protocols;
  o.subprotocol_count = 2;
  const GHCLI_Field origin = {"Origin", 6, "http://o.test", 13, 0};
  o.fields = &origin;
  o.field_count = 1;
  t.open(c, o);
  EXPECT_EQ(t.close(), GHCLI_ERR_INVALID) << "it is not open";
  size_t taken = 0;
  EXPECT_EQ(ghcli_ws_send(t.ws, 0, "x", 1, 1, &taken), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_ws_ping(t.ws, nullptr, 0), GHCLI_ERR_INVALID);
  ASSERT_TRUE(t.is_open(loop));
  EXPECT_EQ(t.subprotocol, "chat.2");
  EXPECT_EQ(t.compressed, 0);
  const Asked & a = site.asked.at(0);
  EXPECT_EQ(a.line, "GET /x?y HTTP/1.1");
  EXPECT_EQ(value(a, "Host"), "127.0.0.1:" + std::to_string(site.server.port));
  EXPECT_EQ(value(a, "Upgrade"), "websocket") << "[check: ws-upgrade]";
  EXPECT_EQ(value(a, "Connection"), "Upgrade");
  EXPECT_EQ(value(a, "Sec-WebSocket-Version"), "13");
  EXPECT_EQ(value(a, "Sec-WebSocket-Key").size(), 24u);
  EXPECT_EQ(value(a, "Sec-WebSocket-Protocol"), "chat.1, chat.2");
  EXPECT_EQ(value(a, "Origin"), "http://o.test");
  EXPECT_FALSE(a.has("Sec-WebSocket-Extensions"));
  EXPECT_FALSE(a.has("Content-Length"));

  EXPECT_EQ(t.send("one"), GHCLI_OK);
  ASSERT_TRUE(loop.until([&] { return !site.lines.at(0)->frames.empty(); }));
  EXPECT_TRUE(site.lines.at(0)->frames.at(0).masked) << "[check: ws-masked]";
  EXPECT_EQ(t.send("tw", false, 1), GHCLI_OK);
  EXPECT_EQ(t.send("o", true, 1), GHCLI_OK);
  EXPECT_EQ(t.send(""), GHCLI_OK);
  ASSERT_TRUE(loop.until([&] { return t.got.size() == 3; }));
  EXPECT_EQ(t.got, (std::vector<std::string>{"one", "b:two", ""}));
  EXPECT_EQ(t.close(3000, "done"), GHCLI_OK);
  EXPECT_EQ(t.send("late"), GHCLI_ERR_INVALID);
  EXPECT_EQ(t.close(), GHCLI_ERR_INVALID);
  ASSERT_TRUE(t.finish(loop));
  EXPECT_EQ(t.sum(), "none 3000 -");
  EXPECT_EQ(t.reason, "done");
  EXPECT_EQ(t.end.opened, 1);
  EXPECT_EQ(t.end.status, 0);
  EXPECT_EQ(t.end.refusal, nullptr);
  EXPECT_EQ(t.ends, 1);
  EXPECT_EQ(t.send("later"), GHCLI_ERR_INVALID);

  std::vector<std::string> keys;
  for (const Frame & f : site.lines.at(0)->frames) {
    EXPECT_TRUE(f.masked);
    keys.push_back(f.key);
  }
  std::sort(keys.begin(), keys.end());
  EXPECT_GE(keys.size(), 4u);
  EXPECT_EQ(std::unique(keys.begin(), keys.end()), keys.end());
}

TEST(WebSocket, CompressionIsOfferedOnlyWhenAsked) {
  Loop loop;
  WsSite site(loop);
  site.answer = [](const Asked & a) {
    return switched(
        a, "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits=9\r\n");
  };
  Client c(loop);
  WsUrl u(site.url());
  Chat t;
  GHCLI_WsOptions o = t.options(u);
  o.compress = 1;
  t.open(c, o);
  ASSERT_TRUE(t.is_open(loop)) << t.sum() << " [check: ws-window]";
  EXPECT_EQ(t.compressed, 1);
  EXPECT_EQ(value(site.asked.at(0), "Sec-WebSocket-Extensions"),
      "permessage-deflate; client_max_window_bits");
  // The same thousand letters twice, too far apart for the window that was agreed.
  std::string all;
  uint32_t x = 1;
  for (int i = 0; i < 1000; i++) {
    x = x * 1103515245 + 12345;
    all += static_cast<char>('a' + (x >> 16) % 26);
  }
  all += all;
  EXPECT_EQ(t.send(all), GHCLI_OK);
  ASSERT_TRUE(loop.until([&] { return t.got.size() == 1; }));
  EXPECT_EQ(t.got.at(0), all);
  const Frame & f = site.lines.at(0)->frames.at(0);
  EXPECT_EQ(f.first, 0xC1);
  EXPECT_LT(f.payload.size(), all.size());
  EXPECT_GT(f.payload.size(), 1000u);
  EXPECT_EQ(t.close(), GHCLI_OK);
  ASSERT_TRUE(t.finish(loop));
  EXPECT_EQ(t.sum(), "none 1000 -");
}

TEST(WebSocket, TheServerMayCloseFirst) {
  Quiet q;
  q.line().write(text("last") + closing(1001, "bye"));
  ASSERT_TRUE(q.heard(8));
  EXPECT_EQ(q.line().frames.back().code(), 1001);
  q.line().peer->close();
  ASSERT_TRUE(q.t.finish(q.loop));
  EXPECT_EQ(q.t.got, std::vector<std::string>{"last"});
  EXPECT_EQ(q.t.sum() + " " + q.t.reason, "none 1001 - bye");
}

TEST(WebSocket, ADrainedClientSaysThatItIsGoingAway) {
  Quiet q;
  ASSERT_EQ(ghcli_client_drain(q.c.c, 30000, nullptr, nullptr), GHCLI_OK);
  ASSERT_TRUE(q.heard(8)) << "[check: drain-websocket]";
  EXPECT_EQ(q.line().frames.back().code(), 1001);
  q.line().write(closing(1001));
  q.line().peer->close();
  ASSERT_TRUE(q.t.finish(q.loop));
}

// RFC 6455 section 7.1.1: the server closes the connection first, and the client gives it a
// time for that.
TEST(WebSocket, WaitsForTheServerToCloseTheConnection) {
  Quiet q([](GHCLI_WsOptions & o) { o.close_ms = 200; });
  EXPECT_EQ(q.t.close(1000), GHCLI_OK);
  ASSERT_TRUE(q.heard(8));
  q.line().write(closing(1000));
  q.loop.run_for(50);
  EXPECT_EQ(q.t.ends, 0) << "[check: ws-waits-for-the-close]";
  EXPECT_FALSE(q.line().eof);
  ASSERT_TRUE(q.t.finish(q.loop));
  EXPECT_EQ(q.t.sum(), "none 1000 -") << "it was agreed, however it was cut";
}

// ---- An answer that does not open it ---------------------------------------------------------

TEST(WebSocket, TheAnswerIsChecked) {
  struct Case {
    std::function<std::string(const Asked &)> answer;
    const char * why;
  };
  const auto raw = [](const std::string & fields) {
    return [fields](const Asked &) {
      return "HTTP/1.1 101 S\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" + fields +
          "\r\n";
    };
  };
  const auto more = [](const std::string & fields) {
    return [fields](const Asked & a) { return switched(a, fields); };
  };
  const Case cases[] = {{raw(""), "no accept"},
      {raw("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"), "another's accept"},
      {more("Sec-WebSocket-Protocol: other\r\n"), "a subprotocol that was not offered"},
      {more("Sec-WebSocket-Extensions: permessage-deflate\r\n"), "an extension that was not"}};
  for (const Case & one : cases) {
    SCOPED_TRACE(one.why);
    Loop loop;
    WsSite site(loop);
    site.answer = one.answer;
    Client c(loop);
    WsUrl u(site.url());
    Chat t;
    const char * protocols[] = {"chat"};
    GHCLI_WsOptions o = t.options(u);
    o.subprotocols = protocols;
    o.subprotocol_count = 1;
    t.open(c, o);
    ASSERT_TRUE(t.finish(loop)) << "[check: ws-answer-checked]";
    EXPECT_EQ(t.opens, 0);
    EXPECT_EQ(t.sum(), "protocol 0 -");
    EXPECT_EQ(t.end.result, GHCLI_ERR_CORRUPT);
    EXPECT_EQ(t.end.status, 101);
    EXPECT_NE(t.end.refusal, nullptr);
    EXPECT_EQ(t.attempts, 1);
    EXPECT_TRUE(loop.until([&] { return site.server.peers.at(0).ended; }));
    EXPECT_TRUE(site.lines.at(0)->frames.empty());
  }
}

TEST(WebSocket, ARefusalIsTold) {
  Loop loop;
  WsSite site(loop);
  std::string page = "no";
  site.answer = [&](const Asked & a) {
    return a.line.find("away") != std::string::npos
        ? "HTTP/1.1 302 Found\r\nLocation: /\r\nContent-Length: 0\r\n\r\n"
        : "HTTP/1.1 403 Forbidden\r\nX: y\r\nContent-Length: " +
            std::to_string(page.size()) + "\r\n\r\n" + page;
  };
  Client c(loop);
  WsUrl u(site.url()), away(site.url("/away"));
  Chat t;
  t.open(c, t.options(u));
  ASSERT_TRUE(t.finish(loop));
  EXPECT_EQ(t.sum(), "refused 0 -");
  EXPECT_EQ(t.end.result, GHCLI_ERR_REFUSED);
  EXPECT_EQ(t.end.status, 403);
  EXPECT_EQ(t.content, "no");
  EXPECT_EQ(t.end.content_cut, 0);
  EXPECT_NE(ghttp_headers_find(t.end.fields, "x", 0), GHTTP_HEADERS_NPOS);

  page.assign(65536, 'p');
  Chat most;
  most.open(c, most.options(u));
  ASSERT_TRUE(most.finish(loop));
  EXPECT_EQ(most.content.size(), 65536u);
  EXPECT_EQ(most.end.content_cut, 0);
  page.assign(1000000, 'p');
  Chat big;
  big.open(c, big.options(u));
  ASSERT_TRUE(big.finish(loop));
  EXPECT_EQ(big.sum(), "refused 0 -");
  EXPECT_EQ(big.content.size(), 65536u) << "[check: ws-refusal-bounded]";
  EXPECT_EQ(big.end.content_cut, 1);

  Chat gone;
  gone.open(c, gone.options(away));
  ASSERT_TRUE(gone.finish(loop));
  EXPECT_EQ(gone.end.status, 302) << "[check: ws-redirect-not-followed]";
}

TEST(WebSocket, NothingIsSentBeforeTheAnswer) {
  Loop loop;
  WsSite site(loop);
  site.answer = [](const Asked &) { return std::string(); };
  Client c(loop);
  WsUrl u(site.url());
  Chat t;
  GHCLI_WsOptions o = t.options(u);
  o.open_ms = 100;
  t.open(c, o);
  ASSERT_TRUE(t.finish(loop));
  EXPECT_EQ(t.sum(), "timeout 0 request_ms");
  const std::string & seen = site.server.peers.at(0).seen;
  EXPECT_EQ(seen.find("\r\n\r\n") + 4, seen.size()) << "[check: ws-before-the-answer]";
}

TEST(WebSocket, WhatComesWithTheAnswerIsRead) {
  Loop loop;
  WsSite site(loop);
  site.answer = [](const Asked & a) { return switched(a) + text("at once") + text("two"); };
  Client c(loop);
  WsUrl u(site.url());
  Chat t;
  t.open(c, t.options(u));
  ASSERT_TRUE(loop.until([&] { return t.got.size() == 2; })) << "[check: ws-early-data]";
  EXPECT_EQ(t.got.at(0), "at once");
}

TEST(WebSocket, AChallengeIsAnswered) {
  Loop loop;
  WsSite site(loop);
  site.answer = [](const Asked & a) {
    return value(a, "Authorization") == "Basic YTpi"
        ? switched(a)
        : "HTTP/1.1 401 Who\r\nWWW-Authenticate: Basic realm=\"r\"\r\n"
          "Content-Length: 0\r\n\r\n";
  };
  Client c(loop);
  WsUrl u(site.url());
  Chat t;
  GHCLI_WsOptions o = t.options(u);
  o.handler.on_challenge = [](void * me, GHCLI_WebSocket * ws, const GHCLI_Challenged *,
                               GHCLI_Credential * out) {
    EXPECT_EQ(static_cast<Chat *>(me)->ws, ws);
    out->username = "a";
    out->password = "b";
    return 1;
  };
  t.open(c, o);
  ASSERT_TRUE(t.is_open(loop)) << t.sum();
  ASSERT_EQ(site.asked.size(), 2u);
  EXPECT_NE(value(site.asked[0], "Sec-WebSocket-Key"),
      value(site.asked[1], "Sec-WebSocket-Key"))
      << "[check: ws-new-key]";
}

// ---- Messages ----------------------------------------------------------------------------------

TEST(WebSocket, AMaskedFrameOfTheServersEndsIt) {
  Quiet q;
  q.line().write(std::string("\x81\x81\1\2\3\4x", 7));
  ASSERT_TRUE(q.t.finish(q.loop));
  EXPECT_TRUE(q.t.got.empty());
  EXPECT_EQ(q.t.end.cause, GHCLI_CAUSE_PROTOCOL);
  EXPECT_EQ(q.t.end.result, GHCLI_ERR_CORRUPT);
  EXPECT_TRUE(q.loop.until([&] { return q.line().eof || q.line().peer->ended; }));
  ASSERT_EQ(q.line().count(8), 1);
  EXPECT_EQ(q.line().frames.back().code(), 1002);
}

TEST(WebSocket, AMessageOverItsLimitEndsIt) {
  Quiet q([](GHCLI_WsOptions & o) { o.max_message_bytes = 10; });
  size_t taken = 1;
  EXPECT_EQ(ghcli_ws_send(q.t.ws, 0, "01234567890", 11, 1, &taken), GHCLI_ERR_LIMIT);
  EXPECT_EQ(taken, 0u);
  q.line().write(text("0123456789"));
  q.line().write(text("01234567890"));
  ASSERT_TRUE(q.t.finish(q.loop));
  EXPECT_EQ(q.t.got, std::vector<std::string>{"0123456789"});
  EXPECT_EQ(q.t.end.cause, GHCLI_CAUSE_LIMIT);
  EXPECT_STREQ(q.t.end.setting, "max_message_bytes");
}

TEST(WebSocket, FramesHaveLimitsOfTheirOwn) {
  Quiet big([](GHCLI_WsOptions & o) { o.max_frame_bytes = 10; });
  big.line().write(text("01234567890"));
  ASSERT_TRUE(big.t.finish(big.loop));
  EXPECT_EQ(big.t.end.cause, GHCLI_CAUSE_LIMIT);
  EXPECT_STREQ(big.t.end.setting, "max_frame_bytes") << "[check: ws-limit-named]";
  Quiet many([](GHCLI_WsOptions & o) { o.max_fragments = 2; });
  many.line().write(frame(0x01, "a") + frame(0x80, "b") + frame(0x01, "c") +
      frame(0x00, "d") + frame(0x80, "e"));
  ASSERT_TRUE(many.t.finish(many.loop)) << "[check: ws-fragments]";
  EXPECT_EQ(many.t.got, std::vector<std::string>{"ab"});
  EXPECT_EQ(many.t.end.cause, GHCLI_CAUSE_LIMIT);
  EXPECT_STREQ(many.t.end.setting, "max_fragments");
}

TEST(WebSocket, PartsAreToldAsTheyCome) {
  Quiet q([](GHCLI_WsOptions & o) { o.part_bytes = 4; });
  q.line().write(text("0123456789"));
  ASSERT_TRUE(q.loop.until([&] { return !q.t.got.empty() && q.t.got.back().back() != '+'; }));
  std::string all;
  for (const std::string & s : q.t.got) {
    EXPECT_LE(s.size(), 5u);
    all += s;
  }
  all.erase(std::remove(all.begin(), all.end(), '+'), all.end());
  EXPECT_EQ(all, "0123456789");
  EXPECT_GE(q.t.got.size(), 3u);
}

TEST(WebSocket, MuchGoesOutAsThereIsRoom) {
  Quiet q([](GHCLI_WsOptions & o) {
    o.max_output_bytes = 1024;
    o.max_message_bytes = 1 << 25;
  });
  const std::string all(20000000, 's');
  size_t at = 0;
  bool inside = false;
  const std::function<void()> more = [&] {
    EXPECT_FALSE(inside) << "[check: ws-room-outside]";
    inside = true;
    size_t taken = 0;
    ASSERT_EQ(ghcli_ws_send(q.t.ws, 1, all.data() + at, all.size() - at, 1, &taken), GHCLI_OK);
    at += taken;
    inside = false;
  };
  q.t.on_room = more;
  more();
  EXPECT_LT(at, all.size());
  EXPECT_LT(ghcli_ws_unsent(q.t.ws), 100000u) << "[check: ws-output-bounded]";
  ASSERT_TRUE(q.loop.until([&] { return q.line().said_size() == all.size(); }))
      << at << " [check: ws-room-told]";
  EXPECT_EQ(at, all.size());
  EXPECT_GT(q.t.rooms, 0);
  EXPECT_EQ(q.line().frames.back().first & 128, 128);
}

TEST(WebSocket, PausingHoldsMessagesAndTheEnd) {
  Quiet q;
  q.t.on_message = [&] {
    if (q.t.got.size() == 1) {
      ghcli_ws_pause(q.t.ws);
    }
  };
  q.line().write(text("one") + text("two") + closing(1000));
  q.line().peer->close();
  q.loop.run_for(50);
  EXPECT_EQ(q.t.got.size(), 1u) << "[check: ws-paused]";
  EXPECT_EQ(q.t.ends, 0);
  ghcli_ws_resume(q.t.ws);
  ASSERT_TRUE(q.t.finish(q.loop));
  EXPECT_EQ(q.t.got.size(), 2u) << "[check: ws-end-in-order]";
  EXPECT_EQ(q.t.sum(), "none 1000 -");
  ghcli_ws_pause(q.t.ws);
  ghcli_ws_resume(q.t.ws);
}

// The hold on what is read goes with this end's Close, and that on the end does not.
TEST(WebSocket, ClosingWhilePausedTheEndStillWaits) {
  Quiet q;
  ghcli_ws_pause(q.t.ws);
  EXPECT_EQ(q.t.close(1000), GHCLI_OK);
  ASSERT_TRUE(q.heard(8));
  q.line().write(closing(1000));
  q.line().peer->close();
  q.loop.run_for(50);
  EXPECT_EQ(q.t.ends, 0) << "[check: ws-paused-end]";
  ghcli_ws_resume(q.t.ws);
  ASSERT_TRUE(q.t.finish(q.loop));
  EXPECT_EQ(q.t.sum(), "none 1000 -");
}

// The server says that it is done before the answer is out.
TEST(WebSocket, AnAnswerInPartsIsWholeBeforeTheServersCloseIsRead) {
  Quiet q([](GHCLI_WsOptions & o) {
    o.max_output_bytes = 1024;
    o.max_message_bytes = 1 << 24;
  });
  const std::string all(5000000, 'a');
  size_t at = 0;
  q.t.on_message = q.t.on_room = [&] {
    ghcli_ws_pause(q.t.ws);
    size_t taken = 0;
    EXPECT_EQ(ghcli_ws_send(q.t.ws, 0, all.data() + at, all.size() - at, 1, &taken), GHCLI_OK)
        << at << " [check: ws-paused-answer-first]";
    at += taken;
    if (at == all.size() || taken == 0) {
      ghcli_ws_resume(q.t.ws);
    }
  };
  q.line().write(text("ask") + closing(1000));
  ASSERT_TRUE(q.heard(8));
  EXPECT_EQ(q.line().said().size(), all.size());
  EXPECT_EQ(q.line().frames.back().op(), 8);
  q.line().peer->close();
  ASSERT_TRUE(q.t.finish(q.loop));
  EXPECT_EQ(q.t.sum(), "none 1000 -");
}

TEST(WebSocket, WhoeverWaitsForRoomIsToldThatThereWillBeNone) {
  Quiet q([](GHCLI_WsOptions & o) {
    o.max_output_bytes = 1024;
    o.max_message_bytes = 1 << 30;
  });
  const std::string all(20000000, 'a');
  size_t taken = 0;
  GHCLI_Result last = GHCLI_OK;
  ghcli_ws_pause(q.t.ws);
  EXPECT_EQ(ghcli_ws_send(q.t.ws, 0, all.data(), all.size(), 0, &taken), GHCLI_OK);
  ASSERT_LT(taken, all.size());
  q.t.on_room = [&] {
    size_t more = 0;
    last = ghcli_ws_send(q.t.ws, 0, all.data(), all.size(), 0, &more);
    if (last != GHCLI_OK) {
      ghcli_ws_resume(q.t.ws);
    }
  };
  q.line().peer->abort();
  ASSERT_TRUE(q.t.finish(q.loop)) << "[check: ws-room-never]";
  EXPECT_EQ(last, GHCLI_ERR_INVALID);
  EXPECT_EQ(q.t.sum(), "cut 1006 -");
}

TEST(WebSocket, PausingMakesTheServerWait) {
  GHCLI_ClientConfig cfg = config();
  cfg.limits.max_stream_buffered_bytes = 65536;
  Quiet q(nullptr, cfg);
  ghcli_ws_pause(q.t.ws);
  std::string all;
  for (int i = 0; i < 3000; i++) {
    all += text(std::string(10000, 'm'));
  }
  q.line().write(all);
  // Until no more of it moves: what the system holds is not ours to bound. One
  // quiet moment is not that: with large socket buffers a slow reader goes
  // seconds between two writes, so it has to stay quiet.
  size_t left = q.line().peer->pending.size();
  for (int quiet = 0; quiet < 30;) {
    q.loop.run_for(100);
    const size_t now = q.line().peer->pending.size();
    quiet = now == left ? quiet + 1 : 0;
    left = now;
  }
  EXPECT_NE(left, 0u) << "[check: ws-pause-stops-reading]";
  EXPECT_TRUE(q.t.got.empty());
  ghcli_ws_resume(q.t.ws);
  ASSERT_TRUE(q.loop.until([&] { return q.t.got.size() == 3000; })) << q.t.got.size();
}

// ---- Time ---------------------------------------------------------------------------------------

TEST(WebSocket, ASilentServerIsPingedAndThenGivenUp) {
  Quiet q([](GHCLI_WsOptions & o) {
    o.ping_ms = 50;
    o.idle_ms = 250;
  });
  ASSERT_TRUE(q.t.finish(q.loop));
  EXPECT_GE(q.line().count(9), 1) << "[check: ws-pings]";
  EXPECT_EQ(q.t.sum(), "timeout 1006 idle_ms") << "[check: ws-idle]";
}

TEST(WebSocket, AServerThatDoesNotCloseIsCut) {
  Quiet q([](GHCLI_WsOptions & o) { o.close_ms = 100; });
  EXPECT_EQ(q.t.close(1000), GHCLI_OK);
  ASSERT_TRUE(q.t.finish(q.loop));
  EXPECT_EQ(q.t.end.cause, GHCLI_CAUSE_TIMEOUT);
  EXPECT_STREQ(q.t.end.setting, "close_ms");
  EXPECT_TRUE(q.loop.until([&] { return q.line().peer->ended; }));
}

TEST(WebSocket, OpenLongerThanARequestMayTakeIsNoFault) {
  Quiet q([](GHCLI_WsOptions & o) { o.open_ms = 150; });
  q.loop.run_for(300);
  EXPECT_EQ(q.t.ends, 0) << "[check: ws-no-total]";
}

// ---- Ends that are not agreed -------------------------------------------------------------------

TEST(WebSocket, AConnectionThatIsCutIsToldSo) {
  for (int whole = 0; whole < 2; whole++) {
    Quiet q;
    q.line().write(text("got"));
    ASSERT_TRUE(q.loop.until([&] { return !q.t.got.empty(); }));
    if (whole) {
      q.line().peer->close();
    } else {
      q.line().peer->abort();
    }
    ASSERT_TRUE(q.t.finish(q.loop));
    EXPECT_EQ(q.t.sum(), "cut 1006 -") << whole;
    EXPECT_EQ(q.t.attempts, 1);
    EXPECT_EQ(q.site.server.peers.size(), 1u);
  }
}

TEST(WebSocket, CancelingEndsItWhateverItIsDoing) {
  {
    Quiet q;
    ghcli_ws_pause(q.t.ws);
    q.line().write(text("unread"));
    q.loop.run_for(20);
    EXPECT_EQ(ghcli_ws_cancel(q.t.ws), GHCLI_OK);
    EXPECT_EQ(q.t.ends, 0);
    ASSERT_TRUE(q.t.finish(q.loop));
    EXPECT_EQ(q.t.sum(), "canceled 1006 -");
    EXPECT_TRUE(q.loop.until([&] { return q.line().peer->ended; }));
  }
  Loop loop;
  WsSite site(loop);
  Client c(loop);
  WsUrl u(site.url());
  Chat t;
  t.open(c, t.options(u));
  EXPECT_EQ(ghcli_ws_cancel(t.ws), GHCLI_OK);
  ASSERT_TRUE(t.finish(loop));
  EXPECT_EQ(t.sum(), "canceled 0 -");
}

TEST(WebSocket, ReleasingInsideAnyCallbackIsTheLast) {
  for (int which = 0; which < 4; which++) {
    SCOPED_TRACE(which);
    Loop loop;
    WsSite site(loop);
    // Two at once, so that one is there to be told when the first is let go of.
    site.answer = [](const Asked & a) { return switched(a) + text("a") + text("b"); };
    Client c(loop);
    WsUrl u(site.url());
    Chat t;
    const auto count = [&] {
      return t.opens + static_cast<int>(t.got.size()) + t.rooms + t.ends;
    };
    int after = 0;
    const std::function<void()> release = [&] {
      t.release();
      after = after != 0 ? after : count();
    };
    GHCLI_WsOptions o = t.options(u);
    o.max_output_bytes = 1024;
    t.on_open = [&] {
      if (which == 0) {
        release();
        return;
      }
      const std::string much(5000000, 'm');
      size_t taken = 0;
      if (which == 2) {
        o.max_message_bytes = much.size();
      }
      (void)ghcli_ws_send(t.ws, 1, much.data(), which == 2 ? 1000000 : 5, 1, &taken);
      if (which == 3) {
        EXPECT_EQ(t.close(), GHCLI_OK);
      }
    };
    t.on_message = [&] {
      if (which == 1) {
        release();
      }
    };
    t.on_room = release;
    t.on_end = release;
    t.open(c, o);
    ASSERT_TRUE(loop.until([&] { return after != 0; }));
    loop.run_for(30);
    EXPECT_EQ(count(), after) << "[check: ws-released]";
  }
}

// ---- One at a time (RFC 6455 section 4.1) ---------------------------------------------------------

TEST(WebSocketTurn, OneIsOpenedToAPlaceAtATime) {
  Loop loop;
  WsSite site(loop);
  bool hold = true;
  site.answer = [&](const Asked & a) { return hold ? std::string() : switched(a); };
  Names names("127.0.0.1");
  GHCLI_ClientConfig cfg = config();
  cfg.resolver = &names.r;
  Client c(loop, cfg);
  // The first two by one name; the third by another that leads to the same address.
  WsUrl a(site.url("/1", "a.test")), b(site.url("/2", "a.test")), d(site.url("/3", "b.test"));
  Chat one, two, three;
  one.open(c, one.options(a));
  ASSERT_TRUE(loop.until([&] { return site.asked.size() == 1; }));
  two.open(c, two.options(b));
  three.open(c, three.options(d));
  loop.run_for(100);
  EXPECT_EQ(site.asked.size(), 1u) << "[check: ws-one-at-a-time]";
  EXPECT_EQ(names.asked.size(), 2u) << "who waits for a name does not look it up";
  hold = false;
  Asked first = site.asked.at(0);
  (void)site.add(site.server.peers.at(0), nullptr, 0);
  site.server.peers.at(0).write(switched(first));
  ASSERT_TRUE(two.is_open(loop));
  ASSERT_TRUE(three.is_open(loop));
  EXPECT_EQ(one.opens, 1);
}

TEST(WebSocketTurn, ARefusalAndACancelGiveItUp) {
  Loop loop;
  WsSite site(loop);
  site.answer = [&](const Asked & a) {
    return a.line.find("/no") != std::string::npos
        ? "HTTP/1.1 403 No\r\nContent-Length: 0\r\n\r\n"
        : a.line.find("/silent") != std::string::npos ? "" : switched(a);
  };
  Client c(loop);
  WsUrl no(site.url("/no")), silent(site.url("/silent")), yes(site.url("/yes"));
  Chat one, two, three;
  one.open(c, one.options(no));
  two.open(c, two.options(silent));
  three.open(c, three.options(yes));
  ASSERT_TRUE(one.finish(loop));
  ASSERT_TRUE(loop.until([&] { return site.asked.size() == 2; }));
  loop.run_for(20);
  EXPECT_EQ(three.opens, 0);
  EXPECT_EQ(ghcli_ws_cancel(two.ws), GHCLI_OK);
  const auto from = std::chrono::steady_clock::now();
  ASSERT_TRUE(three.is_open(loop)) << "[check: ws-turn-given-back]";
  EXPECT_LT(std::chrono::steady_clock::now() - from, std::chrono::milliseconds(700))
      << "[check: ws-turn-wakes]";
}

TEST(WebSocketTurn, IsWaitedForOnlySoLong) {
  Loop loop;
  WsSite site(loop);
  site.answer = [&](const Asked &) { return std::string(); };
  GHCLI_ClientConfig cfg = config();
  cfg.timeouts.pool_wait_ms = 100;
  cfg.limits.max_waiting = 2;
  Client c(loop, cfg);
  WsUrl u(site.url());
  Chat one, two, three;
  one.open(c, one.options(u));
  two.open(c, two.options(u));
  three.open(c, three.options(u));
  ASSERT_TRUE(three.finish(loop));
  EXPECT_EQ(three.sum(), "limit 0 max_waiting") << "[check: ws-turns-bounded]";
  EXPECT_EQ(two.ends, 0);
  ASSERT_TRUE(two.finish(loop)) << "[check: ws-turn-time]";
  EXPECT_EQ(two.sum(), "timeout 0 pool_wait_ms");
}

TEST(WebSocketTurn, SoManyToAPlaceAndRequestsBesides) {
  Loop loop;
  WsSite site(loop);
  site.answer = [](const Asked & a) {
    return a.has("Upgrade") ? switched(a) : std::string(HELLO);
  };
  GHCLI_ClientConfig cfg = config();
  cfg.limits.max_websockets_per_key = 2;
  cfg.limits.max_connections_per_key = 1;
  cfg.timeouts.pool_wait_ms = 100;
  Client c(loop, cfg);
  WsUrl u(site.url());
  Chat one, two, three;
  one.open(c, one.options(u));
  two.open(c, two.options(u));
  ASSERT_TRUE(one.is_open(loop));
  ASSERT_TRUE(two.is_open(loop)) << "[check: ws-own-cap]";
  three.open(c, three.options(u));
  ASSERT_TRUE(three.finish(loop));
  EXPECT_EQ(three.sum(), "timeout 0 pool_wait_ms");
  Told t;
  t.start(c, t.options(Url(site.server.url("/"))));
  ASSERT_TRUE(t.finish(loop));
  EXPECT_EQ(t.body, "hello") << "[check: ws-apart-from-requests]";
}

// ---- Through a proxy ---------------------------------------------------------------------------

TEST(WebSocketProxy, GoesThroughATunnelEvenInTheClear) {
  Loop loop;
  WsSite site(loop);
  Proxy proxy(loop);
  proxy.places["a.test"] = site.server.port;
  Chain chain(proxy.url());
  GHCLI_ClientConfig cfg = config();
  cfg.proxy = chain.c;
  Client c(loop, cfg);
  WsUrl u("ws://a.test/x");
  Chat t;
  t.open(c, t.options(u));
  ASSERT_TRUE(t.is_open(loop)) << t.sum() << " [check: ws-tunnels]";
  ASSERT_EQ(proxy.asked.size(), 1u);
  EXPECT_EQ(proxy.asked[0].line, "CONNECT a.test:80 HTTP/1.1");
  EXPECT_EQ(site.asked.at(0).line, "GET /x HTTP/1.1");
  EXPECT_EQ(t.send("m"), GHCLI_OK);
  EXPECT_TRUE(loop.until([&] { return t.got.size() == 1; }));
}

// ---- HTTP/2 (RFC 8441) ---------------------------------------------------------------------------

namespace {

/** A server that takes both, and a request that opens a connection to it. */
struct Both {
  Loop loop;
  TlsSide tls{"server", nullptr, {"h2", "http/1.1"}};
  WsSite site{loop, &tls};
  Client c{loop, trusting()};
  int ask() {
    Told t;
    t.start(c, t.options(Url(site.server.url("/"))));
    EXPECT_TRUE(t.finish(loop));
    return t.status;
  }
};

} // namespace

TEST(WebSocketH2, IsAStreamOfAConnectionThatIsThere) {
  Both b;
  EXPECT_EQ(b.ask(), 200);
  WsUrl u(b.site.url("/x"));
  Chat one, two;
  one.open(b.c, one.options(u));
  two.open(b.c, two.options(u));
  ASSERT_TRUE(one.is_open(b.loop)) << one.sum();
  ASSERT_TRUE(two.is_open(b.loop)) << two.sum();
  EXPECT_EQ(b.site.server.peers.size(), 1u) << "[check: ws-h2-there]";
  EXPECT_TRUE(b.site.asked.empty());
  std::string fields;
  for (const std::string & f : b.site.fields) {
    fields += f + ";";
  }
  EXPECT_NE(fields.find("sec-websocket-version=13;"), std::string::npos) << fields;
  EXPECT_EQ(fields.find("key"), std::string::npos) << fields;
  EXPECT_EQ(fields.find("upgrade"), std::string::npos) << fields;
  EXPECT_EQ(one.send("over two"), GHCLI_OK);
  ASSERT_TRUE(b.loop.until([&] { return one.got.size() == 1; }));
  EXPECT_EQ(one.got[0], "over two");
  EXPECT_TRUE(b.site.lines.at(0)->frames.at(0).masked);
  EXPECT_EQ(one.close(1000, "bye"), GHCLI_OK);
  ASSERT_TRUE(one.finish(b.loop));
  EXPECT_EQ(one.sum() + " " + one.reason, "none 1000 - bye");
  EXPECT_TRUE(b.loop.until([&] { return b.site.lines.at(0)->eof; }))
      << "[check: ws-h2-ends-its-side]";
  EXPECT_FALSE(b.site.lines.at(0)->reset);
  EXPECT_EQ(two.ends, 0);
  EXPECT_EQ(b.ask(), 200);
  EXPECT_EQ(b.site.server.peers.size(), 1u);
}

TEST(WebSocketH2, NoneIsOpenedForItUnlessAskedFor) {
  Both b;
  WsUrl u(b.site.url());
  Chat one, two;
  one.open(b.c, one.options(u));
  ASSERT_TRUE(one.is_open(b.loop)) << one.sum();
  EXPECT_EQ(b.site.asked.size(), 1u);
  EXPECT_EQ(b.site.server.peers.size(), 1u) << "[check: ws-h2-not-opened]";
  GHCLI_WsOptions o = two.options(u);
  o.protocol = GHCLI_PROTOCOL_HTTP2;
  two.open(b.c, o);
  ASSERT_TRUE(two.is_open(b.loop)) << two.sum();
  EXPECT_NE(b.site.lines.at(1)->h2, nullptr);
}

TEST(WebSocketH2, AServerThatDoesNotSayItTakesThemIsNotAsked) {
  Both b;
  b.site.limits.enable_connect_protocol = 0;
  EXPECT_EQ(b.ask(), 200);
  WsUrl u(b.site.url());
  Chat one, two, three;
  one.open(b.c, one.options(u));
  ASSERT_TRUE(one.is_open(b.loop)) << one.sum() << " [check: ws-h2-setting]";
  EXPECT_EQ(b.site.asked.size(), 1u);
  GHCLI_WsOptions o = two.options(u);
  o.protocol = GHCLI_PROTOCOL_HTTP2;
  two.open(b.c, o);
  ASSERT_TRUE(two.finish(b.loop));
  EXPECT_EQ(two.end.result, GHCLI_ERR_UNSUPPORTED);
  EXPECT_EQ(two.attempts, 1);
  // The connection of the last is there, and what it takes is known.
  o.user = &three;
  three.open(b.c, o);
  ASSERT_TRUE(three.finish(b.loop)) << "[check: ws-unsupported-told]";
  EXPECT_EQ(three.end.result, GHCLI_ERR_UNSUPPORTED);
  EXPECT_EQ(three.attempts, 0);
}

TEST(WebSocketH2, ARefusalIsTold) {
  Both b;
  b.site.status = 403;
  EXPECT_EQ(b.ask(), 403);
  WsUrl u(b.site.url());
  Chat t;
  t.open(b.c, t.options(u));
  ASSERT_TRUE(t.finish(b.loop));
  EXPECT_EQ(t.sum(), "refused 0 -");
  EXPECT_EQ(t.end.status, 403);
}

TEST(WebSocketH2, AServerThatDoesNotEndItsSideIsNotWaitedForForever) {
  Both b;
  b.site.on_frame = [](Line & l, const Frame & f) {
    if (f.op() == 8) {
      l.write(frame(0x88, f.payload));
    }
  };
  WsUrl u(b.site.url());
  Chat t;
  GHCLI_WsOptions o = t.options(u);
  o.protocol = GHCLI_PROTOCOL_HTTP2;
  o.close_ms = 150;
  t.open(b.c, o);
  ASSERT_TRUE(t.is_open(b.loop));
  EXPECT_EQ(t.close(), GHCLI_OK);
  ASSERT_TRUE(t.finish(b.loop)) << "[check: ws-h2-end-time]";
  EXPECT_EQ(t.sum(), "none 1000 -");
  EXPECT_TRUE(b.loop.until([&] { return b.site.lines.at(0)->reset; }));
}

// A request on a kept connection that is cut goes again, on another. This one was open.
TEST(WebSocketH2, CutOnAKeptConnectionItIsNotOpenedAgain) {
  Both b;
  EXPECT_EQ(b.ask(), 200);
  WsUrl u(b.site.url());
  Chat t;
  t.open(b.c, t.options(u));
  ASSERT_TRUE(t.is_open(b.loop)) << t.sum();
  ASSERT_EQ(b.site.server.peers.size(), 1u);
  b.site.server.peers[0].abort();
  ASSERT_TRUE(t.finish(b.loop));
  EXPECT_EQ(t.opens, 1);
  EXPECT_EQ(t.attempts, 1);
  EXPECT_EQ(t.sum(), "cut 1006 -");
}

TEST(WebSocketH2, MuchGoesBothWays) {
  Both b;
  WsUrl u(b.site.url());
  Chat t;
  GHCLI_WsOptions o = t.options(u);
  o.protocol = GHCLI_PROTOCOL_HTTP2;
  o.max_message_bytes = 1 << 24;
  size_t at = 0;
  const std::string all(3000000, 'u');
  b.site.on_frame = [](Line &, const Frame &) {};
  t.on_open = t.on_room = [&] {
    size_t taken = 0;
    ASSERT_EQ(ghcli_ws_send(t.ws, 1, all.data() + at, all.size() - at, 1, &taken), GHCLI_OK);
    at += taken;
  };
  t.open(b.c, o);
  ASSERT_TRUE(b.loop.until([&] {
    return !b.site.lines.empty() && b.site.lines[0]->said().size() == all.size();
  })) << at;
}

// ---- Memory ------------------------------------------------------------------------------------------

TEST(WebSocketMemory, EveryAllocationMayFail) {
  counting_allocator::Counting memory;
  Loop loop;
  TlsSide tls{"server", nullptr, {"h2", "http/1.1"}};
  WsSite plain(loop), secure(loop, &tls);
  plain.answer = [](const Asked & a) {
    return a.line.find("no") != std::string::npos
        ? "HTTP/1.1 403 No\r\nContent-Length: 4\r\n\r\npage"
        : switched(a);
  };
  struct Case {
    std::string url, sum;
    GHCLI_Protocol protocol;
  };
  const Case cases[] = {{plain.url(), "none 1000 -", GHCLI_PROTOCOL_ANY},
      {plain.url("/no"), "refused 0 -", GHCLI_PROTOCOL_ANY},
      {secure.url(), "none 1000 -", GHCLI_PROTOCOL_HTTP2}};
  for (const Case & one : cases) {
    bool whole = false;
    for (long at = 0; !whole; at++) {
      SCOPED_TRACE(one.url + " at " + std::to_string(at));
      ASSERT_LT(at, 3000);
      {
        GHCLI_ClientConfig cfg = secure.url() == one.url ? trusting() : config();
        cfg.allocator = &memory.allocator;
        Client c(loop, cfg);
        WsUrl u(one.url);
        Chat t;
        const char * protocols[] = {"chat"};
        GHCLI_WsOptions o = t.options(u);
        o.subprotocols = protocols;
        o.subprotocol_count = 1;
        o.protocol = one.protocol;
        t.on_open = [&] { (void)t.send("m"); };
        t.on_message = [&] { (void)t.close(); };
        memory.fail_at = static_cast<long>(memory.allocations) + at;
        const GHCLI_Result made = ghcli_ws_open(c.c, loop.gcu, &o, &t.ws);
        if (made == GHCLI_OK) {
          ASSERT_TRUE(t.finish(loop)) << t.opens << " opened, " << t.got.size() << " told"
                                      << " [check: ws-send-ends]";
        }
        whole = memory.fail_at >= 0;
        memory.fail_at = -1;
        if (whole) {
          EXPECT_EQ(t.sum(), one.sum);
        } else if (made != GHCLI_OK) {
          EXPECT_EQ(made, GHCLI_ERR_OOM);
        } else {
          EXPECT_EQ(t.ends, 1);
        }
      }
      EXPECT_EQ(memory.in_use, 0u) << "[check: ws-leak]";
      EXPECT_EQ(memory.Damaged(), 0u);
      if (HasFailure()) {
        return; // Each client that cannot go is waited for.
      }
    }
  }
}

int main(int argc, char ** argv) {
  testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

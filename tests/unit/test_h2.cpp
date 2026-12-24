/**
 * @file
 *
 * The HTTP/2 engine against a server made of `http`'s connection in its server role, and
 * against frames written out where a server has to misbehave.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "../src/engine/h2.h"
#include "counting_allocator.h"
#include "told.h"

#include <ghoti.io/http/h2conn.h>

#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include <gtest/gtest.h>

namespace {

using told::Get;
using told::kHandler;
using told::Post;
using told::Told;

using Lines = std::vector<std::pair<std::string, std::string>>;

/** A frame, written out. */
std::string Frame(int type, int flags, uint32_t id, const std::string & payload) {
  std::string f;
  for (const size_t part : {payload.size() >> 16, payload.size() >> 8, payload.size()}) {
    f += static_cast<char>(part & 0xff);
  }
  f += static_cast<char>(type);
  f += static_cast<char>(flags);
  for (int shift = 24; shift >= 0; shift -= 8) {
    f += static_cast<char>((id >> shift) & 0xff);
  }
  return f + payload;
}

/** A client's engine, a server, and the octets between them. */
struct Wire {
  GHCLI_Limits limits;
  GHCLI_Timeouts timeouts;
  GHTTP_H2Limits server_limits;
  GHCLI_Engine * e = nullptr;
  GHTTP_H2Conn * server = nullptr;
  uint64_t now = 1000;
  size_t piece = SIZE_MAX; ///< How much the client is given at a time.
  std::string log;         ///< What the server saw, in order.
  std::vector<std::string> got; ///< The content of each stream, by its number.

  explicit Wire(const std::function<void(Wire &)> & settings = nullptr) {
    ghcli_limits_default(&limits);
    ghcli_timeouts_default(&timeouts);
    ghttp_h2_limits_default(&server_limits);
    if (settings) {
      settings(*this);
    }
    EXPECT_EQ(ghcli_engine_create(ghcli_engine_h2_ops(), nullptr, &limits, &timeouts,
                  nullptr, now, &e),
        GHCLI_OK);
    EXPECT_EQ(
        ghttp_h2_conn_create(nullptr, GHTTP_H2_SERVER, &server_limits, &server), GHTTP_OK);
  }
  Wire(const Wire &) = delete;
  Wire & operator=(const Wire &) = delete;
  ~Wire() {
    ghcli_engine_destroy(e);
    ghttp_h2_conn_destroy(server);
  }

  GHCLI_Result Begin(Told & t, const GHCLI_EngineRequest & q = Get()) {
    return ghcli_engine_begin(e, now, t.stream, &kHandler, &t, &q);
  }
  size_t Send(Told & t, const std::string & text, int end) {
    size_t taken = 0;
    EXPECT_EQ(ghcli_engine_send(t.stream, now,
                  reinterpret_cast<const uint8_t *>(text.data()), text.size(), end,
                  &taken),
        GHCLI_OK);
    return taken;
  }
  void Saw(const GHTTP_H2Event & ev) {
    const std::string id = std::to_string(ev.stream_id);
    if (got.size() <= ev.stream_id) {
      got.resize(ev.stream_id + 1);
    }
    switch (ev.type) {
    case GHTTP_H2_EVENT_HEADERS: {
      const GHTTP_Request * q = ghttp_h2_conn_request(server);
      log += id + ":" + ghttp_request_method(q) + " " + ev.scheme + "://" + ev.authority +
          ghttp_request_target(q);
      GHTTP_Field f;
      for (size_t i = 0;
          ghttp_headers_at(ghttp_request_headers_const(q), i, &f) == GHTTP_OK; i++) {
        log += std::string(" ") + f.name +
            (ghttp_headers_is_sensitive(ghttp_request_headers_const(q), i) ? "!=" : "=") +
            f.value;
      }
      log += ev.end_stream ? " end\n" : "\n";
      break;
    }
    case GHTTP_H2_EVENT_DATA:
      got[ev.stream_id].append(reinterpret_cast<const char *>(ev.data), ev.data_len);
      log += id + ":data" + std::to_string(ev.data_len) + (ev.end_stream ? " end\n" : "\n");
      break;
    case GHTTP_H2_EVENT_TRAILERS: {
      GHTTP_Field f = {};
      (void)ghttp_headers_at(ghttp_h2_conn_trailers(server), 0, &f);
      log += id + ":trailers " + f.name + "=" + f.value + "\n";
      break;
    }
    case GHTTP_H2_EVENT_STREAM_RESET:
      log += id + ":reset" + std::to_string(ev.error_code) + "\n";
      break;
    case GHTTP_H2_EVENT_GOAWAY:
      log += "goaway" + std::to_string(ev.error_code) + "\n";
      break;
    case GHTTP_H2_EVENT_PING:
      log += "ping\n";
      break;
    default:
      break;
    }
  }
  /** What the client has to say, to the server. */
  void Out() {
    std::string all;
    size_t n = 0;
    for (const uint8_t * p = ghcli_engine_output(e, &n); n > 0;
        p = ghcli_engine_output(e, &n)) {
      all.append(reinterpret_cast<const char *>(p), n);
      ASSERT_EQ(ghcli_engine_output_consume(e, now, n), GHCLI_OK);
    }
    for (size_t at = 0;;) {
      size_t used = 0;
      GHTTP_H2Event ev;
      ASSERT_EQ(ghttp_h2_conn_feed(server, all.data() + at, all.size() - at, &used, &ev),
          GHTTP_OK);
      at += used;
      if (ev.type == GHTTP_H2_EVENT_NEED_MORE) {
        break;
      }
      Saw(ev);
    }
  }
  /** What the server has to say. */
  std::string Reply() {
    size_t n = 0;
    const uint8_t * p = ghttp_h2_conn_output(server, &n);
    const std::string all(reinterpret_cast<const char *>(p), n);
    ghttp_h2_conn_output_consume(server, n);
    return all;
  }
  void Feed(const std::string & text) {
    for (size_t at = 0; at < text.size();) {
      const size_t n = std::min(piece, text.size() - at);
      size_t taken = 0;
      ASSERT_EQ(ghcli_engine_feed(e, now,
                    reinterpret_cast<const uint8_t *>(text.data()) + at, n, &taken),
          GHCLI_OK);
      ASSERT_EQ(taken, n);
      at += n;
    }
  }
  /** Both ways, until neither has anything to say. */
  void Run() {
    for (int quiet = 0; quiet < 2;) {
      Out();
      const std::string back = Reply();
      size_t n = 0;
      Feed(back);
      (void)ghcli_engine_output(e, &n);
      quiet = back.empty() && n == 0 ? quiet + 1 : 0;
    }
  }
  void Head(uint32_t id, int status, int end, const Lines & lines = {}) {
    GHTTP_Response * r = nullptr;
    ASSERT_EQ(ghttp_response_create(nullptr, &r), GHTTP_OK);
    ASSERT_EQ(ghttp_response_set_status(r, status, nullptr), GHTTP_OK);
    for (const auto & l : lines) {
      ASSERT_EQ(
          ghttp_headers_add(ghttp_response_headers(r), l.first.c_str(), l.second.c_str()),
          GHTTP_OK);
    }
    ASSERT_EQ(ghttp_h2_conn_send_response(server, id, r, end), GHTTP_OK);
    ghttp_response_destroy(r);
  }
  /** How much of it the windows let the server send. */
  size_t Data(uint32_t id, const std::string & text, int end) {
    size_t taken = 0;
    EXPECT_EQ(
        ghttp_h2_conn_send_data(server, id, text.data(), text.size(), end, &taken),
        GHTTP_OK);
    return taken;
  }
  void Trailers(uint32_t id, const char * name, const char * value) {
    GHTTP_Headers * t = nullptr;
    ASSERT_EQ(ghttp_headers_create(nullptr, &t), GHTTP_OK);
    ASSERT_EQ(ghttp_headers_add(t, name, value), GHTTP_OK);
    ASSERT_EQ(ghttp_h2_conn_send_trailers(server, id, t), GHTTP_OK);
    ghttp_headers_destroy(t);
  }
  void Reset(uint32_t id, uint32_t code) {
    ASSERT_EQ(ghttp_h2_conn_reset_stream(server, id, code), GHTTP_OK);
  }
  /** Let the time come to the next deadline, which must be @p ms from now. */
  void Wait(uint64_t ms) {
    ASSERT_EQ(ghcli_engine_next_deadline(e), now + ms);
    now += ms - 1;
    EXPECT_EQ(ghcli_engine_tick(e, now), GHCLI_OK);
    now += 1;
    EXPECT_EQ(ghcli_engine_tick(e, now), GHCLI_OK);
  }
  size_t Room() { return ghcli_engine_room(e); }
  GHCLI_EngineClosing Closing() { return ghcli_engine_closing(e); }
};

/** An end, in words. */
std::string Why(const Told & t) {
  if (t.ends != 1) {
    return "ends: " + std::to_string(t.ends);
  }
  return std::string(ghcli_cause_string(t.end.cause)) + " " +
      std::to_string(t.end.processed) + " " + (t.end.setting ? t.end.setting : "-") +
      (t.end.code != 0 ? " " + std::to_string(t.end.code) : "");
}

} // namespace

// ---- One request ------------------------------------------------------------------------

TEST(H2Request, IsWrittenWithoutTheFieldsOfAConnection) {
  Wire w;
  Told get, post, streamed;
  const GHCLI_EngineField f[] = {{"Accept", 6, "a/b", 3, 0}};
  GHCLI_EngineRequest q = Get();
  q.scheme = "https";
  q.target = "/p?q";
  q.target_len = 4;
  q.fields = f;
  q.field_count = 1;
  ASSERT_EQ(w.Begin(get, q), GHCLI_OK);
  ASSERT_EQ(w.Begin(post, Post(GHCLI_ENGINE_CONTENT_LENGTH, 2)), GHCLI_OK);
  EXPECT_EQ(w.Send(post, "hi", 1), 2u);
  ASSERT_EQ(w.Begin(streamed, Post(GHCLI_ENGINE_CONTENT_STREAMED)), GHCLI_OK);
  EXPECT_EQ(w.Send(streamed, "yo", 0), 2u);
  const GHCLI_EngineField sum = {"X-Sum", 5, "1", 1, 0};
  EXPECT_EQ(ghcli_engine_send_trailers(streamed.stream, w.now, &sum, 1), GHCLI_OK);
  w.Out();
  EXPECT_EQ(w.log,
      // The `host` is what `http` makes of :authority for the server.
      "1:GET https://a.example/p?q host=a.example accept=a/b end\n"
      "3:POST http://a.example/ host=a.example content-length=2\n3:data2 end\n"
      "5:POST http://a.example/ host=a.example\n5:data2\n5:trailers x-sum=1\n")
      << "[check: h2-request]";
}

// RFC 7541 section 7.1.3: what is marked is never indexed, and the server can tell.
TEST(H2Request, ASecretFieldStaysOutOfTheCompression) {
  Wire w;
  Told t;
  const GHCLI_EngineField f[] = {
      {"X-Open", 6, "1", 1, 0}, {"X-Key", 5, "2", 1, 1}, {"X-After", 7, "3", 1, 0}};
  GHCLI_EngineRequest q = Get();
  q.fields = f;
  q.field_count = 3;
  ASSERT_EQ(w.Begin(t, q), GHCLI_OK);
  w.Out();
  EXPECT_EQ(w.log, "1:GET http://a.example/ host=a.example x-open=1 x-key!=2 x-after=3 end\n")
      << "[check: h2-secret]";
}

TEST(H2Request, ItsResponseIsToldInOrderHoweverItArrives) {
  for (const size_t piece : {SIZE_MAX, size_t{1}, size_t{7}}) {
    Wire w([&](Wire & x) { x.piece = piece; });
    Told t;
    ASSERT_EQ(w.Begin(t), GHCLI_OK);
    w.Run();
    w.Head(1, 103, 0);
    w.Head(1, 200, 0, {{"X-A", "1"}});
    EXPECT_EQ(w.Data(1, "hello", 0), 5u);
    w.Trailers(1, "x-sum", "2");
    w.Run();
    EXPECT_EQ(t.log, "interim:103 head:200 content:hello trailers:x-sum=2 end ");
    EXPECT_EQ(Why(t), "none 2 -");
    EXPECT_EQ(w.Closing(), GHCLI_ENGINE_OPEN);
    EXPECT_EQ(w.Room(), 100u);
  }
}

TEST(H2Request, ContentWaitsForTheHundred) {
  Wire w;
  Told told, slow, refused;
  GHCLI_EngineRequest q = Post(GHCLI_ENGINE_CONTENT_LENGTH, 2);
  q.expect_continue = 1;
  for (Told * t : {&told, &slow, &refused}) {
    ASSERT_EQ(w.Begin(*t, q), GHCLI_OK);
    EXPECT_EQ(w.Send(*t, "hi", 1), 0u) << "[check: h2-expect-held]";
  }
  w.Run();
  EXPECT_NE(w.log.find("expect=100-continue"), std::string::npos);
  told.on_room = [&] { EXPECT_EQ(w.Send(told, "hi", 1), 2u); };
  slow.on_room = [&] { EXPECT_EQ(w.Send(slow, "yo", 1), 2u); };
  w.Head(1, 100, 0);
  w.Head(5, 417, 1);
  w.Run();
  EXPECT_EQ(w.got[1], "hi");
  EXPECT_EQ(refused.log, "head:417 end ");
  EXPECT_EQ(refused.stopped, 1);
  EXPECT_EQ(w.got[3], "");
  w.Wait(w.timeouts.expect_ms);
  w.Run();
  EXPECT_EQ(w.got[3], "yo") << "[check: h2-expect-timed]";
}

TEST(H2Request, AnAnswerThatRefusesTheContentStopsIt) {
  Wire w;
  Told t, other;
  ASSERT_EQ(w.Begin(t, Post(GHCLI_ENGINE_CONTENT_STREAMED)), GHCLI_OK);
  EXPECT_EQ(w.Send(t, "part", 0), 4u);
  w.Run();
  w.Head(1, 413, 0);
  EXPECT_EQ(w.Data(1, "no", 1), 2u);
  w.Reset(1, GHTTP_H2_NO_ERROR); // RFC 9113 section 8.1
  w.Run();
  EXPECT_EQ(t.log, "head:413 content:no end ");
  EXPECT_EQ(Why(t), "none 2 -") << "[check: h2-early-answer]";
  EXPECT_EQ(t.stopped, 1);
  ASSERT_EQ(w.Begin(other), GHCLI_OK) << "the connection goes on";
}

// ---- Many -----------------------------------------------------------------------------------

TEST(H2Streams, OneThatIsNotReadHoldsUpNoOther) {
  Wire w([](Wire & x) { x.limits.max_stream_buffered_bytes = 65536; });
  constexpr size_t kCount = 50;
  std::vector<std::unique_ptr<Told>> all;
  for (size_t i = 0; i < kCount; i++) {
    all.push_back(std::make_unique<Told>());
    Told * t = all.back().get();
    if (i > 0) {
      t->on_content = [&w, t] {
        EXPECT_EQ(ghcli_engine_consume(t->stream, w.now, t->stream->unread), GHCLI_OK);
      };
    }
    ASSERT_EQ(w.Begin(*t), GHCLI_OK);
  }
  w.Run();
  std::vector<std::string> left;
  for (size_t i = 0; i < kCount; i++) {
    w.Head(static_cast<uint32_t>(2 * i + 1), 200, 0);
    left.push_back(std::string(200000, static_cast<char>('0' + i)));
  }
  for (int turn = 0; turn < 40; turn++) {
    for (size_t i = 0; i < kCount; i++) {
      if (!left[i].empty()) {
        left[i].erase(0, w.Data(static_cast<uint32_t>(2 * i + 1), left[i], 1));
      }
    }
    w.Run();
  }
  EXPECT_EQ(all[0]->ends, 0) << "[check: h2-window-held]";
  EXPECT_EQ(all[0]->content.size(), 65536u);
  for (size_t i = 1; i < kCount; i++) {
    ASSERT_EQ(Why(*all[i]), "none 2 -") << i << " [check: h2-unread-stalls-none]";
    ASSERT_EQ(all[i]->content, std::string(200000, static_cast<char>('0' + i)));
  }
}

TEST(H2Streams, ContentTakesTurns) {
  Wire w([](Wire & x) { x.server_limits.initial_window_size = 1 << 20; });
  w.Run();
  Told a, b;
  ASSERT_EQ(w.Begin(a, Post(GHCLI_ENGINE_CONTENT_STREAMED)), GHCLI_OK);
  ASSERT_EQ(w.Begin(b, Post(GHCLI_ENGINE_CONTENT_STREAMED)), GHCLI_OK);
  EXPECT_EQ(w.Send(a, std::string(65536, 'a'), 0), 65536u);
  EXPECT_EQ(w.Send(b, std::string(65536, 'b'), 0), 65536u);
  // `a` filled the output before `b` was there, and more of it waits.
  EXPECT_LT(w.Send(a, std::string(65536, 'a'), 0), 65536u);
  a.on_room = [&] { (void)w.Send(a, std::string(1000, 'a'), 0); };
  w.log.clear();
  w.Run();
  const size_t second = w.log.find("3:data");
  ASSERT_NE(second, std::string::npos);
  EXPECT_LE(second, 5 * std::strlen("1:data16384\n") + 80) << w.log;
  EXPECT_EQ(w.got[3], std::string(65536, 'b')) << "[check: h2-content-own]";
  // Once both wait they alternate.
  EXPECT_NE(w.log.find("3:data16384\n1:data16384\n3:data16384\n"), std::string::npos)
      << w.log << "[check: h2-turns]";
}

TEST(H2Streams, AsManyAsTheServerTakes) {
  Wire w([](Wire & x) { x.server_limits.max_concurrent_streams = 2; });
  EXPECT_EQ(w.Room(), 100u) << "it has not said";
  Told a, b, c;
  ASSERT_EQ(w.Begin(a), GHCLI_OK);
  w.Run();
  EXPECT_EQ(w.Room(), 1u) << "[check: h2-room]";
  ASSERT_EQ(w.Begin(b), GHCLI_OK);
  EXPECT_EQ(w.Room(), 0u);
  EXPECT_EQ(w.Begin(c), GHCLI_ERR_LIMIT);
  w.Run();
  w.Head(1, 200, 1);
  w.Run();
  EXPECT_EQ(w.Room(), 1u);
}

// RFC 9113 section 6.5.2: a server may allow no stream for a while. Nothing is
// ahead of the request that waits, so its wait has a time of its own.
TEST(H2Streams, AServerThatAllowsNoneIsNotWaitedForForever) {
  Wire w;
  w.Run();
  // Long quiet, so the request waits for a PING; meanwhile the server says none.
  w.now += GHCLI_H2_CHECK_AFTER_MS;
  Told a;
  ASSERT_EQ(w.Begin(a), GHCLI_OK);
  w.Feed(std::string("\x00\x00\x06\x04\x00\x00\x00\x00\x00"
                     "\x00\x03\x00\x00\x00\x00",
      15));
  w.Feed(std::string("\x00\x00\x08\x06\x01\x00\x00\x00\x00", 9) +
      std::string(8, '\0'));
  EXPECT_EQ(a.ends, 0);
  size_t n = 0;
  while ((void)ghcli_engine_output(w.e, &n), n > 0) {
    ASSERT_EQ(ghcli_engine_output_consume(w.e, w.now, n), GHCLI_OK);
  }
  w.Wait(w.timeouts.response_head_ms);
  EXPECT_EQ(a.end.cause, GHCLI_CAUSE_TIMEOUT) << "[check: h2-no-place-timed]";
  EXPECT_STREQ(a.end.setting, "response_head_ms");
  EXPECT_EQ(a.end.processed, GHCLI_PROCESSED_NO);
}

TEST(H2Streams, AWindowThatStaysShutEndsOnlyItsOwn) {
  Wire w([](Wire & x) { x.server_limits.manual_flow_control = 1; });
  w.Run();
  Told stuck, other;
  ASSERT_EQ(w.Begin(stuck, Post(GHCLI_ENGINE_CONTENT_STREAMED)), GHCLI_OK);
  for (int i = 0; i < 4; i++) {
    (void)w.Send(stuck, std::string(65536, 's'), 0);
    w.Run();
  }
  EXPECT_EQ(w.got[1].size(), 65535u);
  ASSERT_EQ(w.Begin(other), GHCLI_OK);
  w.Run();
  w.Wait(w.timeouts.write_stall_ms);
  EXPECT_EQ(Why(stuck), "timeout 1 write_stall_ms") << "[check: h2-window-timed]";
  w.Head(3, 200, 1);
  w.Run();
  EXPECT_EQ(Why(other), "none 2 -");
  EXPECT_NE(w.log.find("1:reset8\n"), std::string::npos);
}

// ---- What was not acted on -----------------------------------------------------------------------

TEST(H2Unprocessed, AboveTheLastOfAGoaway) {
  Wire w;
  Told a, b;
  ASSERT_EQ(w.Begin(a), GHCLI_OK);
  ASSERT_EQ(w.Begin(b), GHCLI_OK);
  w.Out();
  // The first settings, and that it takes no more than stream 1.
  w.Feed(Frame(4, 0, 0, "") + Frame(7, 0, 0, std::string("\0\0\0\1\0\0\0\0", 8)));
  EXPECT_EQ(Why(b), "refused 0 - 7") << "[check: h2-goaway-above]";
  EXPECT_EQ(a.ends, 0) << "[check: h2-goaway-below]";
  EXPECT_EQ(w.Room(), 0u) << "[check: h2-goaway-room]";
  EXPECT_FALSE(ghcli_engine_reusable(w.e));
  EXPECT_EQ(w.Closing(), GHCLI_ENGINE_OPEN);
  w.Feed(Frame(1, 5, 1, "\x88")); // :status 200, and the end
  EXPECT_EQ(Why(a), "none 2 -");
  EXPECT_EQ(w.Closing(), GHCLI_ENGINE_CLOSE);
}

// A server that began to answer, if only with an interim response, acted on it,
// whatever its GOAWAY says after that.
TEST(H2Unprocessed, NotWhatWasAnswered) {
  Wire w;
  Told a;
  ASSERT_EQ(w.Begin(a), GHCLI_OK);
  w.Out();
  w.Feed(Frame(4, 0, 0, "") + Frame(1, 4, 1, "\x08\x03" "103") + // :status 103
      Frame(7, 0, 0, std::string(8, '\0')));
  EXPECT_EQ(Why(a), "refused 2 - 7") << "[check: h2-answered-goaway]";
}

TEST(H2Unprocessed, WhenTheServerSaysSoInAReset) {
  Wire w;
  Told refused, old, broken, late;
  for (Told * t : {&refused, &old, &broken, &late}) {
    ASSERT_EQ(w.Begin(*t), GHCLI_OK);
  }
  w.Run();
  w.Head(7, 103, 0);
  w.Reset(1, GHTTP_H2_REFUSED_STREAM);
  w.Reset(3, GHTTP_H2_HTTP_1_1_REQUIRED);
  w.Reset(5, GHTTP_H2_INTERNAL_ERROR);
  w.Reset(7, GHTTP_H2_REFUSED_STREAM);
  w.Run();
  EXPECT_EQ(Why(refused), "refused 0 - 7") << "[check: h2-refused-stream]";
  EXPECT_EQ(Why(old), "refused 0 - 13");
  EXPECT_EQ(Why(broken), "refused 1 - 2") << "[check: h2-reset-unclear]";
  EXPECT_EQ(Why(late), "refused 2 - 7") << "[check: h2-refused-answered]";
  EXPECT_EQ(w.Closing(), GHCLI_ENGINE_OPEN);
}

TEST(H2Unprocessed, WhenItWasNeverWritten) {
  Wire w;
  Told sent, unsent;
  ASSERT_EQ(w.Begin(sent), GHCLI_OK);
  w.Run();
  ASSERT_EQ(w.Begin(unsent), GHCLI_OK);
  EXPECT_EQ(ghcli_engine_eof(w.e, w.now, 1), GHCLI_OK);
  EXPECT_EQ(Why(sent), "cut 1 -");
  EXPECT_EQ(Why(unsent), "cut 0 -") << "[check: h2-never-written]";
  EXPECT_EQ(w.Closing(), GHCLI_ENGINE_CLOSE);
}

TEST(H2Unprocessed, AConnectionLongQuietIsAskedFirst) {
  Wire w;
  Told first;
  ASSERT_EQ(w.Begin(first), GHCLI_OK);
  w.Run();
  w.Head(1, 200, 1);
  w.Run();
  w.log.clear();
  w.now += GHCLI_H2_CHECK_AFTER_MS;
  Told there;
  ASSERT_EQ(w.Begin(there, Post(GHCLI_ENGINE_CONTENT_LENGTH, 2)), GHCLI_OK);
  EXPECT_EQ(w.Send(there, "hi", 1), 2u);
  w.Out();
  EXPECT_EQ(w.log, "ping\n") << "[check: h2-asked-first]";
  w.Run();
  EXPECT_EQ(w.got[3], "hi");
  w.Head(3, 200, 1);
  w.Run();
  w.now += GHCLI_H2_CHECK_AFTER_MS;
  Told gone;
  ASSERT_EQ(w.Begin(gone, Post(GHCLI_ENGINE_CONTENT_LENGTH, 0)), GHCLI_OK);
  w.Out();
  w.Wait(GHCLI_H2_CHECK_MS);
  EXPECT_EQ(Why(gone), "cut 0 -") << "[check: h2-nobody-there]";
  EXPECT_EQ(w.Closing(), GHCLI_ENGINE_ABORT);
}

// ---- Ends -----------------------------------------------------------------------------------------

TEST(H2End, ACanceledRequestLeavesTheConnection) {
  Wire w;
  Told a, b;
  ASSERT_EQ(w.Begin(a), GHCLI_OK);
  ASSERT_EQ(w.Begin(b), GHCLI_OK);
  EXPECT_EQ(ghcli_engine_cancel(a.stream, w.now), GHCLI_OK);
  EXPECT_EQ(Why(a), "canceled 1 -") << "its head will be written";
  w.Run();
  EXPECT_NE(w.log.find("1:reset8\n"), std::string::npos) << "[check: h2-cancel-told]";
  w.Head(3, 200, 0);
  w.Run();
  EXPECT_EQ(ghcli_engine_cancel(b.stream, w.now), GHCLI_OK);
  EXPECT_EQ(Why(b), "canceled 2 -");
  EXPECT_EQ(w.Data(3, "late", 1), 4u);
  w.Run();
  EXPECT_EQ(w.Closing(), GHCLI_ENGINE_OPEN);
  EXPECT_EQ(w.Room(), 100u);
}

TEST(H2End, TheTimesOfAResponse) {
  Wire w;
  Told head, body, other;
  ASSERT_EQ(w.Begin(head), GHCLI_OK);
  w.Run();
  w.Wait(w.timeouts.response_head_ms);
  EXPECT_EQ(Why(head), "timeout 1 response_head_ms") << "[check: h2-head-timed]";
  ASSERT_EQ(w.Begin(other), GHCLI_OK);
  w.Run(); // the PING first
  ASSERT_EQ(w.Begin(body), GHCLI_OK);
  w.Run();
  w.Head(5, 200, 0);
  w.Run();
  w.Wait(w.timeouts.read_stall_ms);
  EXPECT_EQ(Why(body), "timeout 2 read_stall_ms") << "[check: h2-read-timed]";
  EXPECT_EQ(other.ends, 0);
}

TEST(H2End, ALimitEndsOneAndABrokenFrameAll) {
  Wire w([](Wire & x) { x.limits.max_content_bytes = 3; });
  Told large, a, b;
  ASSERT_EQ(w.Begin(large), GHCLI_OK);
  ASSERT_EQ(w.Begin(a), GHCLI_OK);
  w.Run();
  w.Head(1, 200, 0);
  EXPECT_EQ(w.Data(1, "four", 1), 4u);
  w.Run();
  EXPECT_EQ(Why(large), "limit 2 max_content_bytes 11") << "[check: h2-content-limit]";
  EXPECT_EQ(a.ends, 0);
  ASSERT_EQ(w.Begin(b), GHCLI_OK);
  w.Out();
  w.Feed(Frame(0, 0, 0, "x")); // DATA on stream 0
  EXPECT_EQ(Why(a), "protocol 1 -");
  EXPECT_EQ(Why(b), "protocol 1 -");
  EXPECT_EQ(w.Closing(), GHCLI_ENGINE_CLOSE);
  w.Out();
  EXPECT_NE(w.log.find("goaway1\n"), std::string::npos) << "[check: h2-goaway-sent]";
}

// CVE-2019-9512 and its like, from the server's side: what costs a server nothing to send
// ends the connection, or the server waits, before it costs much here.
TEST(H2End, AFloodIsStopped) {
  struct Case {
    const char * name;
    std::string once, again;
  };
  const Case cases[] = {{"ping", "", Frame(6, 0, 0, std::string(8, '\0'))},
      {"settings", "", Frame(4, 0, 0, "")},
      {"continuation", Frame(1, 0, 1, "\x88"), Frame(9, 0, 1, std::string(1000, '\0'))},
      {"empty content", Frame(1, 4, 1, "\x88"), Frame(0, 0, 1, "")},
      {"interim", "", Frame(1, 4, 1, std::string("\x08\x03") + "103")},
      {"priority", "", Frame(2, 0, 1, std::string(5, '\0'))},
      {"unknown", "", Frame(99, 0, 0, "x")}};
  for (const Case & one : cases) {
    SCOPED_TRACE(one.name);
    Wire w;
    Told t;
    ASSERT_EQ(w.Begin(t), GHCLI_OK);
    w.Out();
    w.Feed(Frame(4, 0, 0, "") + one.once);
    size_t fed = 0;
    // Nothing of what it answers is taken.
    while (fed < 200000 && t.ends == 0 && ghcli_engine_wants_read(w.e)) {
      w.Feed(one.again);
      fed++;
    }
    size_t n = 0;
    (void)ghcli_engine_output(w.e, &n);
    EXPECT_LT(fed, 200000u) << "[check: h2-flood]";
    EXPECT_LE(n, size_t{1} << 20);
  }
}

TEST(H2End, ALimitOfTheServersIsNoFaultOfTheConnection) {
  Wire w([](Wire & x) { x.server_limits.max_header_list_bytes = 200; });
  w.Run();
  Told t;
  const std::string much(300, 'x');
  const GHCLI_EngineField f = {"X-Much", 6, much.data(), much.size(), 0};
  GHCLI_EngineRequest q = Get();
  q.fields = &f;
  q.field_count = 1;
  EXPECT_EQ(w.Begin(t, q), GHCLI_ERR_LIMIT);
  EXPECT_EQ(t.ends, 0);
  Told other;
  EXPECT_EQ(w.Begin(other), GHCLI_OK);
}

TEST(H2End, ADrainedConnectionFinishesWhatItHas) {
  Wire w;
  Told t;
  ASSERT_EQ(w.Begin(t), GHCLI_OK);
  w.Run();
  EXPECT_EQ(ghcli_engine_drain(w.e, w.now), GHCLI_OK);
  EXPECT_EQ(w.Room(), 0u);
  EXPECT_EQ(w.Closing(), GHCLI_ENGINE_OPEN);
  w.Head(1, 200, 1);
  w.Run();
  EXPECT_EQ(Why(t), "none 2 -");
  EXPECT_EQ(w.Closing(), GHCLI_ENGINE_CLOSE);
  EXPECT_NE(w.log.find("goaway0\n"), std::string::npos);
}

TEST(H2Memory, EveryAllocationMayFail) {
  size_t refused = 0;
  for (long at = 0;; at++) {
    counting_allocator::Counting memory;
    memory.fail_at = at;
    GHCLI_Limits limits;
    GHCLI_Timeouts timeouts;
    ghcli_limits_default(&limits);
    ghcli_timeouts_default(&timeouts);
    GHCLI_Engine * e = nullptr;
    const GHCLI_Result made = ghcli_engine_create(ghcli_engine_h2_ops(), nullptr, &limits,
        &timeouts, &memory.allocator, 0, &e);
    Told t;
    if (made == GHCLI_OK) {
      const GHCLI_EngineField f = {"X-A", 3, "1", 1, 0};
      const GHCLI_EngineRequest q = Post(GHCLI_ENGINE_CONTENT_STREAMED);
      const GHCLI_Result begun = ghcli_engine_begin(e, 0, t.stream, &kHandler, &t, &q);
      EXPECT_TRUE(begun == GHCLI_OK || begun == GHCLI_ERR_OOM) << at;
      size_t taken = 0;
      const uint8_t octets[2] = {'h', 'i'};
      if (begun == GHCLI_OK) {
        (void)ghcli_engine_send(t.stream, 0, octets, 2, 0, &taken);
      }
      if (t.stream != nullptr && begun == GHCLI_OK) {
        (void)ghcli_engine_send_trailers(t.stream, 0, &f, 1);
      }
      size_t n = 0;
      while (ghcli_engine_output(e, &n) != nullptr && n > 0) {
        EXPECT_EQ(ghcli_engine_output_consume(e, 0, n), GHCLI_OK);
      }
      if (begun == GHCLI_OK) {
        const std::string text = Frame(4, 0, 0, "") + Frame(1, 4, 1, "\x88") +
            Frame(0, 0, 1, "hi") + Frame(1, 5, 1, std::string("\x40\x03x-b\x01") + "2");
        EXPECT_EQ(ghcli_engine_feed(e, 0, reinterpret_cast<const uint8_t *>(text.data()),
                      text.size(), &taken),
            GHCLI_OK);
        EXPECT_EQ(t.ends, 1) << at << " [check: h2-memory-end]";
        EXPECT_EQ(t.end.result, memory.fail_at < 0 ? GHCLI_ERR_OOM : GHCLI_OK) << at;
      }
    } else {
      EXPECT_EQ(made, GHCLI_ERR_OOM) << at;
    }
    ghcli_engine_destroy(e);
    EXPECT_EQ(memory.allocations, memory.frees) << at << " [check: h2-memory-leak]";
    if (memory.fail_at >= 0) {
      break; // It was never reached: every allocation has had its turn.
    }
    refused++;
  }
  EXPECT_GT(refused, 20u);
}

// ---- Another protocol (RFC 8441) ----------------------------------------------------------

TEST(H2Tunnel, WaitsForTheServersWord) {
  Wire w([](Wire & x) { x.server_limits.enable_connect_protocol = 1; });
  Told t;
  EXPECT_EQ(ghcli_engine_tunnels(w.e), -1);
  ASSERT_EQ(w.Begin(t, told::Upgrade(true)), GHCLI_OK) << "[check: h2-tunnel-waits]";
  w.Out();
  EXPECT_EQ(w.log, "");
  w.Run();
  EXPECT_EQ(ghcli_engine_tunnels(w.e), 1);
  EXPECT_EQ(w.log.find("1:CONNECT http://a.example/"), 0u) << w.log;
  EXPECT_EQ(w.log.find("end\n"), std::string::npos);
  EXPECT_EQ(t.stream->sending, 0);
  w.Head(1, 200, 0);
  w.Run();
  EXPECT_EQ(t.log, "head:200 ");
  EXPECT_EQ(t.stream->tunnel, 1);
  EXPECT_EQ(w.Send(t, "up", 0), 2u);
  EXPECT_EQ(w.Data(1, "down", 0), 4u);
  w.Run();
  EXPECT_EQ(w.got.at(1), "up");
  EXPECT_EQ(t.content, "down");
  // It ends when both sides have, in either order. More than the window takes at once, so
  // that the server's end comes before this one's is out.
  const std::string much(65536, '!');
  EXPECT_EQ(w.Send(t, much, 1), much.size());
  EXPECT_EQ(w.Data(1, "", 1), 0u);
  w.Feed(w.Reply());
  EXPECT_EQ(t.ends, 0);
  w.Run();
  EXPECT_EQ(Why(t), "none 2 -");
  EXPECT_TRUE(w.got.at(1) == "up" + much) << "[check: h2-tunnel-drained]";
  EXPECT_EQ(w.log.find("reset"), std::string::npos) << w.log;
  EXPECT_EQ(w.Closing(), GHCLI_ENGINE_OPEN);
}

TEST(H2Tunnel, IsNotAskedOfAServerThatDoesNotSaySo) {
  Wire w;
  Told t, other;
  ASSERT_EQ(w.Begin(t, told::Upgrade(true)), GHCLI_OK);
  ASSERT_EQ(w.Begin(other), GHCLI_OK);
  w.Run();
  EXPECT_EQ(t.end.result, GHCLI_ERR_UNSUPPORTED) << "[check: h2-tunnel-unsaid]";
  EXPECT_EQ(Why(t), "protocol 0 -");
  EXPECT_EQ(w.log.find("CONNECT"), std::string::npos);
  EXPECT_EQ(other.ends, 0);
  EXPECT_EQ(ghcli_engine_tunnels(w.e), 0);
  Told no;
  EXPECT_EQ(w.Begin(no, told::Upgrade()), GHCLI_ERR_UNSUPPORTED) << "a GET";
  EXPECT_EQ(w.Begin(no, told::Upgrade(true)), GHCLI_ERR_UNSUPPORTED) << "now that it is known";
}

TEST(H2Tunnel, AServerThatNeverSaysAnythingIsNotWaitedForForever) {
  Wire w;
  Told get, t;
  // Another request is open, so the tunnel's time is its own.
  ASSERT_EQ(w.Begin(get), GHCLI_OK);
  ASSERT_EQ(w.Begin(t, told::Upgrade(true)), GHCLI_OK);
  w.Out();
  w.Wait(w.timeouts.response_head_ms);
  EXPECT_EQ(t.end.cause, GHCLI_CAUSE_TIMEOUT) << "[check: h2-tunnel-timed]";
  EXPECT_STREQ(t.end.setting, "response_head_ms");
}

TEST(H2Tunnel, OnceOpenHasNoTimesButTheConnections) {
  Wire w([](Wire & x) { x.server_limits.enable_connect_protocol = 1; });
  Told t, no;
  ASSERT_EQ(w.Begin(t, told::Upgrade(true)), GHCLI_OK);
  ASSERT_EQ(w.Begin(no, told::Upgrade(true)), GHCLI_OK);
  w.Run();
  w.Head(1, 200, 0);
  w.Head(3, 403, 0);
  EXPECT_EQ(w.Data(3, "no", 1), 2u);
  w.Run();
  EXPECT_EQ(Why(no), "none 2 -");
  EXPECT_EQ(no.log, "head:403 content:no end ");
  EXPECT_EQ(ghcli_engine_next_deadline(w.e), GHCLI_NO_DEADLINE);
  EXPECT_EQ(ghcli_engine_cancel(t.stream, w.now), GHCLI_OK);
  w.Run();
  EXPECT_NE(w.log.find("1:reset8"), std::string::npos) << w.log;
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

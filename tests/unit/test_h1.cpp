/**
 * @file
 *
 * The HTTP/1.1 engine against a server written out in each test.
 *
 * What a response comes to must not depend on how it arrives, so most responses
 * are fed whole, one octet at a time, and cut in two at every place.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "../src/engine/h1.h"
#include "counting_allocator.h"
#include "told.h"

#include <cstring>
#include <functional>
#include <string>
#include <vector>

#include <gtest/gtest.h>

namespace {

using told::Get;
using told::kHandler;
using told::Post;
using told::Told;

/** One connection. */
struct Wire {
  GHCLI_Limits limits;
  GHCLI_Timeouts timeouts;
  GHCLI_Engine * e = nullptr;
  uint64_t now = 1000;

  explicit Wire(const std::function<void(Wire &)> & settings = nullptr) {
    ghcli_limits_default(&limits);
    ghcli_timeouts_default(&timeouts);
    if (settings) {
      settings(*this);
    }
    EXPECT_EQ(ghcli_engine_create(ghcli_engine_h1_ops(), nullptr, &limits,
                  &timeouts, nullptr, now, &e),
        GHCLI_OK);
  }
  Wire(const Wire &) = delete;
  Wire & operator=(const Wire &) = delete;
  ~Wire() { ghcli_engine_destroy(e); }

  GHCLI_Result Begin(Told & t, const GHCLI_EngineRequest & q) {
    return ghcli_engine_begin(e, now, t.stream, &kHandler, &t, &q);
  }
  /** What there is to send, all of it, which is then sent. */
  std::string Sent() {
    std::string all;
    size_t n = 0;
    for (const uint8_t * p = ghcli_engine_output(e, &n); n > 0;
        p = ghcli_engine_output(e, &n)) {
      all.append(reinterpret_cast<const char *>(p), n);
      EXPECT_EQ(ghcli_engine_output_consume(e, now, n), GHCLI_OK);
    }
    return all;
  }
  /** Octets from the server; how many were taken. */
  size_t Feed(const std::string & text) {
    size_t taken = 0;
    EXPECT_EQ(ghcli_engine_feed(e, now,
                  reinterpret_cast<const uint8_t *>(text.data()), text.size(),
                  &taken),
        GHCLI_OK);
    return taken;
  }
  void Eof(int clean = 1) { EXPECT_EQ(ghcli_engine_eof(e, now, clean), GHCLI_OK); }
  size_t Send(Told & t, const std::string & text, int end) {
    size_t taken = 0;
    EXPECT_EQ(ghcli_engine_send(t.stream, now,
                  reinterpret_cast<const uint8_t *>(text.data()), text.size(),
                  end, &taken),
        GHCLI_OK);
    return taken;
  }
  /** Let the time come to the next deadline, which must be @p ms from now. */
  void Wait(uint64_t ms) {
    ASSERT_EQ(ghcli_engine_next_deadline(e), now + ms);
    now += ms - 1;
    EXPECT_EQ(ghcli_engine_tick(e, now), GHCLI_OK);
    now += 1;
    EXPECT_EQ(ghcli_engine_tick(e, now), GHCLI_OK);
  }
  GHCLI_EngineClosing Closing() { return ghcli_engine_closing(e); }
  int Usable() {
    return ghcli_engine_reusable(e) && ghcli_engine_room(e) == 1 &&
        ghcli_engine_closing(e) == GHCLI_ENGINE_OPEN;
  }
};

/** What came of one request: everything that must not depend on the cuts. */
struct Outcome {
  std::string log; ///< Without the content.
  std::string content;
  GHCLI_EngineEnd end = {};
  int ends = 0;
  int usable = 0;
  GHCLI_EngineClosing closing = GHCLI_ENGINE_OPEN;

  bool operator==(const Outcome & o) const {
    return log == o.log && content == o.content && end.result == o.end.result &&
        end.cause == o.end.cause && end.processed == o.end.processed &&
        ends == o.ends && usable == o.usable && closing == o.closing;
  }
};

Outcome Exchange(const std::vector<std::string> & pieces, const char * method,
    int eof, int clean) {
  Wire w;
  Told t;
  GHCLI_EngineRequest q = Get();
  q.method = method;
  q.method_len = std::strlen(method);
  EXPECT_EQ(w.Begin(t, q), GHCLI_OK);
  w.Sent();
  for (const std::string & piece : pieces) {
    EXPECT_EQ(w.Feed(piece), piece.size());
  }
  if (eof) {
    w.Eof(clean);
  }
  Outcome o;
  for (size_t at = 0; at < t.log.size();) {
    const size_t space = t.log.find(' ', at);
    if (t.log.compare(at, 8, "content:") != 0) {
      o.log += t.log.substr(at, space - at + 1);
    }
    at = space + 1;
  }
  o.content = t.content;
  o.end = t.end;
  o.ends = t.ends;
  o.usable = w.Usable();
  o.closing = w.Closing();
  return o;
}

/** A response, whole; and that it comes to the same however it is cut. Its content
 *  has no spaces. */
Outcome Answer(const std::string & text, const char * method = "GET", int eof = 0,
    int clean = 1) {
  const Outcome whole = Exchange({text}, method, eof, clean);
  std::vector<std::string> octets;
  for (const char c : text) {
    octets.emplace_back(1, c);
  }
  EXPECT_TRUE(Exchange(octets, method, eof, clean) == whole)
      << text << " an octet at a time";
  for (size_t cut = 1; cut < text.size(); cut++) {
    EXPECT_TRUE(Exchange({text.substr(0, cut), text.substr(cut)}, method, eof,
                    clean) == whole)
        << text << " cut at " << cut;
  }
  return whole;
}

const std::string kOk = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
const std::string kContinue = "HTTP/1.1 100 Continue\r\n\r\n";

} // namespace

// ---- What is written --------------------------------------------------------------

TEST(H1Request, HostIsFirstAndTheCallersFieldsAreKept) {
  Wire w;
  Told t;
  const GHCLI_EngineField f[] = {
      {"Accept", 6, "a/b", 3, 0}, {"X-Empty", 7, nullptr, 0, 0}};
  GHCLI_EngineRequest q = Get();
  q.target = "/p?q";
  q.target_len = 4;
  q.fields = f;
  q.field_count = 2;
  ASSERT_EQ(w.Begin(t, q), GHCLI_OK);
  EXPECT_EQ(w.Sent(),
      "GET /p?q HTTP/1.1\r\nHost: a.example\r\nAccept: a/b\r\nX-Empty:\r\n\r\n")
      << "[check: h1-host-first]";
}

// RFC 9110 section 8.6.
TEST(H1Request, AMethodThatExpectsContentSaysThatThereIsNone) {
  for (const char * method : {"POST", "PUT", "PATCH", "GET", "DELETE", "post"}) {
    Wire w;
    Told t;
    GHCLI_EngineRequest q = Get();
    q.method = method;
    q.method_len = std::strlen(method);
    ASSERT_EQ(w.Begin(t, q), GHCLI_OK);
    const bool expected = method[0] == 'P';
    EXPECT_EQ(w.Sent().find("Content-Length: 0\r\n") != std::string::npos,
        expected)
        << method << " [check: h1-length-zero]";
  }
}

TEST(H1Request, ContentOfADeclaredLengthIsWrittenAsItIs) {
  Wire w;
  Told t;
  ASSERT_EQ(w.Begin(t, Post(GHCLI_ENGINE_CONTENT_LENGTH, 18446744073709551615u)),
      GHCLI_OK);
  EXPECT_EQ(w.Send(t, "abc", 0), 3u);
  EXPECT_EQ(w.Sent(),
      "POST / HTTP/1.1\r\nHost: a.example\r\n"
      "Content-Length: 18446744073709551615\r\n\r\nabc");
}

TEST(H1Request, ContentOfNoKnownLengthIsWrittenInChunks) {
  Wire w;
  Told t;
  ASSERT_EQ(w.Begin(t, Post(GHCLI_ENGINE_CONTENT_STREAMED)), GHCLI_OK);
  EXPECT_EQ(w.Send(t, "abc", 0), 3u);
  EXPECT_EQ(w.Sent(),
      "POST / HTTP/1.1\r\nHost: a.example\r\n"
      "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n");
  const GHCLI_EngineField f = {"X-Sum", 5, "9", 1, 0};
  EXPECT_EQ(ghcli_engine_send_trailers(t.stream, w.now, &f, 1), GHCLI_OK);
  EXPECT_EQ(w.Sent(), "0\r\nX-Sum: 9\r\n\r\n") << "[check: h1-trailers-sent]";
  w.Feed(kOk);
  EXPECT_EQ(t.end.result, GHCLI_OK);
  EXPECT_TRUE(w.Usable());
}

TEST(H1Request, OutputIsBoundedAndRoomIsReported) {
  Wire w;
  Told t;
  const size_t size = 3 * GHCLI_H1_OUTPUT_MAX;
  ASSERT_EQ(w.Begin(t, Post(GHCLI_ENGINE_CONTENT_LENGTH, size)), GHCLI_OK);
  const std::string text(size, 'x');
  size_t done = 0;
  t.on_room = [&] {
    done += w.Send(t, text.substr(done), 1);
  };
  t.on_room();
  size_t held = 0;
  ghcli_engine_output(w.e, &held);
  EXPECT_LE(done, GHCLI_H1_OUTPUT_MAX) << "[check: h1-output-bound]";
  const std::string all = w.Sent();
  EXPECT_EQ(done, size) << "[check: h1-room]";
  EXPECT_EQ(all.substr(all.find("\r\n\r\n") + 4), text);
}

TEST(H1Request, ATunnelIsNotAnExchange) {
  Wire w;
  Told t;
  GHCLI_EngineRequest q = Get();
  q.method = "CONNECT";
  q.method_len = 7;
  q.target = "a.example:1";
  q.target_len = 11;
  EXPECT_EQ(w.Begin(t, q), GHCLI_ERR_UNSUPPORTED);
  EXPECT_EQ(w.Sent(), "");
  // What the codec will not write leaves nothing behind either.
  q = Get();
  q.target = "*";
  EXPECT_EQ(w.Begin(t, q), GHCLI_ERR_INVALID);
  EXPECT_EQ(w.Sent(), "");
  EXPECT_TRUE(w.Usable());
}

// ---- Where a response ends -----------------------------------------------------------

TEST(H1Response, ByItsLength) {
  const Outcome o = Answer(kOk);
  EXPECT_EQ(o.log, "head:200 end ");
  EXPECT_EQ(o.content, "hi");
  EXPECT_EQ(o.end.result, GHCLI_OK);
  EXPECT_EQ(o.end.processed, GHCLI_PROCESSED_YES);
  EXPECT_TRUE(o.usable);
}

TEST(H1Response, ByItsLastChunk) {
  const Outcome o = Answer("HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n"
                           "2;a=b\r\nhi\r\n1\r\n!\r\n0\r\nX-A: 1\r\n\r\n");
  EXPECT_EQ(o.log, "head:200 trailers:X-A=1 end ")
      << "[check: h1-trailers-read]";
  EXPECT_EQ(o.content, "hi!");
  EXPECT_TRUE(o.usable);
}

TEST(H1Response, ByTheEndOfTheConnectionIfThatIsAProperOne) {
  const std::string text = "HTTP/1.1 200 OK\r\n\r\nhi";
  Outcome o = Answer(text, "GET", 1, 1);
  EXPECT_EQ(o.log, "head:200 end ");
  EXPECT_EQ(o.content, "hi");
  EXPECT_EQ(o.end.result, GHCLI_OK);
  EXPECT_FALSE(o.usable);
  // RFC 9112 section 9.8: anyone can cut a connection.
  o = Answer(text, "GET", 1, 0);
  EXPECT_EQ(o.content, "hi");
  EXPECT_EQ(o.end.result, GHCLI_ERR_IO) << "[check: h1-eof-unclean]";
  EXPECT_EQ(o.end.cause, GHCLI_CAUSE_CUT);
}

TEST(H1Response, WithItsHeadWhereThereIsNoContent) {
  EXPECT_TRUE(
      Answer("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", "HEAD").usable)
      << "[check: h1-head]";
  EXPECT_TRUE(Answer("HTTP/1.1 204 No Content\r\n\r\n").usable);
  const Outcome o =
      Answer("HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n");
  EXPECT_EQ(o.log, "head:304 end ");
  EXPECT_TRUE(o.usable);
}

// RFC 9112 section 8: what was cut short is never given as whole.
TEST(H1Response, CutShortIsAnErrorAndKeepsWhatArrived) {
  const struct {
    const char * text;
    const char * log;
    const char * content;
    GHCLI_Processed processed;
  } cases[] = {
      {"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhi", "head:200 end ", "hi",
          GHCLI_PROCESSED_YES},
      {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n",
          "head:200 end ", "hi", GHCLI_PROCESSED_YES},
      {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n",
          "head:200 end ", "hi", GHCLI_PROCESSED_YES},
      {"HTTP/1.1 2", "end ", "", GHCLI_PROCESSED_YES},
      {"HTTP/1.1 100 Continue\r\n\r\n", "interim:100 end ", "",
          GHCLI_PROCESSED_YES},
      {"", "end ", "", GHCLI_PROCESSED_MAYBE},
  };
  for (const auto & c : cases) {
    const Outcome o = Answer(c.text, "GET", 1);
    EXPECT_EQ(o.log, c.log) << c.text;
    EXPECT_EQ(o.content, c.content) << c.text;
    EXPECT_EQ(o.end.result, GHCLI_ERR_IO) << c.text << " [check: h1-cut]";
    EXPECT_EQ(o.end.cause, GHCLI_CAUSE_CUT) << c.text;
    EXPECT_EQ(o.end.processed, c.processed)
        << c.text << " [check: h1-answered]";
    EXPECT_FALSE(o.usable);
  }
}

TEST(H1Response, WhatIsWrongIsAnErrorAndTheConnectionIsNotUsedAgain) {
  const struct {
    const char * text;
    GHCLI_Result result;
  } cases[] = {
      {"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n"
       "\r\n2\r\nhi\r\n0\r\n\r\n",
          GHCLI_ERR_CORRUPT},
      {"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nhi!",
          GHCLI_ERR_CORRUPT},
      {"HTTP/2.0 200 OK\r\n\r\n", GHCLI_ERR_UNSUPPORTED},
      {"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n"
       "Connection: upgrade\r\n\r\n",
          GHCLI_ERR_CORRUPT},
      {"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"
       "2\r\nhi\r\n0\r\n\r\n",
          GHCLI_ERR_UNSUPPORTED},
      // Judged when the head is complete; until then only its time limit ends it.
      {"SSH-2.0-x\r\n\r\n", GHCLI_ERR_CORRUPT},
  };
  for (const auto & c : cases) {
    const Outcome o = Answer(c.text);
    EXPECT_EQ(o.log, "end ") << c.text << " [check: h1-refused]";
    EXPECT_EQ(o.end.result, c.result) << c.text;
    EXPECT_EQ(o.end.cause, GHCLI_CAUSE_PROTOCOL) << c.text;
    EXPECT_EQ(o.closing, GHCLI_ENGINE_ABORT) << c.text;
  }
}

TEST(H1Response, ALimitIsNamed) {
  const struct {
    std::string text;
    const char * setting;
  } cases[] = {
      {"HTTP/1.1 200 OK\r\nX: " + std::string(600, 'a') + "\r\n\r\n",
          "max_response_head_bytes"},
      {"HTTP/1.1 200 OK\r\nA: 1\r\nB: 1\r\nC: 1\r\nD: 1\r\n\r\n",
          "max_response_fields"},
      {"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n", "max_content_bytes"},
      {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\n",
          "max_content_bytes"},
      {"HTTP/1.1 200 OK\r\n\r\n123456", "max_content_bytes"},
      {kContinue + kContinue + kContinue, "max_interim_responses"},
  };
  for (const auto & c : cases) {
    Wire w([](Wire & x) {
      x.limits.max_response_head_bytes = 512;
      x.limits.max_response_fields = 3;
      x.limits.max_content_bytes = 5;
      x.limits.max_interim_responses = 2;
    });
    Told t;
    ASSERT_EQ(w.Begin(t, Get()), GHCLI_OK);
    w.Sent();
    w.Feed(c.text);
    ASSERT_EQ(t.ends, 1) << c.setting << " [check: h1-limit]";
    EXPECT_EQ(t.end.result, GHCLI_ERR_LIMIT);
    EXPECT_EQ(t.end.cause, GHCLI_CAUSE_LIMIT);
    EXPECT_STREQ(t.end.setting, c.setting) << "[check: h1-limit-name]";
  }
}

// ---- The connection afterwards ---------------------------------------------------------

// RFC 9112 section 9.3.
TEST(H1Persistence, IsWhatTheResponseSays) {
  const struct {
    const char * version;
    const char * fields;
    int usable;
  } cases[] = {
      {"1.1", "", 1},
      {"1.1", "Connection: close\r\n", 0},
      {"1.1", "Connection: x, , CLOSE\t\r\n", 0},
      {"1.1", "Connection: x\r\nConnection: close\r\n", 0},
      {"1.1", "Connection: closed\r\n", 1},
      {"1.1", "Connection: clos\r\n", 1},
      {"1.0", "", 0},
      {"1.0", "Connection: keep-alive\r\n", 1},
      {"1.0", "Connection: keep-alive, close\r\n", 0},
  };
  for (const auto & c : cases) {
    const Outcome o = Answer(std::string("HTTP/") + c.version + " 200 OK\r\n" +
        c.fields + "Content-Length: 2\r\n\r\nhi");
    EXPECT_EQ(o.end.result, GHCLI_OK);
    EXPECT_EQ(o.usable, c.usable)
        << c.version << c.fields << " [check: h1-persist]";
    EXPECT_EQ(o.closing, c.usable ? GHCLI_ENGINE_OPEN : GHCLI_ENGINE_CLOSE);
  }
}

TEST(H1Persistence, OneRequestAfterAnother) {
  Wire w;
  for (const char * method : {"GET", "HEAD", "GET", "HEAD", "HEAD", "GET"}) {
    Told t;
    GHCLI_EngineRequest q = Get();
    q.method = method;
    q.method_len = std::strlen(method);
    ASSERT_EQ(w.Begin(t, q), GHCLI_OK);
    Told other;
    EXPECT_EQ(w.Begin(other, Get()), GHCLI_ERR_LIMIT) << "one at a time";
    w.Sent();
    const bool head = method[0] == 'H';
    w.Feed(head ? kOk.substr(0, kOk.size() - 2) : kOk);
    EXPECT_EQ(t.content, head ? "" : "hi");
    EXPECT_EQ(t.end.result, GHCLI_OK);
    ASSERT_TRUE(w.Usable()) << method << " [check: h1-method-told]";
  }
  EXPECT_EQ(ghcli_engine_next_deadline(w.e), GHCLI_NO_DEADLINE);
}

// Octets that answer nothing would be read as the answer to the next request.
TEST(H1Persistence, ASecondResponseIsNotTheNextOne) {
  // After HEAD, in one piece with the first.
  Outcome o = Exchange(
      {"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n" + kOk}, "HEAD", 0, 1);
  EXPECT_EQ(o.log, "head:200 end ");
  EXPECT_EQ(o.content, "");
  EXPECT_EQ(o.end.result, GHCLI_OK);
  EXPECT_FALSE(o.usable) << "[check: h1-rest]";
  // While the connection is idle.
  Wire idle;
  idle.Feed("HTTP/1.1 408 Request Timeout\r\n\r\n");
  EXPECT_EQ(idle.Closing(), GHCLI_ENGINE_ABORT) << "[check: h1-unsolicited]";
  EXPECT_EQ(ghcli_engine_room(idle.e), 0u);
  // When a request has begun and the server cannot have seen it.
  Wire w;
  Told t;
  ASSERT_EQ(w.Begin(t, Get()), GHCLI_OK);
  w.Feed(kOk);
  EXPECT_EQ(t.log, "end ") << "[check: h1-before-request]";
  EXPECT_EQ(t.end.processed, GHCLI_PROCESSED_NO);
}

TEST(H1Persistence, DrainingClosesWhenTheRequestHasEnded) {
  Wire idle;
  EXPECT_EQ(ghcli_engine_drain(idle.e, idle.now), GHCLI_OK);
  EXPECT_EQ(idle.Closing(), GHCLI_ENGINE_CLOSE) << "[check: h1-drain-idle]";
  Wire w;
  Told t;
  ASSERT_EQ(w.Begin(t, Get()), GHCLI_OK);
  w.Sent();
  EXPECT_EQ(ghcli_engine_drain(w.e, w.now), GHCLI_OK);
  EXPECT_EQ(w.Closing(), GHCLI_ENGINE_OPEN);
  w.Feed(kOk);
  EXPECT_EQ(t.end.result, GHCLI_OK);
  EXPECT_EQ(w.Closing(), GHCLI_ENGINE_CLOSE) << "[check: h1-drain]";
}

TEST(H1Persistence, AServerOfHttp10IsSentNoChunksAndNoExpectation) {
  Wire w;
  Told a, b, c;
  ASSERT_EQ(w.Begin(a, Get()), GHCLI_OK);
  w.Sent();
  w.Feed("HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n");
  ASSERT_TRUE(w.Usable());
  EXPECT_EQ(w.Begin(b, Post(GHCLI_ENGINE_CONTENT_STREAMED)),
      GHCLI_ERR_UNSUPPORTED)
      << "[check: h1-chunks-to-10]";
  GHCLI_EngineRequest q = Post(GHCLI_ENGINE_CONTENT_LENGTH, 2);
  q.expect_continue = 1;
  ASSERT_EQ(w.Begin(c, q), GHCLI_OK);
  EXPECT_EQ(w.Send(c, "hi", 1), 2u);
  const std::string sent = w.Sent();
  EXPECT_EQ(sent.find("Expect"), std::string::npos);
  EXPECT_EQ(sent.substr(sent.size() - 2), "hi");
}

// ---- Expect ------------------------------------------------------------------------------

namespace {
GHCLI_EngineRequest Expecting(GHCLI_EngineContent content, uint64_t length = 0) {
  GHCLI_EngineRequest q = Post(content, length);
  q.expect_continue = 1;
  return q;
}
} // namespace

TEST(H1Expect, ContentWaitsForTheHundred) {
  Wire w;
  Told t;
  ASSERT_EQ(w.Begin(t, Expecting(GHCLI_ENGINE_CONTENT_LENGTH, 2)), GHCLI_OK);
  EXPECT_EQ(w.Send(t, "hi", 1), 0u) << "[check: h1-expect-held]";
  const std::string head = w.Sent();
  EXPECT_NE(head.find("\r\nExpect: 100-continue\r\n"), std::string::npos);
  EXPECT_EQ(head.substr(head.size() - 4), "\r\n\r\n");
  // Another interim response is no permission.
  w.Feed("HTTP/1.1 103 Early Hints\r\n\r\n");
  EXPECT_EQ(t.log, "interim:103 ") << "[check: h1-expect-103]";
  w.Feed(kContinue);
  EXPECT_EQ(t.log, "interim:103 interim:100 room ");
  EXPECT_EQ(w.Send(t, "hi", 1), 2u);
  EXPECT_EQ(w.Sent(), "hi");
  w.Feed(kOk);
  EXPECT_EQ(t.end.result, GHCLI_OK);
  EXPECT_TRUE(w.Usable());
}

TEST(H1Expect, TheWaitEnds) {
  Wire w;
  Told t;
  ASSERT_EQ(w.Begin(t, Expecting(GHCLI_ENGINE_CONTENT_LENGTH, 2)), GHCLI_OK);
  EXPECT_EQ(w.Send(t, "hi", 1), 0u);
  w.Sent();
  w.Wait(w.timeouts.expect_ms);
  EXPECT_EQ(t.log, "room ") << "[check: h1-expect-time]";
  EXPECT_EQ(w.Send(t, "hi", 1), 2u);
  EXPECT_EQ(w.Sent(), "hi");
}

// What ends the content while it is held is written when it is let go.
TEST(H1Expect, AnEndThatWasHeldIsWrittenAfterTheHundred) {
  const GHCLI_EngineField f = {"X-Sum", 5, "9", 1, 0};
  for (bool with_trailers : {false, true}) {
    Wire w;
    Told t;
    ASSERT_EQ(w.Begin(t, Expecting(GHCLI_ENGINE_CONTENT_STREAMED)), GHCLI_OK);
    if (with_trailers) {
      EXPECT_EQ(ghcli_engine_send_trailers(t.stream, w.now, &f, 1), GHCLI_OK);
    } else {
      EXPECT_EQ(w.Send(t, "", 1), 0u);
    }
    w.Sent();
    EXPECT_EQ(w.Sent(), "");
    w.Feed(kContinue);
    EXPECT_EQ(w.Sent(), with_trailers ? "0\r\nX-Sum: 9\r\n\r\n" : "0\r\n\r\n")
        << "[check: h1-expect-end]";
    w.Feed(kOk);
    EXPECT_TRUE(w.Usable());
  }
}

TEST(H1Expect, AFinalAnswerMeansNoContent) {
  for (const char * status : {"200 OK", "417 Expectation Failed"}) {
    Wire w;
    Told t;
    ASSERT_EQ(w.Begin(t, Expecting(GHCLI_ENGINE_CONTENT_LENGTH, 2)), GHCLI_OK);
    w.Sent();
    t.on_head = [&] {
      EXPECT_EQ(t.stopped, 1);
      size_t taken = 0;
      const uint8_t octets[2] = {'h', 'i'};
      EXPECT_EQ(ghcli_engine_send(t.stream, w.now, octets, 2, 1, &taken),
          GHCLI_ERR_INVALID)
          << status << " [check: h1-expect-final]";
    };
    w.Feed(std::string("HTTP/1.1 ") + status + "\r\nContent-Length: 0\r\n\r\n");
    EXPECT_EQ(t.end.result, GHCLI_OK);
    EXPECT_EQ(w.Sent(), "");
    // The server may still wait for what was announced.
    EXPECT_EQ(w.Closing(), GHCLI_ENGINE_CLOSE) << "[check: h1-stopped-close]";
  }
}

// ---- An answer before the end of the content --------------------------------------------

TEST(H1Early, ARefusalStopsTheContentAndIsReadWhole) {
  for (const char * head : {"413 Content Too Large\r\n", "303 See Other\r\n",
           "400 Bad Request\r\nConnection: close\r\n"}) {
    Wire w;
    Told t;
    ASSERT_EQ(w.Begin(t, Post(GHCLI_ENGINE_CONTENT_LENGTH, 9)), GHCLI_OK);
    w.Sent();
    EXPECT_EQ(w.Send(t, "abc", 0), 3u);
    w.Feed(std::string("HTTP/1.1 ") + head + "Content-Length: 2\r\n\r\nh");
    EXPECT_EQ(t.stopped, 1) << head << " [check: h1-early-refusal]";
    EXPECT_EQ(w.Sent(), "");
    EXPECT_EQ(t.ends, 0);
    w.Feed("i");
    EXPECT_EQ(t.content, "hi");
    EXPECT_EQ(t.end.result, GHCLI_OK);
    EXPECT_EQ(w.Closing(), GHCLI_ENGINE_CLOSE);
  }
}

// A server may answer while it reads: stopping would cut the content short.
// One that will close afterwards may do so too.
TEST(H1Early, AnAcceptanceDoesNot) {
  for (const char * close : {"", "Connection: close\r\n"}) {
    Wire w;
    Told t;
    ASSERT_EQ(w.Begin(t, Post(GHCLI_ENGINE_CONTENT_STREAMED)), GHCLI_OK);
    w.Sent();
    w.Feed(std::string("HTTP/1.1 200 OK\r\n") + close +
        "Transfer-Encoding: chunked\r\n\r\n1\r\na\r\n");
    EXPECT_EQ(t.stopped, 0) << close << "[check: h1-early-accept]";
    EXPECT_EQ(ghcli_engine_next_deadline(w.e), GHCLI_NO_DEADLINE)
        << "the server may be waiting for the application";
    EXPECT_EQ(w.Send(t, "b", 1), 1u);
    EXPECT_EQ(w.Sent(), "1\r\nb\r\n0\r\n\r\n");
    EXPECT_NE(ghcli_engine_next_deadline(w.e), GHCLI_NO_DEADLINE);
    w.Feed("1\r\nb\r\n0\r\n\r\n");
    EXPECT_EQ(t.content, "ab");
    EXPECT_EQ(t.end.result, GHCLI_OK);
    EXPECT_EQ(w.Usable(), *close == '\0');
  }
}

TEST(H1Early, AnAnswerThatIsOverFirstEndsTheRequest) {
  Wire w;
  Told t;
  ASSERT_EQ(w.Begin(t, Post(GHCLI_ENGINE_CONTENT_STREAMED)), GHCLI_OK);
  w.Sent();
  w.Feed(kOk);
  EXPECT_EQ(t.log, "head:200 content:hi end ");
  EXPECT_EQ(t.end.result, GHCLI_OK);
  EXPECT_EQ(w.Closing(), GHCLI_ENGINE_CLOSE) << "[check: h1-unsent]";
}

// ---- Content that is not read -----------------------------------------------------------

TEST(H1Window, NoMoreIsTakenThanMayBeUnread) {
  Wire w([](Wire & x) { x.limits.max_stream_buffered_bytes = 4; });
  Told t;
  ASSERT_EQ(w.Begin(t, Get()), GHCLI_OK);
  w.Sent();
  const std::string head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
  std::string rest = "3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n";
  EXPECT_EQ(w.Feed(head), head.size());
  rest.erase(0, w.Feed(rest));
  EXPECT_EQ(t.content, "abcd") << "[check: h1-window]";
  EXPECT_EQ(ghcli_engine_wants_read(w.e), 0) << "[check: h1-wants-read]";
  EXPECT_EQ(ghcli_engine_next_deadline(w.e), GHCLI_NO_DEADLINE)
      << "it is the application that waits [check: h1-window-clock]";
  w.now += 100000;
  EXPECT_EQ(ghcli_engine_consume(t.stream, w.now, 4), GHCLI_OK);
  EXPECT_EQ(ghcli_engine_wants_read(w.e), 1);
  EXPECT_EQ(ghcli_engine_next_deadline(w.e), w.now + w.timeouts.read_stall_ms)
      << "[check: h1-window-restart]";
  rest.erase(0, w.Feed(rest));
  EXPECT_EQ(rest, "");
  EXPECT_EQ(t.content, "abcdef");
  EXPECT_EQ(t.end.result, GHCLI_OK);
}

// ---- Time ----------------------------------------------------------------------------------

TEST(H1Time, EachWaitHasALimitOfItsOwn) {
  const struct {
    const char * setting;
    std::function<uint64_t(Wire &, Told &)> until;
  } cases[] = {
      {"write_stall_ms",
          [](Wire & w, Told &) { return w.timeouts.write_stall_ms; }},
      {"response_head_ms",
          [](Wire & w, Told &) {
            w.now += 5;
            w.Sent();
            // What comes before the head does not make it later.
            w.now += 7;
            w.Feed(kContinue + "HTTP/1.1");
            return w.timeouts.response_head_ms - 7;
          }},
      {"read_stall_ms",
          [](Wire & w, Told &) {
            w.Sent();
            w.now += 5;
            w.Feed("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n");
            w.now += 5;
            w.Feed("h");
            return w.timeouts.read_stall_ms;
          }},
  };
  for (const auto & c : cases) {
    Wire w([](Wire & x) {
      x.timeouts.write_stall_ms = 100;
      x.timeouts.response_head_ms = 200;
      x.timeouts.read_stall_ms = 300;
    });
    Told t;
    ASSERT_EQ(w.Begin(t, Get()), GHCLI_OK);
    w.Wait(c.until(w, t));
    ASSERT_EQ(t.ends, 1) << c.setting << " [check: h1-clock]";
    EXPECT_EQ(t.end.result, GHCLI_ERR_IO);
    EXPECT_EQ(t.end.cause, GHCLI_CAUSE_TIMEOUT);
    EXPECT_STREQ(t.end.setting, c.setting) << "[check: h1-clock-name]";
    EXPECT_EQ(w.Closing(), GHCLI_ENGINE_ABORT);
  }
}

// ---- Canceling -----------------------------------------------------------------------------

TEST(H1Cancel, BeforeAnythingWasSentNothingIs) {
  Wire w;
  Told a, b;
  ASSERT_EQ(w.Begin(a, Get()), GHCLI_OK);
  EXPECT_EQ(ghcli_engine_cancel(a.stream, w.now), GHCLI_OK);
  EXPECT_EQ(a.end.processed, GHCLI_PROCESSED_NO);
  EXPECT_EQ(w.Sent(), "") << "[check: h1-cancel-unsent]";
  ASSERT_TRUE(w.Usable());
  ASSERT_EQ(w.Begin(b, Get()), GHCLI_OK);
  w.Sent();
  w.Feed(kOk);
  EXPECT_EQ(b.content, "hi");
}

TEST(H1Cancel, AShortRestIsReadAndTheConnectionKept) {
  const auto start = [](Wire & w, Told & t, const std::string & length) {
    ASSERT_EQ(w.Begin(t, Get()), GHCLI_OK);
    w.Sent();
    w.Feed("HTTP/1.1 200 OK\r\nContent-Length: " + length + "\r\n\r\nh");
    EXPECT_EQ(ghcli_engine_cancel(t.stream, w.now), GHCLI_OK);
    EXPECT_EQ(t.log, "head:200 content:h end ");
    EXPECT_EQ(t.end.processed, GHCLI_PROCESSED_YES);
    EXPECT_EQ(ghcli_engine_room(w.e), 0u);
  };
  {
    Wire w;
    Told t, u;
    start(w, t, "65537");
    ASSERT_EQ(w.Closing(), GHCLI_ENGINE_OPEN) << "[check: h1-discard]";
    w.Feed(std::string(65536, 'x'));
    ASSERT_TRUE(w.Usable());
    ASSERT_EQ(w.Begin(u, Get()), GHCLI_OK);
    w.Sent();
    w.Feed(kOk);
    EXPECT_EQ(u.content, "hi");
  }
  {
    Wire w;
    Told t;
    start(w, t, "65538");
    EXPECT_EQ(w.Closing(), GHCLI_ENGINE_ABORT) << "[check: h1-discard-most]";
  }
  {
    Wire w;
    Told t;
    start(w, t, "3");
    w.Wait(GHCLI_H1_DISCARD_MS);
    EXPECT_EQ(w.Closing(), GHCLI_ENGINE_ABORT) << "[check: h1-discard-time]";
  }
  {
    Wire w;
    Told t;
    start(w, t, "3");
    w.Feed("i!" + kOk);
    EXPECT_FALSE(w.Usable());
  }
}

TEST(H1Cancel, OtherwiseTheConnectionIsClosed) {
  for (const char * text : {"", "HTTP/1.1",
           "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
           "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\n"}) {
    Wire w;
    Told t;
    ASSERT_EQ(w.Begin(t, Get()), GHCLI_OK);
    w.Sent();
    w.Feed(text);
    EXPECT_EQ(ghcli_engine_cancel(t.stream, w.now), GHCLI_OK);
    EXPECT_EQ(t.ends, 1);
    EXPECT_EQ(w.Closing(), GHCLI_ENGINE_ABORT) << text;
  }
}

// From inside a report, with octets still to be read in the same piece.
TEST(H1Cancel, InsideAReport) {
  Wire w;
  Told t;
  ASSERT_EQ(w.Begin(t, Get()), GHCLI_OK);
  w.Sent();
  t.on_head = [&] {
    EXPECT_EQ(ghcli_engine_cancel(t.stream, w.now), GHCLI_OK);
  };
  EXPECT_EQ(w.Feed(kOk), kOk.size());
  EXPECT_EQ(t.log, "head:200 end ");
  EXPECT_TRUE(w.Usable());
}

TEST(H1Reuse, AHandlerBeginsTheNextAtTheEndOfOne) {
  Wire w;
  Told a, b;
  ASSERT_EQ(w.Begin(a, Get()), GHCLI_OK);
  w.Sent();
  a.on_end = [&] { EXPECT_EQ(w.Begin(b, Get()), GHCLI_OK); };
  w.Feed(kOk);
  EXPECT_EQ(b.log, "");
  EXPECT_NE(w.Sent(), "");
  w.Feed(kOk);
  EXPECT_EQ(b.content, "hi");
}

// ---- Memory ---------------------------------------------------------------------------------

TEST(H1Memory, EveryAllocationMayFail) {
  size_t refused = 0;
  for (long at = 0;; at++) {
    counting_allocator::Counting memory;
    memory.fail_at = at;
    GHCLI_Limits limits;
    GHCLI_Timeouts timeouts;
    ghcli_limits_default(&limits);
    ghcli_timeouts_default(&timeouts);
    GHCLI_Engine * e = nullptr;
    const GHCLI_Result made = ghcli_engine_create(ghcli_engine_h1_ops(), nullptr,
        &limits, &timeouts, &memory.allocator, 0, &e);
    Told t;
    if (made == GHCLI_OK) {
      const GHCLI_EngineField f = {"X-A", 3, "1", 1, 0};
      GHCLI_EngineRequest q = Post(GHCLI_ENGINE_CONTENT_STREAMED);
      q.fields = &f;
      q.field_count = 1;
      const GHCLI_Result begun =
          ghcli_engine_begin(e, 0, t.stream, &kHandler, &t, &q);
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
        const std::string text =
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            "2\r\nhi\r\n0\r\nX-B: 2\r\n\r\n";
        EXPECT_EQ(ghcli_engine_feed(e, 0,
                      reinterpret_cast<const uint8_t *>(text.data()), text.size(),
                      &taken),
            GHCLI_OK);
        EXPECT_EQ(t.ends, 1) << at << " [check: h1-memory-end]";
        EXPECT_EQ(t.end.result,
            memory.fail_at < 0 ? GHCLI_ERR_OOM : GHCLI_OK)
            << at;
      }
    } else {
      EXPECT_EQ(made, GHCLI_ERR_OOM) << at;
    }
    ghcli_engine_destroy(e);
    EXPECT_EQ(memory.allocations, memory.frees) << at << " [check: h1-memory-leak]";
    if (memory.fail_at >= 0) {
      break; // It was never reached: every allocation has had its turn.
    }
    refused++;
  }
  EXPECT_GT(refused, 10u);
}

// ---- Another protocol --------------------------------------------------------------------

namespace {
const char SWITCHED[] =
    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
}

TEST(H1Tunnel, OctetsGoBothWaysAsTheyAre) {
  Wire w([](Wire & x) {
    x.limits.max_stream_buffered_bytes = 8;
    x.limits.max_content_bytes = 1;
  });
  Told t;
  ASSERT_EQ(w.Begin(t, told::Upgrade()), GHCLI_OK);
  EXPECT_EQ(t.stream->sending, 0) << "[check: h1-tunnel-early]";
  EXPECT_NE(w.Sent().find("\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"),
      std::string::npos);
  const std::string answer = std::string(SWITCHED) + "HTTP/1.1";
  EXPECT_EQ(w.Feed(answer), answer.size());
  EXPECT_EQ(t.log, "head:101 content:HTTP/1.1 ") << "[check: h1-tunnel-raw]";
  EXPECT_EQ(t.stream->tunnel, 1);
  EXPECT_EQ(w.Feed("x"), 0u);
  EXPECT_FALSE(ghcli_engine_wants_read(w.e));
  EXPECT_EQ(ghcli_engine_next_deadline(w.e), GHCLI_NO_DEADLINE) << "[check: h1-tunnel-untimed]";
  EXPECT_EQ(ghcli_engine_consume(t.stream, w.now, 8), GHCLI_OK);
  EXPECT_EQ(w.Feed("x"), 1u);
  EXPECT_EQ(w.Send(t, "one", 0), 3u);
  EXPECT_EQ(w.Sent(), "one") << "no chunks";
  EXPECT_FALSE(w.Usable());
  // The server's side is over, and so is all of it.
  w.Eof();
  EXPECT_EQ(t.end.result, GHCLI_OK) << "[check: h1-tunnel-end]";
  EXPECT_EQ(t.ends, 1);
  EXPECT_NE(w.Closing(), GHCLI_ENGINE_OPEN);
}

TEST(H1Tunnel, WhatWasSentStillGoesWhenBothAreDone) {
  Wire w;
  Told t;
  ASSERT_EQ(w.Begin(t, told::Upgrade()), GHCLI_OK);
  (void)w.Sent();
  (void)w.Feed(SWITCHED);
  EXPECT_EQ(w.Send(t, "last", 1), 4u);
  w.Eof();
  EXPECT_EQ(t.ends, 0) << "[check: h1-tunnel-drained]";
  EXPECT_EQ(w.Sent(), "last");
  EXPECT_EQ(t.ends, 1);
  EXPECT_EQ(t.end.result, GHCLI_OK);
}

TEST(H1Tunnel, ACutIsNoEnd) {
  Wire w;
  Told t;
  ASSERT_EQ(w.Begin(t, told::Upgrade()), GHCLI_OK);
  (void)w.Sent();
  (void)w.Feed(SWITCHED);
  w.Eof(0);
  EXPECT_EQ(t.end.cause, GHCLI_CAUSE_CUT) << "[check: h1-tunnel-cut]";
}

TEST(H1Tunnel, IsAskedForOnlyAsItCanBe) {
  Wire w;
  Told t;
  GHCLI_EngineRequest q = Post(GHCLI_ENGINE_CONTENT_NONE);
  q.upgrade = "websocket";
  EXPECT_EQ(w.Begin(t, q), GHCLI_ERR_UNSUPPORTED);
  q = told::Upgrade();
  q.upgrade = "web\r\nsocket";
  EXPECT_EQ(w.Begin(t, q), GHCLI_ERR_INVALID);
  q = told::Upgrade();
  q.content = GHCLI_ENGINE_CONTENT_STREAMED;
  EXPECT_EQ(w.Begin(t, q), GHCLI_ERR_INVALID);
  // A server that says no answers like any other, and the connection goes on.
  ASSERT_EQ(w.Begin(t, told::Upgrade()), GHCLI_OK);
  (void)w.Sent();
  (void)w.Feed("HTTP/1.1 403 No\r\nContent-Length: 2\r\n\r\nno");
  EXPECT_EQ(t.log, "head:403 content:no end ");
  EXPECT_TRUE(w.Usable());
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

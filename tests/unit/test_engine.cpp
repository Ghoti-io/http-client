/**
 * @file
 *
 * What the engines of both versions share: the checks of a request, the order of
 * the reports, and one end for every request.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "counting_allocator.h"
#include "scripted_engine.h"

#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include <gtest/gtest.h>

namespace {

using scripted::End;
using scripted::Script;

/** A request in progress and what was reported of it. The stream is memory of its
 *  own, freed at the end, so that a use after it is one a sanitizer sees. */
struct Told {
  GHCLI_EngineStream * stream = nullptr;
  std::string log;
  GHCLI_EngineEnd end = {};
  int ends = 0;
  std::function<void()> on_head, on_content, on_room, on_end;

  Told() { stream = new GHCLI_EngineStream(); }
  Told(const Told &) = delete;
  Told & operator=(const Told &) = delete;
  ~Told() {
    // The engine outlives it, and must not keep a pointer to it.
    if (stream != nullptr && stream->engine != nullptr) {
      ghcli_engine_cancel(stream, stream->engine->now_ms);
    }
    delete stream;
  }
};

const GHCLI_EngineHandler kHandler = {
    [](void * user, const GHCLI_EngineHead * head) {
      static_cast<Told *>(user)->log +=
          "interim:" + std::to_string(head->status) + " ";
    },
    [](void * user, const GHCLI_EngineHead * head) {
      Told * t = static_cast<Told *>(user);
      t->log += "head:" + std::to_string(head->status) + " ";
      scripted::Run(t->on_head);
    },
    [](void * user, const uint8_t * data, size_t len) {
      Told * t = static_cast<Told *>(user);
      t->log +=
          "content:" + std::string(reinterpret_cast<const char *>(data), len) + " ";
      scripted::Run(t->on_content);
    },
    [](void * user, const GHTTP_Headers *) {
      static_cast<Told *>(user)->log += "trailers ";
    },
    [](void * user) {
      Told * t = static_cast<Told *>(user);
      t->log += "room ";
      scripted::Run(t->on_room);
    },
    [](void * user, const GHCLI_EngineEnd * end) {
      Told * t = static_cast<Told *>(user);
      t->log += "end ";
      t->end = *end;
      t->ends++;
      delete t->stream;
      t->stream = nullptr;
      scripted::Run(t->on_end);
    }};

GHCLI_EngineRequest Get() {
  GHCLI_EngineRequest q = {};
  q.method = "GET";
  q.method_len = 3;
  q.scheme = "http";
  q.authority = "a.example";
  q.authority_len = 9;
  q.target = "/";
  q.target_len = 1;
  return q;
}

GHCLI_EngineRequest Post(GHCLI_EngineContent content, uint64_t length = 0) {
  GHCLI_EngineRequest q = Get();
  q.method = "POST";
  q.method_len = 4;
  q.content = content;
  q.content_length = length;
  return q;
}

struct EngineTest : ::testing::Test {
  Script script;
  GHCLI_Limits limits;
  GHCLI_Timeouts timeouts;
  GHCLI_Engine * e = nullptr;

  void SetUp() override {
    ghcli_limits_default(&limits);
    ghcli_timeouts_default(&timeouts);
    script.room = 8;
    ASSERT_EQ(ghcli_engine_create(scripted::Ops(), &script, &limits, &timeouts,
                  nullptr, 100, &e),
        GHCLI_OK);
  }
  void TearDown() override {
    ghcli_engine_destroy(e);
    EXPECT_EQ(script.stops, e == nullptr ? script.stops : 1);
  }
  GHCLI_Result Begin(Told & t, const GHCLI_EngineRequest & q) {
    return ghcli_engine_begin(e, 100, t.stream, &kHandler, &t, &q);
  }
  /** Run @p what where a protocol reports from: inside a feed. */
  void Feed(const std::function<void()> & what) {
    script.on_feed = what;
    size_t taken = 0;
    EXPECT_EQ(ghcli_engine_feed(e, 100, nullptr, 0, &taken), GHCLI_OK);
    script.on_feed = nullptr;
  }
  static int Interim(GHCLI_EngineStream * s, int status) {
    const GHCLI_EngineHead head = {1, 1, status, "", 0, nullptr};
    return ghcli_engine_report_interim(s, &head);
  }
  static int Head(GHCLI_EngineStream * s, int status) {
    const GHCLI_EngineHead head = {1, 1, status, "", 0, nullptr};
    return ghcli_engine_report_head(s, &head);
  }
  static int Content(GHCLI_EngineStream * s, const std::string & text) {
    return ghcli_engine_report_content(
        s, reinterpret_cast<const uint8_t *>(text.data()), text.size());
  }
  static GHCLI_Result Send(
      Told & t, const std::string & text, int end, size_t * out_taken) {
    return ghcli_engine_send(t.stream, 100,
        reinterpret_cast<const uint8_t *>(text.data()), text.size(), end,
        out_taken);
  }
};

} // namespace

// ---- Requests that are refused ---------------------------------------------------

TEST_F(EngineTest, ARequestThatCouldNotBeWrittenAsMeantIsRefused) {
  std::vector<GHCLI_EngineRequest> bad;
  const auto with = [&](const std::function<void(GHCLI_EngineRequest &)> & change) {
    GHCLI_EngineRequest q = Get();
    change(q);
    bad.push_back(q);
  };
  with([](auto & q) { q.method_len = 0; });
  with([](auto & q) { q.method = nullptr; });
  with([](auto & q) { q.method = "G T"; });
  with([](auto & q) { q.scheme = nullptr; });
  with([](auto & q) { q.scheme = "ftp"; });
  with([](auto & q) { q.authority_len = 0; });
  with([](auto & q) { q.authority = "a\r\nb: c.d"; });
  with([](auto & q) { q.target = nullptr; });
  with([](auto & q) { q.target = " "; });
  with([](auto & q) { q.target = "\x7f"; });
  with([](auto & q) { q.target = "\xC3"; });
  with([](auto & q) { q.field_count = 1; });
  with([](auto & q) { q.content = static_cast<GHCLI_EngineContent>(3); });
  with([](auto & q) { q.expect_continue = 1; });
  with([](auto & q) {
    q.expect_continue = 1;
    q.content = GHCLI_ENGINE_CONTENT_LENGTH;
  });
  for (size_t i = 0; i < bad.size(); i++) {
    Told t;
    EXPECT_EQ(Begin(t, bad[i]), GHCLI_ERR_INVALID)
        << i << " [check: engine-request]";
    EXPECT_EQ(t.log, "");
  }
  EXPECT_EQ(script.log, "");
}

TEST_F(EngineTest, AFieldThatSplitsTheHeadOrIsTheLibrarysIsRefused) {
  const auto begin = [&](const std::string & name, const std::string & value) {
    const GHCLI_EngineField f = {
        name.data(), name.size(), value.data(), value.size(), 0};
    GHCLI_EngineRequest q = Get();
    q.fields = &f;
    q.field_count = 1;
    Told t;
    const GHCLI_Result r = Begin(t, q);
    if (r == GHCLI_OK) {
      EXPECT_EQ(ghcli_engine_cancel(t.stream, 100), GHCLI_OK);
    }
    return r;
  };
  for (const char * value : {"a\r\nX-B: 1", "a\nb", "a\rb", "\x01"}) {
    EXPECT_EQ(begin("X-A", value), GHCLI_ERR_INVALID)
        << value << " [check: engine-field-split]";
  }
  EXPECT_EQ(begin("X A", "1"), GHCLI_ERR_INVALID);
  EXPECT_EQ(begin("", "1"), GHCLI_ERR_INVALID);
  for (const char * name : {"Host", "Content-Length", "transfer-encoding",
           "CONNECTION", "Keep-Alive", "Proxy-Connection", "TE", "Upgrade",
           "Expect"}) {
    EXPECT_EQ(begin(name, "x"), GHCLI_ERR_INVALID)
        << name << " [check: engine-field-owned]";
  }
  for (const char * name : {"Hos", "Hosts", "T", "Tea", "X-Host", "Accept"}) {
    EXPECT_EQ(begin(name, "x"), GHCLI_OK) << name;
  }
}

TEST_F(EngineTest, ABeginThatFailsReportsNothingAndLeavesTheStreamFree) {
  Told t;
  script.begin_result = GHCLI_ERR_OOM;
  EXPECT_EQ(Begin(t, Get()), GHCLI_ERR_OOM);
  EXPECT_EQ(e->stream_count, 0u) << "[check: engine-begin-failed]";
  EXPECT_EQ(t.log, "");
  EXPECT_EQ(ghcli_engine_cancel(t.stream, 100), GHCLI_ERR_INVALID);
  script.begin_result = GHCLI_OK;
  EXPECT_EQ(Begin(t, Get()), GHCLI_OK);
  EXPECT_EQ(Begin(t, Get()), GHCLI_ERR_INVALID) << "it is in progress";
}

TEST_F(EngineTest, NothingIsBegunWithoutRoomOrWhileDraining) {
  script.room = 1;
  Told a, b;
  EXPECT_EQ(Begin(a, Get()), GHCLI_OK);
  EXPECT_EQ(ghcli_engine_room(e), 0u);
  EXPECT_EQ(Begin(b, Get()), GHCLI_ERR_LIMIT) << "[check: engine-room]";
  Feed([&] { EXPECT_EQ(Head(a.stream, 200), 1); End(e, a.stream); });
  EXPECT_EQ(ghcli_engine_room(e), 1u);
  EXPECT_EQ(ghcli_engine_reusable(e), 1);
  EXPECT_EQ(ghcli_engine_drain(e, 100), GHCLI_OK);
  EXPECT_EQ(ghcli_engine_drain(e, 100), GHCLI_OK);
  EXPECT_EQ(ghcli_engine_room(e), 0u) << "[check: engine-drain]";
  EXPECT_EQ(ghcli_engine_reusable(e), 0);
  EXPECT_EQ(Begin(b, Get()), GHCLI_ERR_LIMIT);
  EXPECT_EQ(script.log, "begin:GET feed drain ");
}

// ---- The reports -------------------------------------------------------------------

TEST_F(EngineTest, TheReportsComeInOrderAndTheEndOnce) {
  Told t;
  ASSERT_EQ(Begin(t, Get()), GHCLI_OK);
  Feed([&] {
    EXPECT_EQ(Interim(t.stream, 103), 1);
    EXPECT_EQ(Interim(t.stream, 100), 1);
    EXPECT_EQ(Head(t.stream, 200), 1);
    EXPECT_EQ(Content(t.stream, "ab"), 1);
    EXPECT_EQ(Content(t.stream, ""), 1);
    EXPECT_EQ(Content(t.stream, "c"), 1);
    EXPECT_EQ(ghcli_engine_report_trailers(t.stream, nullptr), 1);
    End(e, t.stream);
  });
  EXPECT_EQ(t.log,
      "interim:103 interim:100 head:200 content:ab content:c trailers end ");
  EXPECT_EQ(t.end.result, GHCLI_OK);
  EXPECT_EQ(t.end.cause, GHCLI_ENGINE_CAUSE_NONE);
  EXPECT_EQ(t.end.processed, GHCLI_PROCESSED_YES);
  EXPECT_EQ(e->internal_errors, 0u);
  EXPECT_EQ(e->stream_count, 0u);
}

// A protocol that reports out of order has a defect. The request fails, and its
// handler sees nothing it has no reason to expect.
TEST_F(EngineTest, AReportOutOfOrderEndsTheRequest) {
  const std::vector<std::function<int(GHCLI_EngineStream *)>> early = {
      [](auto * s) { return Content(s, "x"); },
      [](auto * s) { return ghcli_engine_report_trailers(s, nullptr); }};
  const std::vector<std::function<int(GHCLI_EngineStream *)>> late = {
      [](auto * s) { return Interim(s, 100); },
      [](auto * s) { return Head(s, 200); },
      [](auto * s) { return Content(s, "x"); },
      [](auto * s) { return ghcli_engine_report_trailers(s, nullptr); }};
  uint64_t errors = 0;
  for (size_t i = 0; i < early.size() + late.size(); i++) {
    const bool is_late = i >= early.size();
    Told t;
    ASSERT_EQ(Begin(t, Get()), GHCLI_OK);
    Feed([&] {
      if (is_late) {
        EXPECT_EQ(Head(t.stream, 200), 1);
        EXPECT_EQ(ghcli_engine_report_trailers(t.stream, nullptr), 1);
      }
      EXPECT_EQ(is_late ? late[i - early.size()](t.stream) : early[i](t.stream), 0)
          << i;
    });
    EXPECT_EQ(t.log, is_late ? "head:200 trailers end " : "end ")
        << i << " [check: engine-order]";
    EXPECT_EQ(t.end.result, GHCLI_ERR_INTERNAL) << i;
    EXPECT_EQ(t.end.cause, GHCLI_ENGINE_CAUSE_INTERNAL) << i;
    EXPECT_EQ(e->internal_errors, ++errors) << i;
  }
}

TEST_F(EngineTest, AWholeResponseHasAHead) {
  Told t;
  ASSERT_EQ(Begin(t, Get()), GHCLI_OK);
  Feed([&] { End(e, t.stream); });
  EXPECT_EQ(t.end.result, GHCLI_ERR_INTERNAL) << "[check: engine-end-headless]";
  EXPECT_EQ(e->internal_errors, 1u);
}

// Once a head arrived the server did act on the request, whatever ended it.
TEST_F(EngineTest, TheEndSaysWhetherTheServerActed) {
  for (bool answered : {false, true}) {
    Told t;
    ASSERT_EQ(Begin(t, Get()), GHCLI_OK);
    Feed([&] {
      if (answered) {
        EXPECT_EQ(Head(t.stream, 200), 1);
      }
      End(e, t.stream, GHCLI_ERR_IO, GHCLI_ENGINE_CAUSE_REFUSED,
          GHCLI_PROCESSED_NO);
    });
    EXPECT_EQ(t.end.cause, GHCLI_ENGINE_CAUSE_REFUSED);
    EXPECT_EQ(
        t.end.processed, answered ? GHCLI_PROCESSED_YES : GHCLI_PROCESSED_NO)
        << answered << " [check: engine-processed]";
  }
}

// A handler that cancels inside a report has its end inside it too, and the
// protocol is told that the stream is gone.
TEST_F(EngineTest, ARequestCanBeCanceledInsideEachReport) {
  for (int where = 0; where < 2; where++) {
    Told t;
    ASSERT_EQ(Begin(t, Get()), GHCLI_OK);
    const auto cancel = [&] {
      EXPECT_EQ(ghcli_engine_cancel(t.stream, 100), GHCLI_OK);
      EXPECT_EQ(t.ends, 1);
    };
    (where == 0 ? t.on_head : t.on_content) = cancel;
    Feed([&] {
      int alive = Head(t.stream, 200);
      if (alive && t.stream != nullptr) {
        alive = Content(t.stream, "x");
      }
      EXPECT_EQ(alive, 0) << where << " [check: engine-watch]";
    });
    EXPECT_EQ(t.ends, 1);
    EXPECT_EQ(t.end.cause, GHCLI_ENGINE_CAUSE_CANCELED);
    EXPECT_EQ(e->stream_count, 0u);
  }
}

TEST_F(EngineTest, AnEndInsideASendIsSeenByBoth) {
  Told t;
  ASSERT_EQ(Begin(t, Post(GHCLI_ENGINE_CONTENT_STREAMED)), GHCLI_OK);
  script.on_send = [&] {
    End(e, t.stream, GHCLI_ERR_OOM, GHCLI_ENGINE_CAUSE_MEMORY);
  };
  size_t taken = 9;
  (void)Send(t, "abc", 0, &taken);
  EXPECT_EQ(taken, 0u);
  EXPECT_EQ(t.log, "end ");
  EXPECT_EQ(e->internal_errors, 0u);
}

TEST_F(EngineTest, AHandlerCanBeginAnotherAtTheEndOfOne) {
  script.room = 1;
  Told a, b;
  ASSERT_EQ(Begin(a, Get()), GHCLI_OK);
  a.on_end = [&] { EXPECT_EQ(Begin(b, Get()), GHCLI_OK); };
  Feed([&] { EXPECT_EQ(Head(a.stream, 204), 1); End(e, a.stream); });
  EXPECT_EQ(e->stream_count, 1u);
  EXPECT_EQ(b.log, "");
}

TEST_F(EngineTest, WhatRunsAnEngineCannotBeCalledFromAReport) {
  Told t;
  ASSERT_EQ(Begin(t, Get()), GHCLI_OK);
  script.output = "abc";
  t.on_head = [&] {
    size_t taken = 0;
    EXPECT_EQ(ghcli_engine_feed(e, 100, nullptr, 0, &taken), GHCLI_ERR_INVALID)
        << "[check: engine-busy]";
    EXPECT_EQ(ghcli_engine_eof(e, 100, 1), GHCLI_ERR_INVALID);
    EXPECT_EQ(ghcli_engine_tick(e, 100), GHCLI_ERR_INVALID);
    EXPECT_EQ(ghcli_engine_output_consume(e, 100, 1), GHCLI_ERR_INVALID);
  };
  Feed([&] { EXPECT_EQ(Head(t.stream, 200), 1); });
  EXPECT_EQ(t.log, "head:200 ");
  // And it can be called again after.
  EXPECT_EQ(ghcli_engine_tick(e, 100), GHCLI_OK);
}

TEST_F(EngineTest, DestroyingAnEngineEndsWhatIsInProgress) {
  Told a, b, c;
  ASSERT_EQ(Begin(a, Get()), GHCLI_OK);
  ASSERT_EQ(Begin(b, Get()), GHCLI_OK);
  a.on_end = b.on_end = [&] {
    EXPECT_EQ(Begin(c, Get()), GHCLI_ERR_LIMIT) << "[check: engine-destroy-begin]";
  };
  ghcli_engine_destroy(e);
  e = nullptr;
  EXPECT_EQ(a.ends, 1) << "[check: engine-destroy]";
  EXPECT_EQ(b.ends, 1);
  EXPECT_EQ(a.end.cause, GHCLI_ENGINE_CAUSE_CANCELED);
  EXPECT_EQ(script.stops, 1);
  ghcli_engine_destroy(nullptr);
}

// ---- The content of a request --------------------------------------------------------

TEST_F(EngineTest, ContentHasToAddUpToItsDeclaredLength) {
  Told t;
  ASSERT_EQ(Begin(t, Post(GHCLI_ENGINE_CONTENT_LENGTH, 5)), GHCLI_OK);
  size_t taken = 0;
  EXPECT_EQ(Send(t, "abc", 1, &taken), GHCLI_ERR_INVALID)
      << "[check: engine-content-short]";
  EXPECT_EQ(Send(t, "abcdef", 0, &taken), GHCLI_ERR_INVALID)
      << "[check: engine-content-long]";
  EXPECT_EQ(Send(t, "abc", 0, &taken), GHCLI_OK);
  EXPECT_EQ(taken, 3u);
  EXPECT_EQ(Send(t, "de", 1, &taken), GHCLI_OK);
  EXPECT_EQ(Send(t, "", 1, &taken), GHCLI_ERR_INVALID) << "it has ended";
  EXPECT_EQ(script.log, "begin:POST send:abc send:de! ");
}

TEST_F(EngineTest, ARequestWithoutContentSendsNone) {
  size_t taken = 0;
  Told a, b;
  ASSERT_EQ(Begin(a, Get()), GHCLI_OK);
  EXPECT_EQ(Send(a, "x", 1, &taken), GHCLI_ERR_INVALID);
  ASSERT_EQ(Begin(b, Post(GHCLI_ENGINE_CONTENT_LENGTH, 0)), GHCLI_OK);
  EXPECT_EQ(Send(b, "", 1, &taken), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_engine_send_trailers(b.stream, 100, nullptr, 0),
      GHCLI_ERR_INVALID);
}

TEST_F(EngineTest, RoomIsReportedAfterASendThatTookLess) {
  Told t;
  ASSERT_EQ(Begin(t, Post(GHCLI_ENGINE_CONTENT_LENGTH, 5)), GHCLI_OK);
  size_t taken = 0;
  Feed([&] { EXPECT_EQ(ghcli_engine_report_room(t.stream), 1); });
  EXPECT_EQ(t.log, "") << "nothing was refused [check: engine-room-unasked]";
  script.takes = 2;
  EXPECT_EQ(Send(t, "abcde", 1, &taken), GHCLI_OK);
  EXPECT_EQ(taken, 2u);
  script.takes = SIZE_MAX;
  t.on_room = [&] {
    // Sending from the report, which ends the content.
    EXPECT_EQ(Send(t, "cde", 1, &taken), GHCLI_OK);
    EXPECT_EQ(taken, 3u);
  };
  Feed([&] {
    EXPECT_EQ(ghcli_engine_report_room(t.stream), 1);
    EXPECT_EQ(ghcli_engine_report_room(t.stream), 1);
  });
  EXPECT_EQ(t.log, "room ") << "[check: engine-room-once]";
  EXPECT_EQ(script.log, "begin:POST feed send:ab feed send:cde! ");
}

TEST_F(EngineTest, AProtocolThatTakesMoreThanItWasGivenIsStopped) {
  Told t;
  ASSERT_EQ(Begin(t, Post(GHCLI_ENGINE_CONTENT_STREAMED)), GHCLI_OK);
  script.claims = 1;
  size_t taken = 0;
  EXPECT_EQ(Send(t, "abc", 0, &taken), GHCLI_ERR_INTERNAL)
      << "[check: engine-overtaken]";
  EXPECT_EQ(t.end.cause, GHCLI_ENGINE_CAUSE_INTERNAL);
}

TEST_F(EngineTest, TrailersFollowOnlyStreamedContent) {
  const GHCLI_EngineField good = {"X-Sum", 5, "1", 1, 0};
  const GHCLI_EngineField bad = {"Content-Type", 12, "a/b", 3, 0};
  const GHCLI_EngineField split = {"X-Sum", 5, "1\n2", 3, 0};
  Told a, b;
  ASSERT_EQ(Begin(a, Post(GHCLI_ENGINE_CONTENT_LENGTH, 5)), GHCLI_OK);
  EXPECT_EQ(ghcli_engine_send_trailers(a.stream, 100, &good, 1),
      GHCLI_ERR_INVALID)
      << "[check: engine-trailers-length]";
  ASSERT_EQ(Begin(b, Post(GHCLI_ENGINE_CONTENT_STREAMED)), GHCLI_OK);
  EXPECT_EQ(ghcli_engine_send_trailers(b.stream, 100, &bad, 1),
      GHCLI_ERR_INVALID)
      << "[check: engine-trailers-field]";
  EXPECT_EQ(ghcli_engine_send_trailers(b.stream, 100, &split, 1),
      GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_engine_send_trailers(b.stream, 100, nullptr, 1),
      GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_engine_send_trailers(b.stream, 100, &good, 1), GHCLI_OK);
  EXPECT_EQ(ghcli_engine_send_trailers(b.stream, 100, &good, 1),
      GHCLI_ERR_INVALID)
      << "the content has ended [check: engine-trailers-end]";
  EXPECT_EQ(script.log, "begin:POST begin:POST trailers:1 ");
}

TEST_F(EngineTest, NoMoreIsGivenBackThanWasReported) {
  Told t;
  ASSERT_EQ(Begin(t, Get()), GHCLI_OK);
  Feed([&] {
    EXPECT_EQ(Head(t.stream, 200), 1);
    EXPECT_EQ(Content(t.stream, "abcd"), 1);
  });
  EXPECT_EQ(ghcli_engine_consume(t.stream, 100, 5), GHCLI_ERR_INVALID)
      << "[check: engine-consume]";
  EXPECT_EQ(ghcli_engine_consume(t.stream, 100, 0), GHCLI_OK);
  EXPECT_EQ(ghcli_engine_consume(t.stream, 100, 3), GHCLI_OK);
  EXPECT_EQ(ghcli_engine_consume(t.stream, 100, 2), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_engine_consume(t.stream, 100, 1), GHCLI_OK);
  EXPECT_EQ(script.log, "begin:GET feed consume:3 consume:1 ");
}

// ---- The connection's side ------------------------------------------------------------

TEST_F(EngineTest, TheClockDoesNotGoBack) {
  Told t;
  ASSERT_EQ(Begin(t, Get()), GHCLI_OK);
  EXPECT_EQ(ghcli_engine_tick(e, 200), GHCLI_OK);
  EXPECT_EQ(e->now_ms, 200u);
  EXPECT_EQ(ghcli_engine_tick(e, 199), GHCLI_ERR_INVALID)
      << "[check: engine-clock]";
  EXPECT_EQ(ghcli_engine_cancel(t.stream, 199), GHCLI_ERR_INVALID);
  EXPECT_EQ(ghcli_engine_drain(e, 199), GHCLI_ERR_INVALID);
  EXPECT_EQ(t.log, "");
  EXPECT_EQ(e->now_ms, 200u);
}

TEST_F(EngineTest, TheRestIsPassedOn) {
  script.output = "abc";
  size_t n = 0;
  ASSERT_NE(ghcli_engine_output(e, &n), nullptr);
  EXPECT_EQ(n, 3u);
  EXPECT_EQ(ghcli_engine_output_consume(e, 100, 4), GHCLI_ERR_INVALID)
      << "[check: engine-output]";
  EXPECT_EQ(ghcli_engine_output_consume(e, 100, 2), GHCLI_OK);
  EXPECT_EQ(script.output, "c");
  EXPECT_EQ(ghcli_engine_next_deadline(e), GHCLI_NO_DEADLINE);
  script.deadline = 7;
  EXPECT_EQ(ghcli_engine_next_deadline(e), 7u);
  EXPECT_EQ(ghcli_engine_wants_read(e), 1);
  EXPECT_EQ(ghcli_engine_closing(e), GHCLI_ENGINE_OPEN);
  script.closing = GHCLI_ENGINE_CLOSE;
  EXPECT_EQ(ghcli_engine_closing(e), GHCLI_ENGINE_CLOSE);
  EXPECT_EQ(ghcli_engine_eof(e, 100, 0), GHCLI_OK);
  EXPECT_EQ(ghcli_engine_eof(e, 100, 2), GHCLI_OK);
  EXPECT_EQ(script.log, "eof-cut eof-clean ");
}

TEST(EngineCreate, RefusesWhatItCannotUse) {
  Script script;
  GHCLI_Limits limits;
  GHCLI_Timeouts timeouts;
  ghcli_limits_default(&limits);
  ghcli_timeouts_default(&timeouts);
  GHCLI_Engine * e = nullptr;
  const auto create = [&](const GHCLI_EngineOps * ops, const GHCLI_Limits * l,
                          const GHCLI_Timeouts * t) {
    return ghcli_engine_create(ops, &script, l, t, nullptr, 0, &e);
  };
  EXPECT_EQ(create(nullptr, &limits, &timeouts), GHCLI_ERR_INVALID);
  EXPECT_EQ(create(scripted::Ops(), nullptr, &timeouts), GHCLI_ERR_INVALID);
  EXPECT_EQ(create(scripted::Ops(), &limits, nullptr), GHCLI_ERR_INVALID);
  GHCLI_EngineOps partial = *scripted::Ops();
  partial.drain = nullptr;
  EXPECT_EQ(create(&partial, &limits, &timeouts), GHCLI_ERR_INVALID);
  limits.max_connections = 0;
  EXPECT_EQ(create(scripted::Ops(), &limits, &timeouts), GHCLI_ERR_INVALID);
  ghcli_limits_default(&limits);
  script.start_result = GHCLI_ERR_LIMIT;
  EXPECT_EQ(create(scripted::Ops(), &limits, &timeouts), GHCLI_ERR_LIMIT);
  EXPECT_EQ(e, nullptr);
  EXPECT_EQ(script.stops, 0) << "what did not start is not stopped";
  // Without an engine the questions have answers that do no harm.
  EXPECT_EQ(ghcli_engine_room(nullptr), 0u);
  EXPECT_EQ(ghcli_engine_closing(nullptr), GHCLI_ENGINE_ABORT);
  EXPECT_EQ(ghcli_engine_next_deadline(nullptr), GHCLI_NO_DEADLINE);
  EXPECT_EQ(ghcli_engine_tick(nullptr, 0), GHCLI_ERR_INVALID);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

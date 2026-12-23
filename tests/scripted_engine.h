/**
 * @file
 *
 * A protocol that does what a test tells it to, behind the interface of
 * src/engine/engine.h: the test plays the server, and reads back what it was
 * asked to send.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHCLI_TESTS_SCRIPTED_ENGINE_H
#define GHCLI_TESTS_SCRIPTED_ENGINE_H

#include "../src/engine/engine.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace scripted {

/** What the test sets and reads. */
struct Script {
  // Set by the test.
  size_t room = 1;           ///< Requests it can carry at once.
  size_t takes = SIZE_MAX;   ///< Octets of content a send takes.
  size_t claims = 0;         ///< Octets it says it took beyond those.
  uint64_t deadline = GHCLI_NO_DEADLINE;
  int wants_read = 1;
  int reusable = 1;
  GHCLI_EngineClosing closing = GHCLI_ENGINE_OPEN;
  GHCLI_Result start_result = GHCLI_OK;
  GHCLI_Result begin_result = GHCLI_OK;
  std::string output;
  /** Run inside a feed, an eof, a tick, an output_consume and a send. */
  std::function<void()> on_feed, on_eof, on_tick, on_written, on_send;

  // Read by the test.
  std::vector<GHCLI_EngineStream *> streams; ///< Begun and not let go of.
  std::string log; ///< One word for each call, in order.
  int stops = 0;
};

inline Script & Of(const GHCLI_Engine * e) {
  return *static_cast<Script *>(e->config);
}

inline void Forget(Script & s, const GHCLI_EngineStream * stream) {
  for (size_t i = 0; i < s.streams.size(); i++) {
    if (s.streams[i] == stream) {
      s.streams.erase(s.streams.begin() + static_cast<std::ptrdiff_t>(i));
      return;
    }
  }
  s.log += "unknown-stream ";
}

inline void Run(const std::function<void()> & what) {
  if (what) {
    // A copy: what runs may set another.
    const std::function<void()> now = what;
    now();
  }
}

/** End a stream as a protocol does: let go of it, and report. */
inline void End(const GHCLI_Engine * e, GHCLI_EngineStream * stream,
    GHCLI_Result result = GHCLI_OK,
    GHCLI_Cause cause = GHCLI_CAUSE_NONE,
    GHCLI_Processed processed = GHCLI_PROCESSED_MAYBE) {
  Forget(Of(e), stream);
  GHCLI_EngineEnd end = {};
  end.result = result;
  end.cause = cause;
  end.processed = processed;
  ghcli_engine_report_end(stream, &end);
}

inline const GHCLI_EngineOps * Ops() {
  static const GHCLI_EngineOps ops = {
      /* start */ [](GHCLI_Engine * e) { return Of(e).start_result; },
      /* stop */ [](GHCLI_Engine * e) { Of(e).stops++; },
      /* feed */
      [](GHCLI_Engine * e, const uint8_t *, size_t len, size_t * out_taken) {
        Of(e).log += "feed ";
        *out_taken = len;
        Run(Of(e).on_feed);
      },
      /* eof */
      [](GHCLI_Engine * e, int clean) {
        Of(e).log += clean ? "eof-clean " : "eof-cut ";
        Run(Of(e).on_eof);
      },
      /* wants_read */ [](const GHCLI_Engine * e) { return Of(e).wants_read; },
      /* output */
      [](const GHCLI_Engine * e, size_t * out_len) {
        *out_len = Of(e).output.size();
        return reinterpret_cast<const uint8_t *>(Of(e).output.data());
      },
      /* output_consume */
      [](GHCLI_Engine * e, size_t n) {
        Of(e).output.erase(0, n);
        Run(Of(e).on_written);
      },
      /* tick */
      [](GHCLI_Engine * e) {
        Of(e).log += "tick ";
        Run(Of(e).on_tick);
      },
      /* next_deadline */ [](const GHCLI_Engine * e) { return Of(e).deadline; },
      /* room */
      [](const GHCLI_Engine * e) {
        const Script & s = Of(e);
        return s.room > s.streams.size() ? s.room - s.streams.size() : 0;
      },
      /* begin */
      [](GHCLI_Engine * e, GHCLI_EngineStream * stream,
          const GHCLI_EngineRequest * request) {
        Of(e).log +=
            "begin:" + std::string(request->method, request->method_len) + " ";
        if (Of(e).begin_result == GHCLI_OK) {
          Of(e).streams.push_back(stream);
        }
        return Of(e).begin_result;
      },
      /* send */
      [](GHCLI_Engine * e, GHCLI_EngineStream *, const uint8_t * data, size_t len,
          int end, size_t * out_taken) {
        Script & s = Of(e);
        const size_t n = len < s.takes ? len : s.takes;
        s.log += "send:" + std::string(reinterpret_cast<const char *>(data), n) +
            (end && n == len ? "! " : " ");
        *out_taken = n + s.claims;
        Run(s.on_send);
        return GHCLI_OK;
      },
      /* trailers */
      [](GHCLI_Engine * e, GHCLI_EngineStream *, const GHCLI_EngineField *,
          size_t count) {
        Of(e).log += "trailers:" + std::to_string(count) + " ";
        return GHCLI_OK;
      },
      /* consume */
      [](GHCLI_Engine * e, GHCLI_EngineStream *, size_t n) {
        Of(e).log += "consume:" + std::to_string(n) + " ";
      },
      /* cancel */
      [](GHCLI_Engine * e, GHCLI_EngineStream * stream) {
        Of(e).log += "cancel ";
        Forget(Of(e), stream);
        return GHCLI_PROCESSED_MAYBE;
      },
      /* tunnels */ [](const GHCLI_Engine *) { return 0; },
      /* reusable */ [](const GHCLI_Engine * e) { return Of(e).reusable; },
      /* drain */ [](GHCLI_Engine * e) { Of(e).log += "drain "; },
      /* closing */ [](const GHCLI_Engine * e) { return Of(e).closing; }};
  return &ops;
}

} // namespace scripted

#endif // GHCLI_TESTS_SCRIPTED_ENGINE_H

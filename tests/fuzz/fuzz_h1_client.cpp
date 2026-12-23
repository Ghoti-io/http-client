/**
 * @file
 *
 * Fuzz the HTTP/1.1 engine: requests to a server that says anything.
 *
 * The first octet picks the requests, the second how the rest is cut, and the rest
 * is what the server says. What has to hold:
 *
 * - every request that was begun gets one end, and nothing after it;
 * - content comes from what was fed, each octet at most once and in order, so that
 *   none is given to two requests;
 * - a response with a declared length has no more content than that, and exactly that
 *   if it is whole;
 * - no more is unread than may be, and output is bounded;
 * - while the server is waited for, there is a deadline, and passing the deadlines
 *   ends every request;
 * - a connection that ended carries no other request.
 *
 * A failed check aborts, which libFuzzer reports as a crash with the input.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "../../src/engine/h1.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <vector>

namespace {

constexpr uint64_t kWindow = 64;

void Require(bool held, const char * what) {
  if (!held) {
    std::fprintf(stderr, "invariant: %s\n", what);
    std::abort();
  }
}

struct World;

struct Request {
  World * world = nullptr;
  GHCLI_EngineStream stream = {};
  bool begun = false;
  bool head = false; ///< Its method is HEAD.
  bool sending = false;
  bool counted = false; ///< The response declares a length.
  uint64_t declared = 0;
  uint64_t content = 0;
  int heads = 0;
  int ends = 0;
};

struct World {
  GHCLI_Engine * e = nullptr;
  uint64_t now = 0;
  const uint8_t * piece = nullptr; ///< What is being fed,
  size_t piece_len = 0;
  uint64_t piece_at = 0; ///< and where it is in all that was fed.
  uint64_t content_to = 0; ///< Where the last content ended.
  bool cancels = false;
  std::vector<std::unique_ptr<Request>> requests;
};

Request * Of(void * user) {
  Request * r = static_cast<Request *>(user);
  Require(r->ends == 0, "nothing after the end");
  return r;
}

void Send(Request * r) {
  static const uint8_t octets[3000] = {};
  size_t taken = 0;
  if (r->sending && r->ends == 0) {
    r->sending = false;
    if (ghcli_engine_send(&r->stream, r->world->now, octets, sizeof octets, 1,
            &taken) == GHCLI_OK) {
      // All of it, for which there is room, or none, while it is held for a 100.
      Require(taken == 0 || taken == sizeof octets, "content is taken whole");
      r->sending = taken == 0;
    }
  }
}

const GHCLI_EngineHandler kHandler = {
    /* on_interim */
    [](void * user, const GHCLI_EngineHead * h) {
      Require(Of(user)->heads == 0 && h->status < 200, "an interim head is early");
    },
    /* on_head */
    [](void * user, const GHCLI_EngineHead * h) {
      Request * r = Of(user);
      Require(++r->heads == 1 && h->status >= 200, "one final head");
      const size_t at = ghttp_headers_find(h->fields, "Content-Length", 0);
      GHTTP_Field f;
      if (!r->head && h->status != 204 && h->status != 304 &&
          ghttp_headers_at(h->fields, at, &f) == GHTTP_OK) {
        r->counted = true;
        r->declared = std::strtoull(f.value, nullptr, 10);
      }
      if (h->content_stopped) {
        r->sending = false;
      }
    },
    /* on_content */
    [](void * user, const uint8_t * data, size_t len) {
      Request * r = Of(user);
      World * w = r->world;
      Require(r->heads == 1 && len > 0, "content follows a head");
      Require(!r->head, "HEAD has no content");
      Require(data >= w->piece && data + len <= w->piece + w->piece_len,
          "content comes from what was fed");
      const uint64_t from =
          w->piece_at + static_cast<uint64_t>(data - w->piece);
      Require(from >= w->content_to, "no octet is given twice");
      w->content_to = from + len;
      r->content += len;
      Require(!r->counted || r->content <= r->declared,
          "content is within its declared length");
      Require(r->stream.unread <= kWindow, "unread content is bounded");
      if (w->cancels && r->content > 20) {
        Require(ghcli_engine_cancel(&r->stream, w->now) == GHCLI_OK,
            "a request in progress can be canceled");
      }
    },
    /* on_trailers */
    [](void * user, const GHTTP_Headers *) {
      Require(Of(user)->heads == 1, "trailers follow a head");
    },
    /* on_room */ [](void * user) { Send(Of(user)); },
    /* on_end */
    [](void * user, const GHCLI_EngineEnd * end) {
      Request * r = Of(user);
      r->ends++;
      Require((end->result == GHCLI_OK) == (end->cause == GHCLI_ENGINE_CAUSE_NONE),
          "an error has a cause");
      Require(end->result != GHCLI_OK ||
              (r->heads == 1 && (!r->counted || r->content == r->declared)),
          "a whole response is whole");
    }};

/** Begin the next request, if the connection takes one. */
void Begin(World & w, unsigned kind) {
  if (ghcli_engine_room(w.e) == 0) {
    return;
  }
  Require(ghcli_engine_closing(w.e) == GHCLI_ENGINE_OPEN,
      "a connection that ended carries no more");
  if (w.requests.size() >= 8) {
    return;
  }
  w.requests.push_back(std::make_unique<Request>());
  Request * r = w.requests.back().get();
  r->world = &w;
  GHCLI_EngineRequest q = {};
  q.method = "GET";
  q.scheme = "http";
  q.authority = "a";
  q.authority_len = 1;
  q.target = "/";
  q.target_len = 1;
  if ((kind & 3) == 1) {
    q.method = "HEAD";
    r->head = true;
  } else if ((kind & 3) >= 2) {
    q.method = "POST";
    r->sending = true;
    q.content = (kind & 3) == 2 ? GHCLI_ENGINE_CONTENT_LENGTH
                                : GHCLI_ENGINE_CONTENT_STREAMED;
    q.content_length = 3000;
    q.expect_continue = (kind & 4) != 0;
  }
  q.method_len = std::strlen(q.method);
  r->begun =
      ghcli_engine_begin(w.e, w.now, &r->stream, &kHandler, r, &q) == GHCLI_OK;
  if (r->begun) {
    Send(r);
  }
}

void Flush(World & w) {
  size_t n = 0;
  for (ghcli_engine_output(w.e, &n); n > 0; ghcli_engine_output(w.e, &n)) {
    Require(n <= GHCLI_H1_OUTPUT_MAX + 1024, "output is bounded");
    Require(ghcli_engine_output_consume(w.e, w.now, n) == GHCLI_OK,
        "output can be sent");
  }
}

/** The application reads all there is. */
void Read(World & w) {
  for (const auto & r : w.requests) {
    if (r->begun && r->ends == 0 && r->stream.unread > 0) {
      Require(ghcli_engine_consume(&r->stream, w.now,
                  static_cast<size_t>(r->stream.unread)) == GHCLI_OK,
          "what was reported can be given back");
    }
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  if (size < 2) {
    return 0;
  }
  const unsigned kind = data[0];
  const size_t cut = data[1] == 0 ? size : data[1];
  data += 2;
  size -= 2;
  World w;
  w.cancels = (kind & 8) != 0;
  GHCLI_Limits limits;
  GHCLI_Timeouts timeouts;
  ghcli_limits_default(&limits);
  ghcli_timeouts_default(&timeouts);
  limits.max_stream_buffered_bytes = kWindow;
  if (ghcli_engine_create(ghcli_engine_h1_ops(), nullptr, &limits, &timeouts,
          nullptr, 0, &w.e) != GHCLI_OK) {
    return 0; // an allocation was refused
  }
  Begin(w, kind);
  size_t at = 0;
  while (at < size && ghcli_engine_closing(w.e) == GHCLI_ENGINE_OPEN) {
    Flush(w);
    const size_t n = size - at < cut ? size - at : cut;
    // A copy of its own size, so that a sanitizer sees a read past it.
    const std::vector<uint8_t> piece(data + at, data + at + n);
    w.piece = piece.data();
    w.piece_len = n;
    w.piece_at = at;
    w.now++;
    size_t taken = 0;
    Require(ghcli_engine_feed(w.e, w.now, piece.data(), n, &taken) == GHCLI_OK &&
            taken <= n,
        "whatever arrives can be fed");
    at += taken;
    Require(taken == n || !ghcli_engine_wants_read(w.e),
        "what is not taken waits for the application");
    Read(w);
    Begin(w, kind >> 4);
  }
  Flush(w);
  if ((kind & 128) != 0) {
    Require(ghcli_engine_eof(w.e, w.now, (kind & 64) != 0) == GHCLI_OK,
        "the end can be told");
  } else {
    // The server says nothing more: time ends what waits for it.
    for (int i = 0; i < 8 && w.e->stream_count > 0; i++) {
      const uint64_t next = ghcli_engine_next_deadline(w.e);
      Require(next != GHCLI_NO_DEADLINE, "a wait has a deadline");
      w.now = next > w.now ? next : w.now;
      Require(ghcli_engine_tick(w.e, w.now) == GHCLI_OK, "the time can be told");
      Flush(w);
    }
  }
  for (const auto & r : w.requests) {
    Require(r->ends == (r->begun ? 1 : 0), "one end for each request");
  }
  Require(w.e->internal_errors == 0, "the reports are in order");
  ghcli_engine_destroy(w.e);
  return 0;
}

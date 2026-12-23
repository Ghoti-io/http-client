/**
 * @file
 *
 * A request in progress in a test, what was reported of it, and requests to begin.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHCLI_TESTS_TOLD_H
#define GHCLI_TESTS_TOLD_H

#include "../src/engine/engine.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>

namespace told {

inline void Run(const std::function<void()> & what) {
  if (what) {
    // A copy: what runs may set another.
    const std::function<void()> now = what;
    now();
  }
}

/** A request in progress and what was reported of it. The stream is memory of its
 *  own, freed at the end, so that a use after it is one a sanitizer sees. */
struct Told {
  GHCLI_EngineStream * stream = nullptr;
  std::string log;
  std::string content; ///< All of it, however it was cut.
  GHCLI_EngineEnd end = {};
  int ends = 0;
  int stopped = 0; ///< The head said that no more content is wanted.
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

inline const GHCLI_EngineHandler kHandler = {
    [](void * user, const GHCLI_EngineHead * head) {
      static_cast<Told *>(user)->log +=
          "interim:" + std::to_string(head->status) + " ";
    },
    [](void * user, const GHCLI_EngineHead * head) {
      Told * t = static_cast<Told *>(user);
      t->log += "head:" + std::to_string(head->status) + " ";
      t->stopped = head->content_stopped;
      Run(t->on_head);
    },
    [](void * user, const uint8_t * data, size_t len) {
      Told * t = static_cast<Told *>(user);
      t->log +=
          "content:" + std::string(reinterpret_cast<const char *>(data), len) + " ";
      t->content.append(reinterpret_cast<const char *>(data), len);
      Run(t->on_content);
    },
    [](void * user, const GHTTP_Headers * trailers) {
      Told * t = static_cast<Told *>(user);
      t->log += "trailers";
      GHTTP_Field f;
      for (size_t i = 0;
          trailers != nullptr && ghttp_headers_at(trailers, i, &f) == GHTTP_OK;
          i++) {
        t->log += ":" + std::string(f.name, f.name_len) + "=" +
            std::string(f.value, f.value_len);
      }
      t->log += " ";
    },
    [](void * user) {
      Told * t = static_cast<Told *>(user);
      t->log += "room ";
      Run(t->on_room);
    },
    [](void * user, const GHCLI_EngineEnd * end) {
      Told * t = static_cast<Told *>(user);
      t->log += "end ";
      t->end = *end;
      t->ends++;
      delete t->stream;
      t->stream = nullptr;
      Run(t->on_end);
    }};

inline GHCLI_EngineRequest Get() {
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

/** Ask for a WebSocket, in HTTP/2 when @p two. */
inline GHCLI_EngineRequest Upgrade(bool two = false) {
  GHCLI_EngineRequest q = Get();
  q.upgrade = "websocket";
  if (two) {
    q.method = "CONNECT";
    q.method_len = 7;
  }
  return q;
}

inline GHCLI_EngineRequest Post(GHCLI_EngineContent content, uint64_t length = 0) {
  GHCLI_EngineRequest q = Get();
  q.method = "POST";
  q.method_len = 4;
  q.content = content;
  q.content_length = length;
  return q;
}

} // namespace told

#endif // GHCLI_TESTS_TOLD_H

/**
 * @file
 *
 * Fuzz the HTTP/2 engine: requests to a server that sends any frames.
 *
 * The first octet picks the requests, the second how the frames are cut, and each octet
 * after that is something that the server does, with what follows it as its arguments: a
 * response, content, a setting, credit, a reset, a GOAWAY, a PING, a frame with anything
 * in it, or nothing for a while. Content is made of the number of its stream. What has to
 * hold:
 *
 * - every request that was begun gets one end, and nothing after it;
 * - all the content of a request is of one stream, and no stream's goes to two;
 * - a request that ends well has all of its stream's content;
 * - no request that was answered is said not to have been acted on;
 * - no more is unread than may be, and output is bounded;
 * - while the server is waited for, there is a deadline, and passing the deadlines ends
 *   every request;
 * - a connection that ended carries no other request.
 *
 * A failed check aborts, which libFuzzer reports as a crash with the input.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include "../../src/engine/h2.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace {

constexpr uint64_t kWindow = 100;
/** What a server may use until it has acknowledged that (RFC 9113 section 6.9.2). */
constexpr uint64_t kFirstWindow = 65535;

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
  bool sending = false;
  bool answered = false;
  int octet = -1; ///< The stream its content is of.
  uint64_t content = 0;
  int heads = 0;
  int ends = 0;
};

struct World {
  GHCLI_Engine * e = nullptr;
  uint64_t now = 0;
  bool cancels = false;
  bool reads = true;
  uint64_t window = kFirstWindow;
  std::map<int, Request *> owners;  ///< Of each stream's content.
  std::map<int, uint64_t> sent;     ///< How much each stream had,
  std::map<int, uint64_t> whole;    ///< and how much when it was said to end.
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
      Require(taken == 0 || taken == sizeof octets, "content is taken whole");
      r->sending = taken == 0;
    }
  }
}

const GHCLI_EngineHandler kHandler = {
    /* on_interim */
    [](void * user, const GHCLI_EngineHead * h) {
      Request * r = Of(user);
      Require(r->heads == 0 && h->status < 200, "an interim head is early");
      r->answered = true;
    },
    /* on_head */
    [](void * user, const GHCLI_EngineHead * h) {
      Request * r = Of(user);
      Require(++r->heads == 1 && h->status >= 200 && h->major == 2, "one final head");
      r->answered = true;
      if (h->content_stopped) {
        r->sending = false;
      }
    },
    /* on_content */
    [](void * user, const uint8_t * data, size_t len) {
      Request * r = Of(user);
      World * w = r->world;
      Require(r->heads == 1 && len > 0, "content follows a head");
      for (size_t i = 0; i < len; i++) {
        Require(r->octet == -1 || r->octet == data[i], "content is of one stream");
        r->octet = data[i];
      }
      Request *& owner = w->owners[r->octet];
      Require(owner == nullptr || owner == r, "a stream is of one request");
      owner = r;
      r->content += len;
      Require(r->content <= w->sent[r->octet], "no octet is given twice");
      Require(r->stream.unread <= w->window, "unread content is bounded");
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
      Require((end->result == GHCLI_OK) == (end->cause == GHCLI_CAUSE_NONE),
          "an error has a cause");
      Require(end->result != GHCLI_OK || r->heads == 1, "a whole response has a head");
      Require(end->result != GHCLI_OK || r->octet == -1 ||
              r->content == r->world->whole[r->octet],
          "a whole response is whole");
      Require(!r->answered || end->processed == GHCLI_PROCESSED_YES ||
              end->cause == GHCLI_CAUSE_CANCELED,
          "what was answered was acted on");
    }};

/** Begin the next request, if the connection takes one. */
void Begin(World & w, unsigned kind) {
  if (ghcli_engine_room(w.e) == 0) {
    return;
  }
  Require(ghcli_engine_closing(w.e) == GHCLI_ENGINE_OPEN,
      "a connection that ended carries no more");
  if (w.requests.size() >= 12) {
    return;
  }
  w.requests.push_back(std::make_unique<Request>());
  Request * r = w.requests.back().get();
  r->world = &w;
  GHCLI_EngineRequest q = {};
  q.method = "GET";
  q.scheme = "https";
  q.authority = "a";
  q.authority_len = 1;
  q.target = "/";
  q.target_len = 1;
  if ((kind & 1) != 0) {
    q.method = "POST";
    r->sending = true;
    q.content = (kind & 2) != 0 ? GHCLI_ENGINE_CONTENT_LENGTH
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
    Require(n <= 8 * GHCLI_H2_OUTPUT_MAX, "output is bounded");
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

/** The input, octet by octet. */
struct Input {
  const uint8_t * p;
  size_t left;
  uint8_t next() {
    if (left == 0) {
      return 0;
    }
    left--;
    return *p++;
  }
};

std::string Frame(unsigned type, unsigned flags, uint32_t id, const std::string & payload) {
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

std::string Word(uint32_t v) {
  std::string s;
  for (int shift = 24; shift >= 0; shift -= 8) {
    s += static_cast<char>((v >> shift) & 0xff);
  }
  return s;
}

enum { DATA, HEADERS, PRIORITY, RST, SETTINGS, PUSH, PING, GOAWAY, WINDOW, CONTINUATION };

/** What the server does next. The top bits of the first octet pick a stream. */
std::string Act(World & w, Input & in) {
  // Header blocks: statuses, a length, trailers, and what no response may be.
  static const std::string blocks[] = {std::string("\x88", 1), std::string("\x89", 1),
      std::string("\x8b", 1), std::string("\x8d", 1), std::string("\x08\x03" "103", 5),
      std::string("\x08\x03" "100", 5), std::string("\x88\x0f\x0d\x02" "40", 6),
      std::string("\x00\x01" "a\x01" "b", 5), std::string("\x82", 1), std::string("\xff", 1),
      std::string("\x88\x40\x01" "a\x01" "b", 6), std::string()};
  const uint8_t op = in.next();
  const uint32_t id = 1 + 2 * static_cast<uint32_t>(op >> 4);
  const int mark = static_cast<int>(id);
  switch (op & 15) {
  case 0:
  case 1:
  case 2: {
    const uint8_t which = in.next();
    if ((which & 128) != 0) {
      w.whole.emplace(mark, w.sent[mark]);
    }
    return Frame(HEADERS, 4u | ((which & 128) != 0 ? 1u : 0u), id, blocks[(which & 127) % 12]);
  }
  case 3:
  case 4:
  case 5: {
    const uint8_t len = in.next();
    const uint8_t how = in.next();
    w.sent[mark] += len;
    if ((how & 1) != 0) {
      w.whole.emplace(mark, w.sent[mark]);
    }
    const std::string text(len, static_cast<char>(id));
    return (how & 2) == 0 ? Frame(DATA, how & 1u, id, text)
                          : Frame(DATA, 8u | (how & 1u), id,
                                std::string(1, static_cast<char>(how >> 4)) + text +
                                    std::string(how >> 4, '\0'));
  }
  case 6: {
    const uint8_t name = in.next();
    return Frame(SETTINGS, 0, 0,
        std::string(1, '\0') + static_cast<char>(name % 10) + Word(in.next() * 9u));
  }
  case 7: {
    const uint32_t by = in.next() * 40u;
    return Frame(WINDOW, 0, (by & 8) != 0 ? id : 0, Word(by));
  }
  case 8:
    return Frame(RST, 0, id, Word(in.next() % 15u));
  case 9:
    return Frame(GOAWAY, 0, 0, Word(id) + Word(in.next() % 15u));
  case 10:
    return Frame(PING, in.next() & 1u, 0, std::string(8, '\0'));
  case 11: {
    // Anything, but for content, which would not be of its stream's octets, and for an
    // end of a stream that this harness would not know of.
    const unsigned type = 1u + in.next() % 12u;
    const unsigned flags = in.next() & 0xfeu;
    std::string payload(in.next() % 32u, '\0');
    for (char & c : payload) {
      c = static_cast<char>(in.next());
    }
    return Frame(type, flags, (flags & 2) != 0 ? 0 : id, payload);
  }
  case 12:
    w.reads = !w.reads;
    return "";
  case 13:
    Begin(w, in.next());
    return "";
  case 14:
    w.now += 1000u * in.next();
    Require(ghcli_engine_tick(w.e, w.now) == GHCLI_OK, "the time can be told");
    return "";
  default:
    for (const auto & r : w.requests) {
      if (r->begun && r->ends == 0 && (in.next() & 1) != 0) {
        Require(ghcli_engine_cancel(&r->stream, w.now) == GHCLI_OK,
            "a request in progress can be canceled");
      }
    }
    return "";
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  if (size < 2) {
    return 0;
  }
  const unsigned kind = data[0];
  const size_t cut = data[1] == 0 ? SIZE_MAX : data[1];
  Input in{data + 2, size - 2};
  World w;
  w.cancels = (kind & 8) != 0;
  GHCLI_Limits limits;
  GHCLI_Timeouts timeouts;
  ghcli_limits_default(&limits);
  ghcli_timeouts_default(&timeouts);
  limits.max_stream_buffered_bytes = kWindow;
  if (ghcli_engine_create(ghcli_engine_h2_ops(), nullptr, &limits, &timeouts,
          nullptr, 0, &w.e) != GHCLI_OK) {
    return 0; // an allocation was refused
  }
  Begin(w, kind);
  Begin(w, kind >> 4);
  std::string wire;
  if ((kind & 128) == 0) {
    wire = Frame(SETTINGS, 0, 0, "") + Frame(SETTINGS, 1, 0, "");
    w.window = kWindow;
  }
  while (ghcli_engine_closing(w.e) == GHCLI_ENGINE_OPEN && (in.left > 0 || !wire.empty())) {
    w.now++;
    wire += Act(w, in);
    while (!wire.empty() && ghcli_engine_closing(w.e) == GHCLI_ENGINE_OPEN) {
      const size_t n = wire.size() < cut ? wire.size() : cut;
      // A copy of its own size, so that a sanitizer sees a read past it.
      const uint8_t * at = reinterpret_cast<const uint8_t *>(wire.data());
      const std::vector<uint8_t> piece(at, at + n);
      size_t taken = 0;
      Require(ghcli_engine_feed(w.e, w.now, piece.data(), n, &taken) == GHCLI_OK &&
              taken == n,
          "whatever arrives can be fed");
      wire.erase(0, n);
      Flush(w);
    }
    wire.clear();
    if (w.reads) {
      Read(w);
    }
  }
  Flush(w);
  if ((kind & 64) != 0) {
    Require(ghcli_engine_eof(w.e, w.now, (kind & 32) != 0) == GHCLI_OK,
        "the end can be told");
  } else {
    // The server says nothing more: time ends what waits for it.
    for (int i = 0; i < 64 && w.e->stream_count > 0; i++) {
      Read(w);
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

/**
 * @file
 *
 * WebSockets for the tests: what one was told, and a server that opens them in HTTP/1.1 and
 * HTTP/2 and whose frames a test writes octet by octet.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHCLI_TESTS_WS_SIDE_H
#define GHCLI_TESTS_WS_SIDE_H

#include <ghoti.io/http/h2conn.h>
#include <ghoti.io/http/request.h>
#include <ghoti.io/http/response.h>
#include <ghoti.io/http/ws_handshake.h>

#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "client_world.h"
#include "site.h"

namespace page {

// One frame as a client sent it.
struct Frame {
  int first = 0; // FIN, the reserved bits and the opcode
  bool masked = false;
  std::string key, payload;
  int op() const {
    return first & 15;
  }
  int code() const {
    return payload.size() < 2 ? 1005
        : static_cast<uint8_t>(payload[0]) * 256 + static_cast<uint8_t>(payload[1]);
  }
};

// Take one whole frame off the front, if there is one.
inline bool take_frame(std::string & in, Frame & f) {
  const auto at = [&](size_t i) { return static_cast<uint8_t>(in[i]); };
  if (in.size() < 2) {
    return false;
  }
  uint64_t len = at(1) & 127;
  size_t n = 2;
  const size_t more = len == 126 ? 2 : len == 127 ? 8 : 0;
  if (in.size() < n + more) {
    return false;
  }
  if (more) {
    len = 0;
    for (size_t i = 0; i < more; i++) {
      len = len * 256 + at(n + i);
    }
    n += more;
  }
  f.masked = at(1) & 128;
  const size_t key = f.masked ? 4 : 0;
  if (in.size() < n + key + len) {
    return false;
  }
  f.first = at(0);
  f.key = in.substr(n, key);
  f.payload = in.substr(n + key, len);
  for (size_t i = 0; key && i < len; i++) {
    f.payload[i] = static_cast<char>(f.payload[i] ^ f.key[i % 4]);
  }
  in.erase(0, n + key + len);
  return true;
}

// A server's frame.
inline std::string frame(int first, const std::string & payload) {
  std::string s(1, static_cast<char>(first));
  if (payload.size() < 126) {
    s += static_cast<char>(payload.size());
  } else if (payload.size() < 65536) {
    s += static_cast<char>(126);
    s += static_cast<char>(payload.size() >> 8);
    s += static_cast<char>(payload.size());
  } else {
    s += static_cast<char>(127);
    for (int i = 56; i >= 0; i -= 8) {
      s += static_cast<char>(static_cast<uint64_t>(payload.size()) >> i);
    }
  }
  return s + payload;
}
inline std::string text(const std::string & s) {
  return frame(0x81, s);
}
inline std::string closing(int code, const std::string & why = "") {
  return frame(
      0x88, std::string{static_cast<char>(code >> 8), static_cast<char>(code)} + why);
}

// The accept value for what was asked.
inline std::string accept_of(const Asked & a) {
  const size_t at = a.head.find("Sec-WebSocket-Key: ");
  if (at == std::string::npos) {
    return "none";
  }
  char accept[GHTTP_WS_ACCEPT_LEN + 1];
  EXPECT_EQ(ghttp_ws_accept_key(a.head.data() + at + 19, 24, accept), GHTTP_OK);
  return accept;
}
inline std::string switched(const Asked & a, const std::string & more = "") {
  return "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
         "Connection: Upgrade\r\nSec-WebSocket-Accept: " +
      accept_of(a) + "\r\n" + more + "\r\n";
}

struct WsSite;

// One WebSocket at the server.
struct Line {
  WsSite * site = nullptr;
  Peer * peer = nullptr;
  GHTTP_H2Conn * h2 = nullptr; // NULL in HTTP/1.1
  uint32_t id = 0;
  std::string in;
  std::vector<Frame> frames;
  bool eof = false; // the client ended its side
  bool reset = false;
  void write(const std::string & s, bool end = false);
  // Every message of data, put together.
  std::string said() const {
    std::string s;
    for (const Frame & f : frames) {
      s += f.op() < 8 ? f.payload : "";
    }
    return s;
  }
  // Its length alone, which is cheap to wait for.
  size_t said_size() const {
    size_t n = 0;
    for (const Frame & f : frames) {
      n += f.op() < 8 ? f.payload.size() : 0;
    }
    return n;
  }
  int count(int op) const {
    int n = 0;
    for (const Frame & f : frames) {
      n += f.op() == op;
    }
    return n;
  }
};

/** Opens what is asked for, says each message again, and answers a Close with its own. */
struct WsSite {
  std::vector<Asked> asked; // in HTTP/1.1
  std::function<std::string(const Asked &)> answer = [](const Asked & a) {
    return switched(a);
  };
  int status = 200; // in HTTP/2
  std::vector<std::string> fields; // of the last asked for in HTTP/2, name=value
  std::function<void(Line &, const Frame &)> on_frame = [](Line & l, const Frame & f) {
    if (f.op() == 8) {
      l.write(frame(0x88, f.payload), true);
    } else if (f.op() < 8) {
      l.write(frame(f.first, f.payload));
    }
  };
  std::vector<std::unique_ptr<Line>> lines;
  std::map<Peer *, std::pair<GHTTP_H2Conn *, size_t>> twos;
  GHTTP_H2Limits limits;
  Server server;

  explicit WsSite(Loop & loop, TlsSide * tls = nullptr) :
      server(loop, [this](Peer & p) { read(p); }, "127.0.0.1",
          tls ? tls->endpoint : nullptr) {
    ghttp_h2_limits_default(&limits);
    limits.enable_connect_protocol = 1;
    server.on_over = [this](Peer & p) {
      for (auto & l : lines) {
        l->eof = l->eof || l->peer == &p;
      }
    };
  }
  ~WsSite() {
    for (auto & t : twos) {
      ghttp_h2_conn_destroy(t.second.first);
    }
  }
  std::string url(const std::string & path = "/", const std::string & host = "127.0.0.1") {
    return (server.secure ? "wss://" : "ws://") + host + ":" +
        std::to_string(server.port) + path;
  }
  Line & add(Peer & p, GHTTP_H2Conn * h2, uint32_t id) {
    lines.push_back(std::make_unique<Line>());
    Line & l = *lines.back();
    l.site = this;
    l.peer = &p;
    l.h2 = h2;
    l.id = id;
    return l;
  }
  Line * find(const Peer & p, uint32_t id) {
    for (auto & l : lines) {
      if (l->peer == &p && l->id == id) {
        return l.get();
      }
    }
    return nullptr;
  }
  void take(Line & l, const std::string & octets) {
    l.in += octets;
    Frame f;
    while (take_frame(l.in, f)) {
      l.frames.push_back(f);
      on_frame(l, f);
    }
  }
  void read(Peer & p) {
    if (p.seen.compare(0, 3, "PRI") == 0) {
      read_two(p);
      return;
    }
    Line * l = find(p, 0);
    while (l == nullptr) {
      const size_t end = p.seen.find("\r\n\r\n", static_cast<size_t>(p.stage));
      if (end == std::string::npos) {
        return;
      }
      Asked a;
      a.head = p.seen.substr(static_cast<size_t>(p.stage),
          end + 2 - static_cast<size_t>(p.stage));
      a.line = a.head.substr(0, a.head.find("\r\n"));
      p.stage = static_cast<int>(end + 4);
      asked.push_back(a);
      const std::string said = answer(a);
      if (said.compare(0, 12, "HTTP/1.1 101") == 0) {
        l = &add(p, nullptr, 0);
      }
      p.write(said);
    }
    const std::string rest = p.seen.substr(static_cast<size_t>(p.stage));
    p.stage = static_cast<int>(p.seen.size());
    take(*l, rest);
  }
  void flush(Peer & p) {
    GHTTP_H2Conn * c = twos[&p].first;
    size_t n = 0;
    const uint8_t * out = ghttp_h2_conn_output(c, &n);
    const std::string all(reinterpret_cast<const char *>(out), n);
    ghttp_h2_conn_output_consume(c, n);
    if (n > 0) {
      p.write(all);
    }
  }
  void agree(Peer & p, GHTTP_H2Conn * c, const GHTTP_H2Event & ev) {
    const GHTTP_Request * q = ghttp_h2_conn_request(c);
    fields.clear();
    const GHTTP_Headers * all = ghttp_request_headers_const(q);
    for (size_t i = 0; i < ghttp_headers_count(all); i++) {
      GHTTP_Field f;
      ASSERT_EQ(ghttp_headers_at(all, i, &f), GHTTP_OK);
      fields.push_back(std::string(f.name) + "=" + f.value);
    }
    GHTTP_Response * r = nullptr;
    ASSERT_EQ(ghttp_response_create(nullptr, &r), GHTTP_OK);
    ASSERT_EQ(ghttp_response_set_status(r, status, nullptr), GHTTP_OK);
    const bool opens = ev.protocol != nullptr && status == 200;
    EXPECT_EQ(ghttp_h2_conn_send_response(c, ev.stream_id, r, !opens), GHTTP_OK);
    ghttp_response_destroy(r);
    if (opens) {
      EXPECT_STREQ(ev.protocol, "websocket");
      (void)add(p, c, ev.stream_id);
    }
  }
  void read_two(Peer & p) {
    auto & two = twos[&p];
    if (two.first == nullptr) {
      ASSERT_EQ(ghttp_h2_conn_create(nullptr, GHTTP_H2_SERVER, &limits, &two.first),
          GHTTP_OK);
    }
    for (;;) {
      size_t used = 0;
      GHTTP_H2Event ev;
      ASSERT_EQ(ghttp_h2_conn_feed(two.first, p.seen.data() + two.second,
                    p.seen.size() - two.second, &used, &ev),
          GHTTP_OK);
      two.second += used;
      if (ev.type == GHTTP_H2_EVENT_NEED_MORE) {
        break;
      }
      if (ev.type == GHTTP_H2_EVENT_HEADERS) {
        agree(p, two.first, ev);
      }
      Line * l = find(p, ev.stream_id);
      if (l != nullptr && ev.type == GHTTP_H2_EVENT_DATA) {
        const std::string data(reinterpret_cast<const char *>(ev.data), ev.data_len);
        l->eof = l->eof || ev.end_stream;
        take(*l, data);
      }
      if (l != nullptr && ev.type == GHTTP_H2_EVENT_STREAM_RESET) {
        l->reset = true;
      }
    }
    flush(p);
  }
};

inline void Line::write(const std::string & s, bool end) {
  if (h2 == nullptr) {
    peer->write(s);
    if (end) {
      peer->close();
    }
    return;
  }
  size_t taken = 0;
  EXPECT_EQ(ghttp_h2_conn_send_data(h2, id, s.data(), s.size(), end, &taken), GHTTP_OK);
  EXPECT_EQ(taken, s.size());
  site->flush(*peer);
}

struct WsUrl {
  GHCLI_Url * u = nullptr;
  explicit WsUrl(const std::string & s) {
    EXPECT_EQ(ghcli_ws_url_parse(s.data(), s.size(), nullptr, &u), GHCLI_OK) << s;
  }
  ~WsUrl() {
    ghcli_url_free(u);
  }
};

// What a WebSocket was told.
struct Chat {
  GHCLI_WebSocket * ws = nullptr;
  int opens = 0, rooms = 0, ends = 0;
  std::string subprotocol;
  int compressed = 0;
  std::vector<std::string> got; // a part of a message ends with a "+"
  GHCLI_WsEnd end{};
  std::string reason, content;
  int attempts = 0;
  std::function<void()> on_open, on_message, on_room, on_end;

  ~Chat() {
    release();
  }
  void release() {
    ghcli_ws_release(ws);
    ws = nullptr;
  }
  GHCLI_WsOptions options(const WsUrl & u) {
    GHCLI_WsOptions o;
    ghcli_ws_options_default(&o);
    o.url = u.u;
    o.user = this;
    o.handler.on_open = [](void * t, GHCLI_WebSocket *, const GHCLI_WsOpened * w) {
      Chat * me = static_cast<Chat *>(t);
      me->opens++;
      me->subprotocol = w->subprotocol;
      me->compressed = w->compressed;
      Run(me->on_open);
    };
    o.handler.on_message = [](void * t, GHCLI_WebSocket *, const GHCLI_WsMessage * m) {
      Chat * me = static_cast<Chat *>(t);
      me->got.push_back((m->binary ? "b:" : "") +
          std::string(reinterpret_cast<const char *>(m->data), m->len) +
          (m->more ? "+" : ""));
      Run(me->on_message);
    };
    o.handler.on_room = [](void * t, GHCLI_WebSocket *) {
      Chat * me = static_cast<Chat *>(t);
      me->rooms++;
      Run(me->on_room);
    };
    o.handler.on_end = [](void * t, GHCLI_WebSocket *, const GHCLI_WsEnd * e) {
      Chat * me = static_cast<Chat *>(t);
      me->ends++;
      me->end = *e;
      me->attempts = static_cast<int>(e->request->attempts);
      me->reason.assign(reinterpret_cast<const char *>(e->reason), e->reason_len);
      me->content.assign(reinterpret_cast<const char *>(e->content), e->content_len);
      Run(me->on_end);
    };
    return o;
  }
  static void Run(const std::function<void()> & what) {
    if (what) {
      const std::function<void()> f = what;
      f();
    }
  }
  void open(Client & c, const GHCLI_WsOptions & o) {
    ASSERT_EQ(ghcli_ws_open(c.c, c.loop.gcu, &o, &ws), GHCLI_OK);
    EXPECT_EQ(ends, 0) << "told from inside the start";
  }
  GHCLI_Result send(const std::string & s, bool end = true, int binary = 0) {
    size_t taken = 0;
    const GHCLI_Result r = ghcli_ws_send(ws, binary, s.data(), s.size(), end, &taken);
    EXPECT_EQ(taken, r == GHCLI_OK ? s.size() : 0);
    return r;
  }
  GHCLI_Result close(int code = 1000, const std::string & why = "") {
    return ghcli_ws_close(ws, static_cast<uint16_t>(code), why.data(), why.size());
  }
  bool is_open(Loop & l) {
    return l.until([this] { return opens + ends > 0; }) && opens == 1;
  }
  bool finish(Loop & l) {
    return l.until([this] { return ends > 0; });
  }
  // How it ended, in a line.
  std::string sum() const {
    EXPECT_EQ(end.result == GHCLI_OK, end.cause == GHCLI_CAUSE_NONE);
    return std::string(ghcli_cause_string(end.cause)) + " " + std::to_string(end.code) + " " +
        (end.setting ? end.setting : "-");
  }
};

} // namespace page

#endif // GHCLI_TESTS_WS_SIDE_H

/**
 * @file
 *
 * A proxy for the tests, which goes on to where it is told, and what it was asked.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHCLI_TESTS_PROXY_SIDE_H
#define GHCLI_TESTS_PROXY_SIDE_H

#include <ghoti.io/net/dial.h>

#include <deque>
#include <functional>
#include <map>
#include <string>
#include <vector>

#include "site.h"

namespace page {

inline const char OPENED[] = "HTTP/1.1 200 Go\r\n\r\n";

/** The value of a field, or nothing. */
inline std::string value(const Asked & a, const std::string & name) {
  const size_t at = a.head.find("\r\n" + name + ": ");
  if (at == std::string::npos) {
    return "";
  }
  const size_t from = at + name.size() + 4;
  return a.head.substr(from, a.head.find("\r\n", from) - from);
}

/** A chain of one proxy or more. */
struct Chain {
  GHCLI_ProxyChain * c = nullptr;
  explicit Chain(const std::vector<GHCLI_Proxy> & proxies) {
    EXPECT_EQ(ghcli_proxy_chain_create(nullptr, proxies.data(), proxies.size(), &c), GHCLI_OK);
  }
  explicit Chain(const std::string & url) {
    EXPECT_EQ(ghcli_proxy_chain_parse(url.data(), url.size(), nullptr, &c), GHCLI_OK) << url;
  }
  Chain(const Chain &) = delete;
  ~Chain() {
    ghcli_proxy_chain_release(c);
  }
};

struct Proxy {
  // The connection onward.
  struct Far {
    Peer * ours = nullptr;
    GNIO_Conn * conn = nullptr;
    std::string pending;
    bool finish = false;
    bool over = false;
    void flush() {
      while (conn && !pending.empty()) {
        size_t n = gnio_conn_output_room(conn);
        if (n == 0) {
          return;
        }
        n = n < pending.size() ? n : pending.size();
        const std::string part = pending.substr(0, n);
        if (gnio_conn_write(conn, reinterpret_cast<const uint8_t *>(part.data()), n) != GNIO_OK) {
          return;
        }
        pending.erase(0, n);
      }
      if (conn && finish) {
        finish = false;
        (void)gnio_conn_close_staged(conn, 1000, 1 << 20);
      }
    }
  };
  struct State {
    std::string in; // not yet understood
    int step = 0;   // of SOCKS5
    Far * onward = nullptr;
  };

  Loop & loop;
  bool socks;
  std::string user, password;     // of SOCKS5, asked for when there is one
  int reply = 0;                  // what SOCKS5 refuses with
  std::map<std::string, uint16_t> places; // the port on this machine for a host
  /** What an HTTP one says; nothing to do what it is asked. */
  std::function<std::string(const Asked &)> says;
  /** What it says for the server, whose requests it is to pass on. */
  std::function<std::string(const Asked &)> passes;
  std::string opened = OPENED; // before the first octet from there
  std::vector<Asked> asked;    // of an HTTP one
  std::vector<std::string> to; // each place that was gone on to
  std::deque<Far> fars;
  std::map<Peer *, State> states;
  GNIO_Dialer * dialer = nullptr;
  Server server;

  explicit Proxy(Loop & l, bool is_socks = false, TlsSide * tls = nullptr) :
      loop(l), socks(is_socks),
      server(l, [this](Peer & p) { read(p); }, "127.0.0.1", tls ? tls->endpoint : nullptr) {
    GNIO_DialerConfig c;
    gnio_dialer_config_default(&c);
    EXPECT_EQ(gnio_dialer_create(&c, &dialer), GNIO_OK);
    server.on_over = [this](Peer & p) {
      Far * onward = states[&p].onward;
      if (onward) {
        onward->finish = true;
        onward->flush();
      }
    };
  }
  ~Proxy() {
    for (Far & f : fars) {
      if (f.conn) {
        (void)gnio_conn_close(f.conn, GNIO_END_LOCAL);
      }
    }
    EXPECT_TRUE(loop.until([this] { return !gnio_dialer_outstanding(dialer); }));
    EXPECT_EQ(gnio_dialer_destroy(dialer, nullptr), GNIO_OK);
  }

  std::string url() const {
    return (socks ? "socks5://" : server.secure ? "https://" : "http://") +
        std::string("127.0.0.1:") + std::to_string(server.port);
  }
  /** It as one of a chain, which has other names than those of a URL. */
  GHCLI_Proxy as(const char * host = "127.0.0.1") const {
    GHCLI_Proxy p{};
    p.kind = socks ? GHCLI_PROXY_SOCKS5 : server.secure ? GHCLI_PROXY_HTTPS : GHCLI_PROXY_HTTP;
    p.host = host;
    p.port = server.port;
    return p;
  }
  std::string lines() const {
    std::string s;
    for (const Asked & a : asked) {
      s += (s.empty() ? "" : ", ") + a.line.substr(0, a.line.rfind(' '));
    }
    return s;
  }
  std::string gone() const {
    std::string s;
    for (const std::string & t : to) {
      s += (s.empty() ? "" : ", ") + t;
    }
    return s;
  }
  // Every octet that came after the tunnels were opened.
  std::string carried;

  void read(Peer & p) {
    State & s = states[&p];
    s.in += p.seen.substr(static_cast<size_t>(p.stage));
    p.stage = static_cast<int>(p.seen.size());
    if (s.onward) {
      carry(s);
    } else if (socks) {
      while (step(p, s)) {
      }
    } else {
      requests(p, s);
    }
  }
  void carry(State & s) {
    carried += s.in;
    s.onward->pending += s.in;
    s.in.clear();
    s.onward->flush();
  }
  void requests(Peer & p, State & s) {
    for (;;) {
      const size_t end = s.in.find("\r\n\r\n");
      if (end == std::string::npos) {
        return;
      }
      Asked a;
      a.head = s.in.substr(0, end + 2);
      a.line = a.head.substr(0, a.head.find("\r\n"));
      const std::string length = value(a, "Content-Length");
      const size_t n = length.empty() ? 0 : std::stoul(length);
      if (s.in.size() - end - 4 < n) {
        return;
      }
      a.body = s.in.substr(end + 4, n);
      s.in.erase(0, end + 4 + n);
      asked.push_back(a);
      const std::string said = says ? says(a) : "";
      const bool tunnel = a.line.compare(0, 8, "CONNECT ") == 0;
      if (!said.empty() || !tunnel) {
        p.write(!said.empty() ? said : passes ? passes(a) : HELLO);
        if (said.find("Connection: close") != std::string::npos) {
          p.close();
          return;
        }
        continue;
      }
      const std::string place = a.line.substr(8, a.line.rfind(' ') - 8);
      const size_t colon = place.rfind(':');
      go(p, s, place.substr(0, colon), std::stoi(place.substr(colon + 1)), opened);
      return;
    }
  }
  bool step(Peer & p, State & s) {
    const auto u8 = [&s](size_t i) { return static_cast<uint8_t>(s.in[i]); };
    if (s.step == 0) {
      if (s.in.size() < 2 || s.in.size() < 2u + u8(1)) {
        return false;
      }
      const char want = user.empty() ? 0 : 2;
      const bool can = s.in.substr(2, u8(1)).find(want) != std::string::npos;
      s.in.erase(0, 2u + u8(1));
      s.step = can ? user.empty() ? 2 : 1 : 3;
      p.write(std::string("\x05", 1) + (can ? want : '\xFF'));
      return can;
    }
    if (s.step == 1) {
      if (s.in.size() < 2 || s.in.size() < 3u + u8(1) ||
          s.in.size() < 3u + u8(1) + u8(2u + u8(1))) {
        return false;
      }
      const size_t n = u8(1), m = u8(2 + n);
      const bool can = s.in.substr(2, n) == user && s.in.substr(3 + n, m) == password;
      s.in.erase(0, 3 + n + m);
      s.step = can ? 2 : 3;
      p.write(std::string("\x01", 1) + (can ? '\0' : '\1'));
      return can;
    }
    if (s.step != 2 || s.in.size() < 5) {
      return false;
    }
    const bool name = s.in[3] == 3;
    const size_t from = name ? 5 : 4;
    const size_t len = name ? u8(4) : s.in[3] == 1 ? 4 : 16;
    if (s.in.size() < from + len + 2) {
      return false;
    }
    const std::string host = (name ? "" : "address ") +
        (name ? s.in.substr(from, len) : std::to_string(len));
    const int port = u8(from + len) << 8 | u8(from + len + 1);
    s.in.erase(0, from + len + 2);
    s.step = 3;
    const std::string answer =
        std::string("\x05", 1) + static_cast<char>(reply) + std::string("\0\1\0\0\0\0\0\0", 8);
    if (reply) {
      p.write(answer);
    } else {
      go(p, s, host, port, answer);
    }
    return false;
  }
  void go(Peer & p, State & s, const std::string & host, int port, const std::string & answer) {
    to.push_back(host + ":" + std::to_string(port));
    const auto at = places.find(host);
    GCU_Socket_Address a;
    EXPECT_EQ(gcu_socket_address_parse(&a, "127.0.0.1",
                  at == places.end() ? static_cast<uint16_t>(port) : at->second),
        GCU_SOCKET_OK);
    fars.emplace_back();
    fars.back().ours = &p;
    s.onward = &fars.back();
    p.write(answer);
    GNIO_DialOptions o;
    std::memset(&o, 0, sizeof o);
    o.ctx = o.user = s.onward;
    o.handler.on_open = [](GNIO_Conn * conn, void * x) {
      static_cast<Far *>(x)->conn = conn;
      static_cast<Far *>(x)->flush();
    };
    o.handler.on_data = [](GNIO_Conn *, void * x, const uint8_t * d, size_t n) {
      static_cast<Far *>(x)->ours->write(std::string(reinterpret_cast<const char *>(d), n));
    };
    o.handler.on_read_eof = [](GNIO_Conn *, void * x) { static_cast<Far *>(x)->ours->close(); };
    o.handler.on_drain = [](GNIO_Conn *, void * x) { static_cast<Far *>(x)->flush(); };
    o.handler.on_end = [](GNIO_Conn * conn, void * x, GNIO_EndReason) {
      Far * f = static_cast<Far *>(x);
      f->conn = nullptr;
      f->over = true;
      f->ours->close();
      gnio_conn_destroy(conn);
    };
    o.on_dialed = [](void * x, GNIO_Dial *, GNIO_Result r, GNIO_Conn *, const GNIO_DialReport *) {
      if (r != GNIO_OK) {
        static_cast<Far *>(x)->ours->close();
      }
    };
    GNIO_Dial * dial = nullptr;
    EXPECT_EQ(gnio_dial_address(dialer, loop.gcu, &a, 1, &o, &dial), GNIO_OK);
    if (!s.in.empty()) {
      carry(s);
    }
  }
};

} // namespace page

#endif // GHCLI_TESTS_PROXY_SIDE_H

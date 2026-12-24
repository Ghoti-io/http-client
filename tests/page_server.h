/**
 * @file
 *
 * A server whose answers a test writes byte by byte, on the test's own loop
 * and over the loopback interface.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHCLI_TESTS_PAGE_SERVER_H
#define GHCLI_TESTS_PAGE_SERVER_H

#include <cstdlib>
#include <gtest/gtest.h>

#include <ghoti.io/cutil/loop.h>
#include <ghoti.io/net/net.h>

#include <chrono>
#include <cstring>
#include <deque>
#include <functional>
#include <string>

namespace page {

struct Loop {
  GCU_Loop * gcu = nullptr;
  Loop() {
    EXPECT_EQ(gcu_loop_create(&gcu, nullptr), GCU_LOOP_OK);
  }
  ~Loop() {
    if (gcu) {
      EXPECT_EQ(gcu_loop_destroy(gcu), GCU_LOOP_OK);
    }
  }
  // Run until `done` holds, or ten seconds have passed: times GHCLI_TEST_SLOW where the
  // tests run many times slower than the clock, as they do under Valgrind.
  bool until(const std::function<bool()> & done) {
    const char * by = std::getenv("GHCLI_TEST_SLOW");
    const int slower = by != nullptr && std::atoi(by) > 0 ? std::atoi(by) : 1;
    const auto end =
        std::chrono::steady_clock::now() + std::chrono::seconds(10 * slower);
    while (!done()) {
      if (std::chrono::steady_clock::now() > end) {
        return false;
      }
      (void)gcu_loop_run_once(gcu, 10);
    }
    return true;
  }
  void run_for(int ms) {
    const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
    while (std::chrono::steady_clock::now() < end) {
      (void)gcu_loop_run_once(gcu, 1);
    }
  }
};

// One connection a client made.
struct Peer {
  struct Server * server = nullptr;
  GNIO_Conn * conn = nullptr;
  std::string seen;    // everything read
  std::string pending; // written, and not yet taken
  int stage = 0;       // the test's
  bool closing = false;
  bool ended = false;
  bool eof = false; // the client closed its side in order
  GNIO_EndReason reason = GNIO_END_OPEN; // why
  std::string name;                      // the server_name it sent
  int certified = 0; // a certificate asked for after the handshake was given
  size_t early_bytes = 0; // of `seen`, when Server::tells_early

  void write(const std::string & s) {
    pending += s;
    flush();
  }
  // Close in order, once everything is written.
  void close() {
    closing = true;
    flush();
  }
  // Close after what is written, without the close_notify that says it is all.
  void cut() {
    if (conn) {
      (void)gnio_conn_close_truncated(conn, 1000, 1000, 1 << 20);
    }
  }
  void abort() {
    if (conn) {
      (void)gnio_conn_close(conn, GNIO_END_LOCAL);
    }
  }
  void flush() {
    while (conn && !pending.empty()) {
      size_t n = gnio_conn_output_room(conn);
      if (n == 0) {
        return;
      }
      n = n < pending.size() ? n : pending.size();
      const std::string part = pending.substr(0, n);
      if (gnio_conn_write(conn, reinterpret_cast<const uint8_t *>(part.data()), n) !=
          GNIO_OK) {
        return;
      }
      pending.erase(0, n);
    }
    if (conn && closing) {
      closing = false;
      (void)gnio_conn_close_staged(conn, 1000, 1 << 20);
    }
  }
  // The request's head has arrived.
  bool asked() const {
    return seen.find("\r\n\r\n") != std::string::npos;
  }
  // How many requests have arrived, as far as their heads go.
  int requests() const {
    static const std::string line = " HTTP/1.1\r\n";
    int n = 0;
    for (size_t at = 0; (at = seen.find(line, at)) != std::string::npos; at++) {
      n += seen.find("\r\n\r\n", at) != std::string::npos;
    }
    return n;
  }
};

struct Server {
  Loop & loop;
  std::function<void(Peer &)> on_data; // after each read
  std::function<void(Peer &)> on_over; // the client closed its side, or all is over
  std::deque<Peer> peers;
  GNIO_Server * server = nullptr;
  GNIO_Loop * attached = nullptr;
  uint16_t port = 0;
  bool secure;
  bool tells_early = false; // count what arrives as early data, in Peer::early_bytes

  Server(Loop & l, std::function<void(Peer &)> f, const char * ip = "127.0.0.1",
      GNIO_TlsEndpoint * tls = nullptr) :
      loop(l), on_data(std::move(f)), secure(tls != nullptr) {
    EXPECT_EQ(gnio_server_create(nullptr, &server), GNIO_OK);
    EXPECT_EQ(gnio_server_attach_loop(server, loop.gcu, &attached), GNIO_OK);
    GNIO_ListenerConfig c;
    std::memset(&c, 0, sizeof c);
    c.ctx = this;
    c.tls = tls;
    c.on_accept = [](void * ctx, const GNIO_ConnInfo *, GNIO_ConnHandler * h,
                      void ** out_ctx) {
      Server * s = static_cast<Server *>(ctx);
      s->peers.emplace_back();
      s->peers.back().server = s;
      *out_ctx = &s->peers.back();
      if (s->tells_early) {
        h->on_early_data = [](GNIO_Conn *, void * p, const uint8_t * data, size_t len) {
          Peer & peer = *static_cast<Peer *>(p);
          peer.seen.append(reinterpret_cast<const char *>(data), len);
          peer.early_bytes += len;
        };
      }
      h->on_open = [](GNIO_Conn * conn, void * p) {
        Peer & peer = *static_cast<Peer *>(p);
        peer.conn = conn;
        const unsigned char * name = nullptr;
        size_t len = 0;
        if (gnio_conn_tls_server_name(conn, &name, &len) == GTLS_OK && len > 0) {
          peer.name.assign(reinterpret_cast<const char *>(name), len);
        }
        // Nothing can be written before this, so what came early is answered now.
        if (peer.early_bytes > 0) {
          peer.server->on_data(peer);
        }
      };
      h->on_data = [](GNIO_Conn *, void * p, const uint8_t * data, size_t len) {
        Peer & peer = *static_cast<Peer *>(p);
        peer.seen.append(reinterpret_cast<const char *>(data), len);
        peer.server->on_data(peer);
      };
      h->on_tls_client_auth = [](GNIO_Conn *, void * p, GTLS_ClientAuthStatus s) {
        Peer & peer = *static_cast<Peer *>(p);
        peer.certified = s == GTLS_CLIENT_AUTH_AUTHENTICATED;
        peer.server->on_data(peer);
      };
      h->on_read_eof = [](GNIO_Conn *, void * p) {
        Peer & peer = *static_cast<Peer *>(p);
        peer.eof = true;
        if (peer.server->on_over) {
          peer.server->on_over(peer);
        }
      };
      h->on_drain = [](GNIO_Conn *, void * p) { static_cast<Peer *>(p)->flush(); };
      h->on_end = [](GNIO_Conn * conn, void * p, GNIO_EndReason why) {
        static_cast<Peer *>(p)->conn = nullptr;
        static_cast<Peer *>(p)->ended = true;
        static_cast<Peer *>(p)->reason = why;
        if (static_cast<Peer *>(p)->server->on_over) {
          static_cast<Peer *>(p)->server->on_over(*static_cast<Peer *>(p));
        }
        gnio_conn_destroy(conn);
      };
      return GNIO_OK;
    };
    GCU_Socket_Address a;
    EXPECT_EQ(gcu_socket_address_parse(&a, ip, 0), GCU_SOCKET_OK);
    GNIO_Listener * listener = nullptr;
    EXPECT_EQ(gnio_server_listen(server, &a, &c, &listener), GNIO_OK);
    GCU_Socket_Address bound;
    EXPECT_EQ(gnio_listener_address(listener, &bound), GNIO_OK);
    port = bound.port;
  }
  ~Server() {
    EXPECT_EQ(gnio_server_stop(server, 0), GNIO_OK);
    EXPECT_TRUE(loop.until([this] { return gnio_server_outstanding(server) <= 1; }));
    EXPECT_TRUE(loop.until(
        [this] { return gnio_server_detach_loop(attached) == GNIO_OK; }));
    EXPECT_TRUE(loop.until(
        [this] { return gnio_server_destroy(server, nullptr) == GNIO_OK; }));
  }
  std::string url(const std::string & path, const std::string & host = "127.0.0.1") {
    return (secure ? "https://" : "http://") + host + ":" + std::to_string(port) + path;
  }
};

// Answer each request with the same bytes, and close when `close` says so.
inline std::function<void(Peer &)> always(std::string answer, bool close = false) {
  return [answer, close](Peer & p) {
    while (p.stage < p.requests()) {
      p.stage++;
      p.write(answer);
      if (close) {
        p.close();
      }
    }
  };
}

} // namespace page

#endif // GHCLI_TESTS_PAGE_SERVER_H

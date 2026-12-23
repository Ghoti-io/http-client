/**
 * @file
 *
 * A client, a request and what it was told, for the tests that go over sockets.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHCLI_TESTS_CLIENT_WORLD_H
#define GHCLI_TESTS_CLIENT_WORLD_H

#include <gtest/gtest.h>

#include <ghoti.io/http-client/http-client.h>

#include <cstring>
#include <functional>
#include <string>
#include <vector>

#include "page_server.h"

namespace page {

inline const char HELLO[] = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
/** The same, and the next request needs another connection. */
inline const char HELLO_ONCE[] =
    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 5\r\n\r\nhello";

struct Url {
  GHCLI_Url * u = nullptr;
  explicit Url(const std::string & s) {
    EXPECT_EQ(ghcli_url_parse(s.data(), s.size(), nullptr, &u), GHCLI_OK) << s;
  }
  ~Url() {
    ghcli_url_free(u);
  }
};

// Without TLS, so that the system's roots are not read for each test.
inline GHCLI_ClientConfig config() {
  GHCLI_ClientConfig c;
  ghcli_client_config_default(&c);
  c.tls.trust = GHCLI_TLS_NONE;
  return c;
}

// A client, which has to be destroyed whole.
struct Client {
  Loop & loop;
  GHCLI_Client * c = nullptr;
  explicit Client(Loop & l, const GHCLI_ClientConfig & cfg = config()) : loop(l) {
    EXPECT_EQ(ghcli_client_create(&cfg, &c, nullptr), GHCLI_OK);
  }
  ~Client() {
    destroy();
  }
  void destroy() {
    if (c) {
      EXPECT_TRUE(
          loop.until([this] { return ghcli_client_destroy(c) == GHCLI_OK; }));
      c = nullptr;
    }
  }
};

// What a request was told.
struct Told {
  GHCLI_Request * r = nullptr;
  std::vector<int> interim;
  int status = 0;
  std::string first; // the first field's value
  std::string body;
  std::string trailer;
  int rooms = 0;
  int ends = 0;
  GHCLI_End end{};
  bool consume = true;
  size_t held = 0;
  std::function<void()> on_head, on_room, on_end, on_content;
  std::function<int()> on_rewind; // set before options()

  ~Told() {
    release();
  }
  void release() {
    ghcli_request_release(r);
    r = nullptr;
  }
  GHCLI_RequestOptions options(const Url & u) {
    GHCLI_RequestOptions o;
    std::memset(&o, 0, sizeof o);
    o.url = u.u;
    o.user = this;
    o.handler.on_interim = [](void * t, GHCLI_Request *, const GHCLI_Head * h) {
      static_cast<Told *>(t)->interim.push_back(h->status);
    };
    o.handler.on_head = [](void * t, GHCLI_Request *, const GHCLI_Head * h) {
      Told * me = static_cast<Told *>(t);
      me->status = h->status;
      GHTTP_Field f;
      if (ghttp_headers_at(h->fields, 0, &f) == GHTTP_OK) {
        me->first = f.value;
      }
      if (me->on_head) {
        me->on_head();
      }
    };
    o.handler.on_content = [](void * t, GHCLI_Request * r, const uint8_t * d,
                               size_t n) {
      Told * me = static_cast<Told *>(t);
      me->body.append(reinterpret_cast<const char *>(d), n);
      if (me->consume) {
        EXPECT_EQ(ghcli_request_consume(r, n), GHCLI_OK);
      } else {
        me->held += n;
      }
      if (me->on_content) {
        me->on_content();
      }
    };
    o.handler.on_trailers = [](void * t, GHCLI_Request *, const GHTTP_Headers * h) {
      GHTTP_Field f;
      if (ghttp_headers_at(h, 0, &f) == GHTTP_OK) {
        static_cast<Told *>(t)->trailer = std::string(f.name) + "=" + f.value;
      }
    };
    o.handler.on_room = [](void * t, GHCLI_Request *) {
      Told * me = static_cast<Told *>(t);
      me->rooms++;
      if (me->on_room) {
        me->on_room();
      }
    };
    if (on_rewind) {
      o.handler.on_rewind = [](void * t, GHCLI_Request *) {
        return static_cast<Told *>(t)->on_rewind();
      };
    }
    o.handler.on_end = [](void * t, GHCLI_Request *, const GHCLI_End * e) {
      Told * me = static_cast<Told *>(t);
      me->ends++;
      me->end = *e;
      if (me->on_end) {
        me->on_end();
      }
    };
    return o;
  }
  void start(Client & c, const GHCLI_RequestOptions & o) {
    ASSERT_EQ(ghcli_request_create(c.c, &o, &r), GHCLI_OK);
    ASSERT_EQ(ghcli_request_start(r, c.loop.gcu), GHCLI_OK);
    EXPECT_EQ(ends, 0) << "told from inside the start";
  }
  bool finish(Loop & l) {
    return l.until([this] { return ends > 0; });
  }
  std::string why() const {
    return std::string(ghcli_cause_string(end.cause)) + " " +
        ghcli_phase_string(end.phase) + " " + std::to_string(end.processed) + " " +
        (end.setting ? end.setting : "-");
  }
};

// Answers from a table, at once; a name it does not have is not found, and
// `silent` is never answered.
struct Names {
  std::string address;
  std::vector<std::string> asked;
  GNIO_Resolver r{};
  int canceled = 0;
  uint16_t crl_port = 0; // where crl.test is, whatever port is asked for
  explicit Names(const std::string & a) : address(a) {
    r.ctx = this;
    r.start = [](void * ctx, GNIO_Lookup * l, GCU_Loop *, const char * name,
                  size_t len, uint16_t port) {
      Names * me = static_cast<Names *>(ctx);
      const std::string n(name, len);
      me->asked.push_back(n);
      if (n == "silent.example") {
        return GNIO_OK;
      }
      GCU_Socket_Address a;
      GNIO_ResolveAnswer answer{};
      answer.family = GCU_SOCKET_IPV6;
      answer.status = GNIO_RESOLVE_NOT_FOUND;
      gnio_lookup_deliver(l, &answer);
      answer.family = GCU_SOCKET_IPV4;
      answer.final = true;
      if (n != "gone.example") {
        EXPECT_EQ(gcu_socket_address_parse(&a, me->address.c_str(),
                      n == "crl.test" ? me->crl_port : port),
            GCU_SOCKET_OK);
        answer.status = GNIO_RESOLVE_OK;
        answer.addresses = &a;
        answer.count = 1;
      }
      gnio_lookup_deliver(l, &answer);
      return GNIO_OK;
    };
    r.cancel = [](void * ctx, GNIO_Lookup *) { static_cast<Names *>(ctx)->canceled++; };
  }
};

} // namespace page

#endif // GHCLI_TESTS_CLIENT_WORLD_H

/**
 * @file
 *
 * Requests made from fibers, over the loopback interface.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/cutil/fiber.h>
#include <ghoti.io/http-client/http-client.h>

#include <cstring>
#include <functional>
#include <string>

#include "page_server.h"

#if GCU_FIBER_SUPPORTED && GCU_LOOP_SUPPORTED

namespace {

using page::always;
using page::Loop;
using page::Peer;
using page::Server;

// A client, and one fiber that uses it.
struct World {
  Loop loop;
  GHCLI_Client * client = nullptr;
  GNIO_FiberScheduler scheduler{};
  GCU_Fiber * fiber = nullptr;
  std::function<void()> body;
  bool done = false;

  World() {
    GHCLI_ClientConfig config;
    ghcli_client_config_default(&config);
    config.tls.trust = GHCLI_TLS_NONE;
    EXPECT_EQ(ghcli_client_create(&config, &client, nullptr), GHCLI_OK);
    EXPECT_EQ(gnio_fiber_scheduler_loop(loop.gcu, &scheduler), GNIO_OK);
  }
  ~World() {
    EXPECT_TRUE(
        loop.until([this] { return ghcli_client_destroy(client) == GHCLI_OK; }));
  }
  void run(std::function<void()> f) {
    body = std::move(f);
    ASSERT_EQ(gcu_fiber_create(
                  &fiber,
                  [](void * w) {
                    static_cast<World *>(w)->body();
                    static_cast<World *>(w)->done = true;
                  },
                  this, 256 * 1024, nullptr),
        GCU_FIBER_OK);
    ASSERT_EQ(gcu_fiber_switch_to(fiber), GCU_FIBER_OK);
    ASSERT_TRUE(loop.until([this] { return done; }));
    EXPECT_EQ(gcu_fiber_destroy(fiber), GCU_FIBER_OK);
  }
  GHCLI_FiberRequest * start(const std::string & url,
      GHCLI_ContentKind kind = GHCLI_CONTENT_NONE, uint64_t length = 0) {
    GHCLI_Url * u = nullptr;
    EXPECT_EQ(ghcli_url_parse(url.data(), url.size(), nullptr, &u), GHCLI_OK);
    GHCLI_RequestOptions o;
    std::memset(&o, 0, sizeof o);
    o.url = u;
    o.method = kind == GHCLI_CONTENT_NONE ? "GET" : "POST";
    o.content_kind = kind;
    o.content_length = length;
    GHCLI_FiberRequest * r = nullptr;
    EXPECT_EQ(
        ghcli_fiber_request_start(client, loop.gcu, &scheduler, &o, &r), GHCLI_OK);
    ghcli_url_free(u);
    return r;
  }
};

} // namespace

TEST(ClientFiber, SendsAndReadsInOrder) {
  World w;
  const std::string sent(1000000, 's');
  const std::string answer(2000000, 'a');
  Server s(w.loop, [&](Peer & p) {
    const size_t at = p.seen.find("\r\n\r\n");
    if (p.stage == 0 && at != std::string::npos &&
        p.seen.size() - at - 4 == sent.size()) {
      p.stage = 1;
      p.write("HTTP/1.1 201 Created\r\nX-A: b\r\nTransfer-Encoding: chunked\r\n\r\n"
              "1E8480\r\n" + answer + "\r\n0\r\nX-T: t\r\n\r\n");
    }
  });
  w.run([&] {
    GHCLI_FiberRequest * r =
        w.start(s.url("/"), GHCLI_CONTENT_LENGTH, sent.size());
    EXPECT_EQ(ghcli_fiber_request_send(r, sent.data(), 400000, 0), GHCLI_OK);
    EXPECT_EQ(ghcli_fiber_request_send(r, sent.data(), 600000, 1), GHCLI_OK);
    int status = 0;
    const GHTTP_Headers * fields = nullptr;
    ASSERT_EQ(ghcli_fiber_request_head(r, &status, &fields), GHCLI_OK);
    EXPECT_EQ(status, 201);
    EXPECT_NE(ghttp_headers_find(fields, "x-a", 0), GHTTP_HEADERS_NPOS);
    std::string got;
    char buffer[5000];
    size_t n = 0;
    do {
      ASSERT_EQ(ghcli_fiber_request_read(r, buffer, sizeof buffer, &n), GHCLI_OK);
      got.append(buffer, n);
    } while (n > 0);
    EXPECT_TRUE(got == answer) << got.size()
      << "[check: fiber-reads-all]";
    GHCLI_End end;
    const GHTTP_Headers * trailers = nullptr;
    ASSERT_EQ(ghcli_fiber_request_finish(r, &end, &trailers), GHCLI_OK);
    EXPECT_EQ(end.result, GHCLI_OK);
    ASSERT_NE(trailers, nullptr);
    EXPECT_NE(ghttp_headers_find(trailers, "x-t", 0), GHTTP_HEADERS_NPOS);
    ghcli_fiber_request_destroy(r);
  });
}

TEST(ClientFiber, WhatArrivedIsReadBeforeTheFailure) {
  World w;
  Server s(
      w.loop, always("HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\nhello", true));
  w.run([&] {
    GHCLI_FiberRequest * r = w.start(s.url("/"));
    std::string got;
    char byte;
    size_t n = 0;
    GHCLI_Result result;
    while ((result = ghcli_fiber_request_read(r, &byte, 1, &n)) == GHCLI_OK && n) {
      got += byte;
    }
    EXPECT_EQ(got, "hello");
    EXPECT_EQ(result, GHCLI_ERR_IO)
      << "[check: fiber-says-cut]";
    ghcli_fiber_request_destroy(r);
  });
}

TEST(ClientFiber, FinishDropsWhatWasNotRead) {
  World w;
  const std::string answer(2000000, 'a');
  Server s(w.loop,
      always("HTTP/1.1 200 OK\r\nContent-Length: 2000000\r\n\r\n" + answer));
  w.run([&] {
    GHCLI_FiberRequest * r = w.start(s.url("/"));
    int status = 0;
    ASSERT_EQ(ghcli_fiber_request_head(r, &status, nullptr), GHCLI_OK);
    GHCLI_End end;
    ASSERT_EQ(ghcli_fiber_request_finish(r, &end, nullptr), GHCLI_OK);
    EXPECT_EQ(end.result, GHCLI_OK);
    ghcli_fiber_request_destroy(r);
    ghcli_fiber_request_destroy(nullptr);
  });
}

TEST(ClientFiber, AnEarlyAnswerEndsASend) {
  World w;
  Server s(w.loop, always("HTTP/1.1 413 Too Large\r\nContent-Length: 0\r\n"
                          "Connection: close\r\n\r\n"));
  w.run([&] {
    GHCLI_FiberRequest * r = w.start(s.url("/"), GHCLI_CONTENT_STREAMED);
    const std::string part(300000, 'p');
    GHCLI_Result sent = GHCLI_OK;
    for (int i = 0; i < 1000 && sent == GHCLI_OK; i++) {
      sent = ghcli_fiber_request_send(r, part.data(), part.size(), 0);
    }
    EXPECT_NE(sent, GHCLI_OK);
    int status = 0;
    ASSERT_EQ(ghcli_fiber_request_head(r, &status, nullptr), GHCLI_OK);
    EXPECT_EQ(status, 413);
    ghcli_fiber_request_destroy(r);
  });
}

TEST(ClientFiber, DestroyedInTheMiddleItIsCanceled) {
  World w;
  Server s(w.loop, always("HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\nhello"));
  w.run([&] {
    GHCLI_FiberRequest * r = w.start(s.url("/"));
    char buffer[9];
    size_t n = 0;
    EXPECT_EQ(ghcli_fiber_request_read(r, buffer, sizeof buffer, &n), GHCLI_OK);
    EXPECT_EQ(n, 5u);
    ghcli_fiber_request_destroy(r);
  });
  EXPECT_TRUE(w.loop.until([&] { return s.peers.at(0).ended; }));
}

#endif

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

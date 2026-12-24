/**
 * @file
 *
 * Requests sent before the TLS handshake is over (RFC 8446 section 2.3, RFC 8470).
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-client/http-client.h>

#include <string>
#include <vector>

#include "client_world.h"
#include "tls_side.h"

using namespace page;

namespace {

int accept_early(void *, const GTLS_EarlyOffer *) {
  return 1;
}
int refuse_early(void *, const GTLS_EarlyOffer *) {
  return 0;
}

const char OK[] = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 5\r\n\r\nhello";
const char EARLY[] =
    "HTTP/1.1 425 Too Early\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

// A server that says what became of the early data of each connection, and answers once on
// each.
struct Site {
  Loop loop;
  TlsSide side;
  std::vector<GTLS_EarlyStatus> early; // of each connection that was asked anything
  std::vector<std::string> asked;      // what each sent
  std::vector<size_t> ahead;           // how much of it came as early data
  bool too_early = false;              // to what was taken early
  Server server;
  explicit Site(bool refuse = false) :
      side("server",
          [refuse](GTLS_ContextConfig & c) {
            c.max_early_data = 4096;
            c.anti_replay = refuse ? refuse_early : accept_early;
          }),
      server(
          loop,
          [this](Peer & p) {
            if (p.stage > 0 || !p.asked()) {
              return;
            }
            p.stage = 1;
            GTLS_EarlyStatus status = GTLS_EARLY_NONE;
            (void)gnio_conn_tls_early_status(p.conn, &status);
            early.push_back(status);
            asked.push_back(p.seen);
            ahead.push_back(p.early_bytes);
            p.write(too_early && p.early_bytes > 0 ? EARLY : OK);
            p.close();
          },
          "127.0.0.1", side.endpoint) {
    server.tells_early = true;
  }
};

GHCLI_ClientConfig trusting() {
  GHCLI_ClientConfig c;
  ghcli_client_config_default(&c);
  c.tls.trust = GHCLI_TLS_TRUST_GIVEN;
  c.tls.trust_store = root();
  return c;
}

struct Sent {
  int status;
  int early;
};

// One request to its end, and every time it was sent.
struct Visit {
  Told told;
  std::vector<Sent> sent;
  GHCLI_EarlyData early = GHCLI_EARLY_ANONYMOUS;
  const char * method = "GET";
  std::vector<GHCLI_Field> fields;
  const char * content = nullptr;

  void run(Site & site, Client & c) {
    Url u(site.server.url("/", "127.0.0.1"));
    GHCLI_RequestOptions o = told.options(u);
    o.early_data = early;
    o.method = method;
    o.fields = fields.data();
    o.field_count = fields.size();
    if (content != nullptr) {
      o.content_kind = GHCLI_CONTENT_BYTES;
      o.content = reinterpret_cast<const uint8_t *>(content);
      o.content_length = std::strlen(content);
    }
    static Visit * now;
    now = this;
    o.handler.on_attempt = [](void *, GHCLI_Request *, const GHCLI_Attempt * a) {
      now->sent.push_back({a->status, a->early});
    };
    told.start(c, o);
    ASSERT_TRUE(told.finish(site.loop)) << told.why();
    told.release();
  }
};

// The first visit, which gets the session.
void meet(Site & site, Client & c) {
  Visit first;
  first.run(site, c);
  ASSERT_EQ(first.told.why(), "none receiving 2 -");
  ASSERT_EQ(site.early.size(), 1u);
  EXPECT_EQ(site.early[0], GTLS_EARLY_NONE);
  EXPECT_EQ(first.sent.at(0).early, 0);
}

} // namespace

TEST(ClientEarly, ARequestGoesBeforeTheHandshakeIsOver) {
  Site site;
  Client c(site.loop, trusting());
  meet(site, c);
  Visit v;
  v.run(site, c);
  EXPECT_EQ(v.told.why(), "none receiving 2 -");
  EXPECT_EQ(v.told.body, "hello");
  EXPECT_EQ(v.told.end.tls.resumed, 1);
  ASSERT_EQ(site.early.size(), 2u);
  EXPECT_EQ(site.early[1], GTLS_EARLY_ACCEPTED);
  EXPECT_EQ(site.ahead[1], site.asked[1].size()) << "[check: early-sent]";
  ASSERT_EQ(v.sent.size(), 1u);
  EXPECT_EQ(v.sent[0].early, 1) << "[check: early-told]";
  EXPECT_EQ(site.asked[1], site.asked[0]) << "the same request, once";
}

TEST(ClientEarly, OneThatIsRefusedIsSentAgainOnTheSameConnection) {
  Site site(true);
  Client c(site.loop, trusting());
  meet(site, c);
  Visit v;
  v.run(site, c);
  EXPECT_EQ(v.told.why(), "none receiving 2 -") << "[check: early-resent]";
  ASSERT_EQ(site.early.size(), 2u);
  EXPECT_EQ(site.early[1], GTLS_EARLY_REJECTED);
  EXPECT_EQ(site.asked[1], site.asked[0]);
  EXPECT_EQ(site.server.peers.size(), 2u);
}

TEST(ClientEarly, IsOnlyForWhatAsksAndMayBeSaidTwice) {
  struct Case {
    const char * name;
    GHCLI_EarlyData early;
    const char * method;
    const char * field;
    const char * content;
    bool goes;
  };
  const Case cases[] = {
      {"not asked for", GHCLI_EARLY_NEVER, "GET", nullptr, nullptr, false},
      {"HEAD", GHCLI_EARLY_ANONYMOUS, "OPTIONS", nullptr, nullptr, true},
      {"POST", GHCLI_EARLY_ALWAYS, "POST", nullptr, nullptr, false},
      {"DELETE", GHCLI_EARLY_ALWAYS, "DELETE", nullptr, nullptr, false},
      {"with content", GHCLI_EARLY_ALWAYS, "GET", nullptr, "x", false},
      {"says who", GHCLI_EARLY_ANONYMOUS, "GET", "Authorization", nullptr, false},
      {"a cookie", GHCLI_EARLY_ANONYMOUS, "GET", "cookie", nullptr, false},
      {"says who, allowed", GHCLI_EARLY_ALWAYS, "GET", "Authorization", nullptr, true},
  };
  for (const Case & k : cases) {
    SCOPED_TRACE(k.name);
    Site site;
    Client c(site.loop, trusting());
    meet(site, c);
    Visit v;
    v.early = k.early;
    v.method = k.method;
    if (k.field != nullptr) {
      v.fields.push_back({k.field, std::strlen(k.field), "a=b", 3, 0});
    }
    v.content = k.content;
    v.run(site, c);
    EXPECT_EQ(v.told.why(), "none receiving 2 -");
    ASSERT_EQ(site.early.size(), 2u);
    ASSERT_EQ(v.sent.size(), 1u);
    EXPECT_EQ(v.sent[0].early, k.goes) << "[check: early-eligible]";
    EXPECT_EQ(site.early[1], k.goes ? GTLS_EARLY_ACCEPTED : GTLS_EARLY_NONE)
        << "[check: early-offer]";
  }
}

TEST(ClientEarly, TooEarlyIsAnsweredByAskingAgainAfterTheHandshake) {
  Site site;
  Client c(site.loop, trusting());
  meet(site, c);
  site.too_early = true;
  Visit v;
  v.run(site, c);
  ASSERT_GE(v.sent.size(), 2u) << "[check: early-425]";
  EXPECT_EQ(v.sent[1].early, 0) << "[check: early-425-once]";
  EXPECT_EQ(v.told.why(), "none receiving 2 -");
  EXPECT_EQ(v.told.status, 200);
  ASSERT_EQ(v.sent.size(), 2u);
  EXPECT_EQ(v.sent[0].status, 425);
  EXPECT_EQ(v.sent[0].early, 1);
  EXPECT_EQ(v.sent[1].status, 200);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

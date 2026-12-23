/**
 * @file
 *
 * A server that reads whole requests, keeps them, and answers each as a test says.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#ifndef GHCLI_TESTS_SITE_H
#define GHCLI_TESTS_SITE_H

#include <functional>
#include <string>
#include <utility>
#include <vector>

#include "client_world.h"
#include "tls_side.h"

namespace page {

// One request as it arrived, whole.
struct Asked {
  std::string line, head, body;
  bool has(const std::string & field) const {
    return head.find("\r\n" + field) != std::string::npos;
  }
};

// Everything a server was asked, and what it says to each.
struct Site {
  std::vector<Asked> asked;
  std::function<std::string(const Asked &)> answer;
  TlsSide * side;
  Server server;

  Site(Loop & loop, std::function<std::string(const Asked &)> a, TlsSide * tls = nullptr) :
      answer(std::move(a)), side(tls),
      server(loop, [this](Peer & p) { read(p); }, "127.0.0.1",
          tls ? tls->endpoint : nullptr) {}

  // `stage` is how much of what a peer sent was read.
  void read(Peer & p) {
    for (;;) {
      const size_t at = static_cast<size_t>(p.stage);
      const size_t end = p.seen.find("\r\n\r\n", at);
      if (end == std::string::npos) {
        return;
      }
      Asked a;
      a.head = p.seen.substr(at, end + 2 - at);
      a.line = a.head.substr(0, a.head.find("\r\n"));
      size_t next = end + 4;
      const size_t length = a.head.find("Content-Length: ");
      if (length != std::string::npos) {
        const size_t n = std::stoul(a.head.substr(length + 16));
        if (p.seen.size() - next < n) {
          return;
        }
        a.body = p.seen.substr(next, n);
        next += n;
      } else if (a.has("Transfer-Encoding: chunked")) {
        const size_t last = p.seen.find("0\r\n\r\n", next);
        if (last == std::string::npos) {
          return;
        }
        a.body = p.seen.substr(next, last - next);
        next = last + 5;
      }
      p.stage = static_cast<int>(next);
      asked.push_back(a);
      p.write(answer(a));
    }
  }
  std::string lines() const {
    std::string s;
    for (const Asked & a : asked) {
      s += (s.empty() ? "" : ", ") + a.line.substr(0, a.line.rfind(' '));
    }
    return s;
  }
};

} // namespace page

#endif // GHCLI_TESTS_SITE_H

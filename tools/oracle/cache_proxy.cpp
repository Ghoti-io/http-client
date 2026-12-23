/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io HTTP Client. It is free software under the GNU Lesser
 * General Public License version 3, without any warranty; see COPYING.LESSER.
 *
 * A server on 127.0.0.1 that sends every request on through one client with a cache, so
 * that tests of caches can be run against it (cache.sh). It is a test's, not a proxy to
 * use: one request at a time on a connection, and whatever is asked goes to the one origin.
 *
 * Usage: cache_proxy <port of the origin>
 * It writes `http://127.0.0.1:<port>` to standard output and serves until it is killed.
 */

#include <ghoti.io/http-client/http-client.h>

#include <gtest/gtest.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#include "../../tests/page_server.h"

namespace {

std::string lower(std::string s) {
  for (char & c : s) {
    c = c >= 'A' && c <= 'Z' ? static_cast<char>(c | 0x20) : c;
  }
  return s;
}

// What is of one connection, and not of the message.
bool is_hop(const std::string & name) {
  const std::string n = lower(name);
  return n == "connection" || n == "keep-alive" || n == "host" || n == "content-length" ||
      n == "transfer-encoding" || n == "te" || n == "upgrade" || n == "proxy-connection" ||
      n == "expect";
}

struct Proxy;

// One request on its way.
struct Exchange {
  Proxy * proxy = nullptr;
  page::Peer * peer = nullptr;
  std::string method;
  std::string content;
  std::vector<std::pair<std::string, std::string>> asked;
  int status = 0;
  std::string reason;
  std::string fields;
  std::string length; // the origin's Content-Length
  std::string body;
  bool closes = false;
};

struct Proxy {
  page::Loop & loop;
  GHCLI_Client * client = nullptr;
  std::string origin;
  std::map<page::Peer *, bool> busy;

  void take(page::Peer & p);
  bool one(page::Peer & p);
};

std::string fields_of(const GHCLI_Head * head, Exchange * x) {
  std::string out;
  GHTTP_Field f;
  for (size_t i = 0; ghttp_headers_at(head->fields, i, &f) == GHTTP_OK; i++) {
    const std::string name(f.name, f.name_len), value(f.value, f.value_len);
    if (x != nullptr && lower(name) == "content-length") {
      x->length = value;
    }
    if (!is_hop(name)) {
      out += name + ": " + value + "\r\n";
    }
  }
  return out;
}

void on_interim(void * user, GHCLI_Request *, const GHCLI_Head * head) {
  Exchange * x = static_cast<Exchange *>(user);
  if (x->peer->conn != nullptr) {
    x->peer->write("HTTP/1.1 " + std::to_string(head->status) + " Interim\r\n" +
        fields_of(head, nullptr) + "\r\n");
  }
}

void on_head(void * user, GHCLI_Request *, const GHCLI_Head * head) {
  Exchange * x = static_cast<Exchange *>(user);
  x->status = head->status;
  x->reason.assign(head->reason ? head->reason : "", head->reason_len);
  x->fields = fields_of(head, x);
}

void on_content(void * user, GHCLI_Request * r, const uint8_t * data, size_t len) {
  Exchange * x = static_cast<Exchange *>(user);
  x->body.append(reinterpret_cast<const char *>(data), len);
  (void)ghcli_request_consume(r, len);
}

void on_room(void *, GHCLI_Request *) {}

void on_end(void * user, GHCLI_Request * r, const GHCLI_End * end) {
  Exchange * x = static_cast<Exchange *>(user);
  Proxy * proxy = x->proxy;
  page::Peer & p = *x->peer;
  if (p.conn != nullptr) {
    if (end->result != GHCLI_OK) {
      p.write("HTTP/1.1 502 No Answer\r\nContent-Length: 0\r\n\r\n"); // as a proxy does
    } else {
      std::string out = "HTTP/1.1 " + std::to_string(x->status) + " " + x->reason +
          "\r\n" + x->fields;
      if (x->method == "HEAD" || x->status == 304) {
        out += x->length.empty() ? "" : "Content-Length: " + x->length + "\r\n";
        out += "\r\n";
      } else if (x->status == 204) {
        out += "\r\n";
      } else {
        out += "Content-Length: " + std::to_string(x->body.size()) + "\r\n\r\n" + x->body;
      }
      p.write(out);
    }
  }
  ghcli_request_release(r);
  delete x;
  proxy->busy[&p] = false;
  proxy->take(p);
}

// Send on the next request that has all arrived. false when there is none.
bool Proxy::one(page::Peer & p) {
  const size_t at = static_cast<size_t>(p.stage);
  const size_t end = p.seen.find("\r\n\r\n", at);
  if (end == std::string::npos) {
    return false;
  }
  Exchange * x = new Exchange{};
  x->proxy = this;
  x->peer = &p;
  const std::string head = p.seen.substr(at, end + 2 - at);
  size_t line = head.find("\r\n");
  const std::string first = head.substr(0, line);
  x->method = first.substr(0, first.find(' '));
  const size_t target_at = first.find(' ') + 1;
  const std::string target =
      first.substr(target_at, first.rfind(' ') - target_at);
  size_t content_length = 0;
  for (size_t from = line + 2; from < head.size(); from = line + 2) {
    line = head.find("\r\n", from);
    const std::string field = head.substr(from, line - from);
    const size_t colon = field.find(':');
    if (colon == std::string::npos) {
      continue;
    }
    const std::string name = field.substr(0, colon);
    size_t value_at = colon + 1;
    while (value_at < field.size() && field[value_at] == ' ') {
      value_at++;
    }
    const std::string value = field.substr(value_at);
    if (lower(name) == "content-length") {
      content_length = std::strtoul(value.c_str(), nullptr, 10);
    }
    if (!is_hop(name)) {
      x->asked.emplace_back(name, value);
    }
  }
  if (p.seen.size() - (end + 4) < content_length) {
    delete x;
    return false;
  }
  x->content = p.seen.substr(end + 4, content_length);
  p.stage = static_cast<int>(end + 4 + content_length);

  const std::string url_text = origin + target;
  GHCLI_Url * url = nullptr;
  std::vector<GHCLI_Field> fields(x->asked.size());
  for (size_t i = 0; i < x->asked.size(); i++) {
    fields[i] = GHCLI_Field{};
    fields[i].name = x->asked[i].first.data();
    fields[i].name_len = x->asked[i].first.size();
    fields[i].value = x->asked[i].second.data();
    fields[i].value_len = x->asked[i].second.size();
  }
  GHCLI_RequestOptions o{};
  GHCLI_Request * r = nullptr;
  if (ghcli_url_parse(url_text.data(), url_text.size(), nullptr, &url) == GHCLI_OK) {
    o.url = url;
    o.method = x->method.c_str();
    o.fields = fields.data();
    o.field_count = fields.size();
    if (!x->content.empty()) {
      o.content_kind = GHCLI_CONTENT_BYTES;
      o.content = x->content.data();
      o.content_length = x->content.size();
    }
    o.as_sent = 1;
    o.handler.on_interim = on_interim;
    o.handler.on_head = on_head;
    o.handler.on_content = on_content;
    o.handler.on_room = on_room;
    o.handler.on_end = on_end;
    o.user = x;
  }
  if (url == nullptr || ghcli_request_create(client, &o, &r) != GHCLI_OK ||
      ghcli_request_start(r, loop.gcu) != GHCLI_OK) {
    std::fprintf(stderr, "cache_proxy: cannot send %s\n", first.c_str());
    ghcli_request_release(r);
    ghcli_url_free(url);
    delete x;
    p.write("HTTP/1.1 502 Not Sent\r\nContent-Length: 0\r\n\r\n");
    return true;
  }
  ghcli_url_free(url);
  busy[&p] = true;
  return true;
}

void Proxy::take(page::Peer & p) {
  while (!busy[&p] && p.conn != nullptr && one(p)) {
  }
}

} // namespace

int main(int argc, char ** argv) {
  if (argc != 2) {
    std::fprintf(stderr, "usage: cache_proxy <port of the origin>\n");
    return 2;
  }
  page::Loop loop;
  Proxy proxy{loop, nullptr, std::string("http://127.0.0.1:") + argv[1], {}};
  GHCLI_Cache * cache = nullptr;
  GHCLI_ClientConfig config;
  ghcli_client_config_default(&config);
  if (ghcli_cache_create(nullptr, nullptr, &cache) != GHCLI_OK) {
    return 1;
  }
  config.cache = cache;
  config.redirect.count = 0; // a proxy passes them on
  if (ghcli_client_create(&config, &proxy.client, nullptr) != GHCLI_OK) {
    return 1;
  }
  page::Server server(loop, [&](page::Peer & p) { proxy.take(p); });
  std::printf("http://127.0.0.1:%u\n", static_cast<unsigned>(server.port));
  std::fflush(stdout);
  for (;;) {
    (void)gcu_loop_run_once(loop.gcu, 100);
  }
}

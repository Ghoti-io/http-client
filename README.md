# Ghoti.io HTTP Client

Make HTTP requests from a C program, on an event loop.

It speaks HTTP/1.1, HTTP/2 and WebSocket, with or without TLS. It is written in C17, works from
C++, and is part of the [Ghoti.io suite](https://github.com/Ghoti-io/suite).

It is built on [HTTP](https://github.com/Ghoti-io/http),
[Net](https://github.com/Ghoti-io/net) and
[TLS](https://github.com/Ghoti-io/tls).

The [design](documentation/design.md) has the details, and what is left out.

## What's there today

The library has not had its first release, so all of this can still change.

- Requests, with their content, response and trailers handed over as they come, in
  [`request.h`](include/ghoti.io/http-client/request.h) and
  [`client.h`](include/ghoti.io/http-client/client.h). A server is made to wait when
  you are slow to read.
- HTTP/2 where the server has it, with many requests on one connection. `protocol` in the
  client's settings or a request's options asks for one version only.
- Connections are kept and used again, and a request that finds one closed is sent on
  another when that is safe. Repeating a request because of a status such as 503 is
  yours to turn on, in [`retry.h`](include/ghoti.io/http-client/retry.h).
- Redirects are followed, up to ten, and what you sent only to the first server is not sent
  to another, in [`redirect.h`](include/ghoti.io/http-client/redirect.h).
- Content compressed with gzip, deflate, brotli or zstd arrives decompressed, with limits
  on how large it may become.
- Signing in with Basic, Bearer and Digest, from credentials that you give a store, in
  [`auth.h`](include/ghoti.io/http-client/auth.h). They are not sent without TLS unless you
  say for which server they may be.
- Proxies: HTTP, HTTP over TLS, and SOCKS5, one or several in a row, chosen by rules, by a
  function of yours, or by the usual environment variables, in
  [`proxy.h`](include/ghoti.io/http-client/proxy.h). None is used unless you say so.
- WebSockets, over HTTP/1.1 or as a stream of an HTTP/2 connection, with pings, limits and
  the closing handshake done for you, in
  [`websocket.h`](include/ghoti.io/http-client/websocket.h).
- Cookies, once you give a client a jar, in
  [`cookies.h`](include/ghoti.io/http-client/cookies.h). A jar needs a copy of the
  [Public Suffix List](https://publicsuffix.org/), which you supply and keep up to date;
  without one a cookie goes back only to the host that set it.
- Hosts that ask for TLS get it from then on (HSTS), and jars and known hosts can be saved
  and loaded, in [`hsts.h`](include/ghoti.io/http-client/hsts.h).
- A private cache (RFC 9111), once you give a client one, in memory or in a store of your
  own, in [`cache.h`](include/ghoti.io/http-client/cache.h).
- A small response in one call: `ghcli_fetch()` in
  [`fetch.h`](include/ghoti.io/http-client/fetch.h).
- The same from a fiber, with calls that wait, in
  [`fiber.h`](include/ghoti.io/http-client/fiber.h).
- Rules for where requests may go. **If other people choose the URLs you fetch, set
  one**: `address_rule` in the client's settings. Without it such a URL can reach your own
  machine and network.
- `https:` URLs, checked against your system's trusted roots or a set of your own, with
  certificates of your own for the servers that ask, and an optional check for revoked
  certificates, in [`tls.h`](include/ghoti.io/http-client/tls.h). There is no way to turn
  the checks off: to reach a server under a private authority, trust that authority.
- The version: `ghcli_version_string()` and `ghcli_version_number()` in
  [`http-client.h`](include/ghoti.io/http-client/http-client.h).
- Result codes and their text: `ghcli_result_string()` in
  [`core.h`](include/ghoti.io/http-client/core.h).
- The limits and time limits of a client, with their defaults, in
  [`limits.h`](include/ghoti.io/http-client/limits.h).
- Reading, resolving and comparing `http:` and `https:` URLs, in
  [`url.h`](include/ghoti.io/http-client/url.h).
- A way to plug in your own memory allocator, in
  [`allocator.h`](include/ghoti.io/http-client/allocator.h).

[`examples/get.c`](examples/get.c) is a whole program that fetches a URL and prints
what it got. To build it, follow the
[suite's instructions](https://github.com/Ghoti-io/suite) to install the libraries,
then run:

```bash
cc -o get examples/get.c $(pkg-config --cflags --libs ghoti.io-http-client-0)
```

```bash
./get https://example.com/
```

## Working on HTTP Client

It needs [CUtil](https://github.com/Ghoti-io/cutil),
[Security](https://github.com/Ghoti-io/security),
[Unicode](https://github.com/Ghoti-io/unicode),
[Compress](https://github.com/Ghoti-io/compress),
[Certificate](https://github.com/Ghoti-io/certificate),
[TLS](https://github.com/Ghoti-io/tls),
[Chron](https://github.com/Ghoti-io/chron),
[HTTP](https://github.com/Ghoti-io/http),
[Net](https://github.com/Ghoti-io/net) and
[Certificate Fetch](https://github.com/Ghoti-io/certificate-fetch), which the suite installs for you. The tests need
[GoogleTest](https://github.com/google/googletest). From the directory that
holds `suite/` and `libs/`, after a local install:

```bash
export PKG_CONFIG_PATH="$PWD/.local/share/pkgconfig"
make -C libs/http-client test PREFIX="$PWD/.local"
```

`make help` lists everything else.

## License

LGPL-3.0-only. See [COPYING.LESSER](COPYING.LESSER) for the license, and
[COPYING](COPYING) for the GPL text it is written as additional permissions
on top of.

Contributions are not being accepted at this time; see
[CONTRIBUTING.md](CONTRIBUTING.md) for what is useful instead.

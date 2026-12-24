# HTTP Client: design

**Status:** design. *What exists*, *Settings*, *URLs*, *Engines*,
and the sections from *HTTP/1.1* to *TLS* describe the code. *Scope* also names what is
planned and not written yet: HTTP/3.

## Purpose

An HTTP client runtime (`GHCLI`): requests written and responses read with the
[http](https://github.com/Ghoti-io/http) codec over connections that
[net](https://github.com/Ghoti-io/net) dials, in the clear or over TLS through
[tls](https://github.com/Ghoti-io/tls). It is the client counterpart of
[http-server](https://github.com/Ghoti-io/http-server), on the same layers.

## Layering

The Ghoti.io network libraries are built in four layers:

1. **Operating-system primitives** in
   [cutil](https://github.com/Ghoti-io/cutil): sockets, the event loop, and the
   system resolver.
2. **Codecs**, one library per protocol family, with no I/O: bytes in and bytes
   out, testable and fuzzable without a network. `http`, `tls` and
   [dns](https://github.com/Ghoti-io/dns) are codecs.
3. **The connection layer**, `net`: dialing, listening, byte streams,
   deadlines, memory accounting and TLS wrapping. It holds nothing specific to
   one protocol.
4. **Runtimes**, one per protocol and role, each a codec joined to `net`:
   `http-server`, `http-client` and
   [dns-client](https://github.com/Ghoti-io/dns-client).

A codec takes the bare protocol name, its runtimes take `<protocol>-server` and
`<protocol>-client`, and the connection layer has the one neutral name.

This library is layer 4, a runtime: the `http` codec joined to `net`.

The layering fixes what may depend on what. A codec never depends on `net` or
on a runtime, so it stays testable without a network. `net` never depends on a
runtime, so a resolver such as `dns-client`, which needs `net`'s sockets, plugs
into `net`'s resolver interface instead of being called by it. A runtime
depends on its codec and on `net`, and never on another protocol's runtime
except where its design says why.

## Standards

`tools/specs/SHA256SUMS` pins the texts this design and the code cite, and
`tools/specs/SOURCES` says where each comes from. `tools/specs/fetch.sh` puts them
in `.specs/`, which is not tracked. `make check-specs` compares that directory, or
the copy `GHCLI_SPECS_FROM` names, with the pins, and fails when there is none;
`GHCLI_SPECS_SKIP=1` leaves the check out and says so. A text is added with the code
that first follows it.

| Text | What it decides here |
| --- | --- |
| RFC 1035 | how long a host name and its labels can be |
| RFC 1928, 1929 | SOCKS5, and what a name and a password for it may be |
| RFC 3875 | why `HTTP_PROXY` is not read from the environment |
| RFC 3986 | how a URL is read, resolved and written |
| RFC 1952, 7932, 8878, 9659 | gzip, brotli, zstd, and the largest window of zstd in HTTP |
| RFC 6066 | the name a TLS client says it wants |
| RFC 6455, 7692, 8441 | WebSockets, their compression, and over HTTP/2 |
| draft-ietf-httpbis-rfc6265bis-22 | cookies; it is to replace RFC 6265 |
| RFC 6797 | hosts that want TLS (HSTS) |
| RFC 6750, 7616, 7617, 8187 | Bearer, Digest and Basic, and how Digest writes a name in Unicode |
| RFC 6761 | what `localhost` means |
| RFC 7541 | which fields HTTP/2 must not compress |
| RFC 9110, 9112, 9113 | HTTP, HTTP/1.1 and HTTP/2 |
| RFC 9111, 5861, 8246 | what may be stored and used again, when stale or not |
| RFC 9530 | which fields are about the content (its digests) |
| RFC 10008 | the method QUERY, and what a redirect does to it |
| RFC 10095 | what may not be sent without TLS |
| UTS #46, revision 35 | the ASCII form of a host in Unicode |

## Scope

- **Protocols.** The ones the suite's consumers need: HTTP/1.1, HTTP/2 and
  WebSocket, and HTTP/3 once a QUIC library exists.
- **Revocation of a server's certificate.** The evidence is fetched by
  [certificate-fetch](https://github.com/Ghoti-io/certificate-fetch), which
  `http-server` uses as well. Neither runtime depends on the other.
- **Proxies.** HTTP proxies, reached in the clear or over TLS, and SOCKS5 proxies, one or several
  in a row (*Proxies*, below). `net` opens the way through them.

Its protocol engines are its own. What it shares with `http-server` is the
codec, `http`: the server's engines are written for the server's role throughout,
and sharing them would make their insides public.

## Outside this library

A URL-driven front end that dispatches by scheme to several clients waits until
several clients exist.

## Dependencies

- `cutil`, for the allocator, the event loop, sockets and locks.
- `unicode`, for the ASCII form of a host.
- `http`, for the HTTP codecs.
- `net`, for dialing, connections, the pools they are kept in, the memory budget and
  fibers.
- `compress`, for the content codings.
- `chron`, for the date in a `Retry-After`.
- `security`, for the random part of a retry's delay, and for the hashes of Digest.
- `tls` and `certificate`, for the settings of TLS, the trusted roots and the client's
  own certificates.
- `certificate-fetch`, for the evidence that a server's certificate is revoked.

A library is declared as a dependency only once code here calls into it.

`make check-edges` enforces the declared list: an `#include` of another
Ghoti.io library, or a `NEEDED` entry for one, that is not declared fails the
build.

## What exists

- The result vocabulary, `GHCLI_Result`, with `ghcli_result_string`. It is the
  one every Ghoti.io library shares, in the same order; a code this library
  comes to need is added before `GHCLI_RESULT_COUNT`.
- The settings, `GHCLI_Limits` and `GHCLI_Timeouts` (*Settings*, below).
- The version: `GHCLI_VERSION_MAJOR`, `_MINOR`, `_PATCH`, `_STRING` and
  `_NUMBER` for the headers, and `ghcli_version_string` and
  `ghcli_version_number` for the linked library. The version and the symbol
  namespace token are generated from the Makefile, so the token in every
  exported symbol is the one that names the shared library, the pkg-config file
  and the install directory.
- `GHCLI_Allocator`, cutil's `GCU_Allocator` under this library's name, and
  `ghcli_allocator_default`.
- URLs, `GHCLI_Url` (*URLs*, below).
- The interface of the protocol engines, internal (*Engines*, below), and the engines of
  HTTP/1.1 and HTTP/2, each in a section of its own.
- The client, `GHCLI_Client`, and requests over either (*Requests* and *Which version*, below),
  in the clear or over TLS (*TLS*), on connections that are kept (*Connections*) and with
  retries (*Sending a request again*). `ghcli_fetch()` collects a small response, and
  `fiber.h` has calls that wait. `examples/get.c` uses it.
- What stands between a request and the exchanges it takes: *Redirects*, *Decoding* and
  *Authentication*.
- Proxies, by rules, by a function or as the environment says (*Proxies*).
- WebSockets, `GHCLI_WebSocket`, over either version (*WebSockets*).
- Cookies, `GHCLI_Cookies`, the list of public suffixes that they need, `GHCLI_Suffixes`, and
  the hosts that want TLS, `GHCLI_Hsts` (*Cookies* and *Hosts that want TLS*).
- A private cache, `GHCLI_Cache`, in memory or in a store of the application's (*The cache*).
- Unit tests of all of the above; fuzz harnesses for the URL reader,
  `tests/fuzz/fuzz_url.cpp`, the two engines, `fuzz_h1_client.cpp` and `fuzz_h2_client.cpp`,
  the decoding of content, `fuzz_decode.cpp`, challenges with the answers to them,
  `fuzz_challenge.cpp`, what comes from outside about proxies, `fuzz_proxy.cpp`, the rules of the
  cache and what its store gives back, `fuzz_cache.cpp`, cookies and
  hosts that want TLS, `fuzz_cookie.cpp`, and lists of public suffixes, `fuzz_suffixes.cpp`;
  and the gates `make test` runs.
- `make check-cookies` runs the cookie cases of the web platform tests, and those of the Public
  Suffix List, against a jar (`tools/oracle/cookies.mjs`). It is not part of `make test`,
  because it needs Node.js and cases that `tools/specs/fetch.sh` fetches. A case that the jar
  answers otherwise is listed with its reason in `cookies-known-differences.tsv`.
- `make check-cache` runs the client's cache under the tests of http-tests/cache-tests, as
  those of a private cache, through a small server that sends on what it is asked
  (`tools/oracle/cache_proxy.cpp`). It needs Node.js and the tests, which
  `tools/specs/fetch.sh` fetches. A required test that fails for a reason is listed with it in
  `cache-known-differences.tsv`.
- `make check-interop` runs the client against nginx, Apache httpd, Go's `net/http`,
  nghttpd, Caddy, httpbin, the test servers of OpenSSL and GnuTLS, and
  `http-server`'s echo example, and compares the redirects it follows with curl's. All but the last are in one image, built by
  `make interop-build` from pins in `tools/oracle/containers`. It is not part of
  `make test`, because it needs a container engine. It fails when the image is missing or
  is not as pinned, and after the servers are stopped it requires that a case of each
  fails.
- The library is compiled and linked with the hardening flags the compiler has,
  and `make check-harden` reads them back from what was built.
- `tools/check-defects.sh` plants one defect at a time and requires the test
  written for it to fail.

## Settings

`limits.h` holds how much a client may take in or hold, and how long it waits.
Every field is a `uint64_t`, as in `net`. Every wait ends and every quantity has a
bound, with three exceptions that have to be written `GHCLI_UNLIMITED`: the content
of a response, how much larger than its coded form it may be, and the time of a whole request. Zero is always refused, so it can be
taken for neither "none" nor "no limit".

`ghcli_limits_validate()` and `ghcli_timeouts_validate()` name the field they
refuse. They also refuse a limit above the one it is part of, because it could
never be the one reached.

| Limit | Default | Why |
| --- | --- | --- |
| `max_connections_per_key` | 6 | RFC 9112 section 9.4 asks for few; six is what browsers use |
| `max_connections` | 256 | about forty servers at six each |
| `max_waiting` | 1000 | a server that has stopped must not grow the queue without end |
| `max_response_head_bytes` | 64 KiB | what the codec allows; real heads are a few KiB |
| `max_response_fields` | 100 | what the codec allows |
| `max_interim_responses` | 8 | a server may send any number of 1xx (RFC 9110 section 15.2) |
| `max_content_bytes` | none | content is handed over as it arrives and not held |
| `max_decoded_ratio` | 100 | text rarely shrinks to less than a tenth, and what is made to exhaust a reader by thousands |
| `max_stream_buffered_bytes` | 256 KiB | keeps a fast connection busy between reads, and holds little for each response |
| `max_memory_bytes` | 256 MiB | the total, whatever the others add up to |
| `max_websockets_per_key` | 30 | each has a connection for hours, so they need another number than requests, which take turns |

| Time | Default | Why |
| --- | --- | --- |
| `pool_wait_ms` | 10 s | all connections in use and none coming free |
| `connect_ms` | 30 s | what `net` waits for a dial |
| `handshake_ms` | 10 s | what `net` waits for a handshake |
| `response_head_ms` | 60 s | a slow answer is common, a silent server is not worth more |
| `read_stall_ms`, `write_stall_ms` | 30 s | a transfer that has stopped, however long it has run |
| `expect_ms` | 1 s | many servers never send the 100, and the client may go on without it (RFC 9110 section 10.1.1) |
| `request_ms` | none | any value would cut a long download; the limits above end a dead one |
| `pool_idle_ms` | 60 s | servers commonly close idle connections about then |
| `connection_life_ms` | 30 min | a changed address is noticed |

The longest time is 2^31-1 ms, about 24 days, so that adding one to the clock cannot
wrap.

## URLs

`ghcli_url_parse()` reads an absolute `http:` or `https:` URL and
`ghcli_url_resolve()` a reference against one (RFC 3986 section 5.2). Both give a
`GHCLI_Url` whose parts have been checked, so whatever comes from it can go into a
request line, a `Host` field or a lookup as it is.

**Strict where another reader might disagree.** A URL that two programs read
differently is a way around the checks of one of them, so what is doubtful is refused
and not repaired:

- User information (RFC 9110 section 4.2.4), backslashes, controls, spaces, and a
  percent sign without two hex digits.
- A host name of anything but letters, digits, `-`, `.` and `_`. RFC 3986 allows more
  in a `reg-name`, but no name that can be looked up needs it. Names with `_`, and
  with `--` in the third and fourth places, exist and are let through.
- A host whose last label is a number, unless it is an IPv4 address in four plain
  decimal parts. Some resolvers read `127.1`, `0x7f.1` and `0177.0.0.1` as addresses,
  and a rule about addresses would not have seen one.
- `http:g`, which old readers took as the relative reference `g`.

**One spelling for one thing.** The scheme and the host are in lower case, an IPv6
address in its usual short form, an empty path is `/`, and dot segments are removed.
`%2e` counts as a dot there, because RFC 3986 section 6.2.2.2 makes them the same URL
and a server may decode it. Nothing else is changed: the case of the path, and which
of its octets are encoded, may matter to the server.

**`Location` gets one leniency**, `GHCLI_REFERENCE_LOCATION`: spaces and octets that
are not ASCII are percent-encoded in the path, the query and the fragment, because
servers send them so.

**An origin is scheme, host and port.** `example.com.` with its last dot is another
host than `example.com`: the two can resolve differently.

**A host in Unicode becomes the name the DNS has for it**, by UTS #46 in its
nontransitional form, as browsers do. The result then goes through the rules for a
name in ASCII, because the conversion can make an octet that ends a host, and can
make an address. Hyphens, `_` and a last dot are allowed as they are in ASCII names.
A name that is already ASCII is not converted, so a name that resolves is never
refused for a label that is not good Punycode.

## Engines

`src/engine/engine.h`, internal, is the interface of one connection's half of a
protocol: octets in, octets out, the time, one next deadline, and the requests. An
engine opens no socket and reads no clock, so all of it can be tested from memory.
HTTP/1.1 and HTTP/2 each have one, below, and `message.c` has what both do with a message of
`ghoti.io-http`. The tests of the common half use a protocol that follows a script.

What both versions need is once, in `engine.c`:

- **A request is judged before a protocol sees it.** The library writes `Host`,
  `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`,
  `Proxy-Connection`, `TE`, `Upgrade` and `Expect`, and refuses them from a caller. No
  field, method, authority or target can end its line early.
- **Every request that was begun gets exactly one end**, also when it is canceled,
  when its engine is destroyed, and when a protocol's code reports out of order,
  which ends it as an internal error. The stream is the caller's memory and may be
  freed in its end, so a report returns whether the stream is still there.
- **The end says whether the server acted on the request**: it did not, it may have,
  or it did. A client may repeat a request that is not idempotent only after the
  first (RFC 9110 section 9.2.2).
- **Content is counted before it is sent** against the declared length. Too much, or
  an end too early, is refused with nothing sent, so a mistake of the caller does not
  break the connection.
- **A TRACE carries no content and no secret**: its response is the request (RFC 9110
  section 9.3.8). `Authorization`, `Proxy-Authorization`, `Cookie` and any field marked
  sensitive are refused in one.
- **Trailers only after content of no declared length**, in both versions, because
  HTTP/1.1 has a place for them only after chunks.

## HTTP/1.1

`src/engine/h1.c`: one request at a time over one connection, with the codec of
`ghoti.io-http`. The two halves of an exchange go on at once, and the exchange ends
with the response.

**A connection is used again only if everything about the exchange was complete**: the
response was read to its end by its own framing and lets the connection live (RFC 9112
section 9.3), the whole request was written, and nothing followed the response. Octets
that answer no request end the connection. They would be read as the answer to the
next one. The same holds for octets that arrive after a request has begun and before any
of it was written; that request ends as not processed, so any request can be repeated.

**What was cut short is never whole** (section 8). A response that ends with the
connection is whole only if the end was a proper one, which over TLS means a
`close_notify` (section 9.8).

**A transfer coding other than `chunked` is an error.** None is offered in a `TE` field, so
a server may not use one (section 7). The codec would accept it and hand over the coded
octets.

**`Expect: 100-continue`** (RFC 9110 section 10.1.1): content waits for the 100, for a final
response, or for `expect_ms`. Another interim response is no permission. After a final
response no content is sent and the connection is closed, because the server may still
wait for what was announced. A 417 is reported as the response it is.

**An answer before the content is sent** stops the content if its status is 300 or more
(RFC 9112 section 9.5), and the head's report says so. That the connection will close
afterwards does not: it closes after both. Any
other answer does not: a server may answer while it reads, and stopping would cut the
content short. If the response is over before the content is, the request ends with it.

**To a server that last answered with HTTP/1.0** no chunks and no `Expect` are sent. Content of
unknown length is refused there.

**Content that is not read** stops the reading, at `max_stream_buffered_bytes`. At most
64 KiB of a request's content waits to be written; the rest waits with the caller.

**One wait is timed at a time**: writing (`write_stall_ms`), the 100 (`expect_ms`), the
response's head from the end of the request (`response_head_ms`; interim responses do not
make it later), and content (`read_stall_ms`). While the application is the one that has
not read or not sent, nothing is timed here. A request waiting for one of the server's
streams waits with those ahead of it; if none is ahead, because the server allows no
stream for now, the wait is bounded by `response_head_ms`.

**Canceling** drops a request that was not written at all. Otherwise the rest of the
response is read and dropped if its length is known, at most 64 KiB of it is left and it
comes within a second; if not, the connection is closed.

`CONNECT` is refused here: a tunnel is not an exchange.

## HTTP/2

`src/engine/h2.c`: up to 100 requests at a time over one connection, or as many as the server
takes if that is fewer, with the connection of `ghoti.io-http`. Requests are sent without
waiting for the server's settings (RFC 9113 section 3.4), and server push is refused.

**One unread response holds up no other.** The connection's credit goes back when octets
arrive and a stream's when the application has read them, so what is held is bounded for each
request by `max_stream_buffered_bytes`, which is announced as the window, and for all by the
client's memory budget.

**Requests with content take turns**, 16 KiB each. At most 64 KiB of one's content waits here,
as in HTTP/1.1.

**What the server did not act on is told as such**: a request that was never sent, one above
the last stream of a GOAWAY, and one refused with `REFUSED_STREAM` (section 8.7). Those can be
repeated whatever they are. Requests at or below the last stream of a GOAWAY go on, and
nothing new begins on that connection.

**The response ends the exchange**, as in HTTP/1.1. If the request's content is not all sent,
the stream is reset. An answer before the content is sent follows the same rule as there.

**A canceled request is reset**, and the connection goes on.

**A connection on which nothing came for 15 seconds is asked** with a PING before a request is
sent on it, and closed if no answer comes in 5. Until the answer nothing was sent, so whatever
the request is, it can go elsewhere.

**A field marked `sensitive` is never put into the compression's table**, here or by a proxy that
passes it on (RFC 7541 section 7.1.3), so its value cannot be guessed from the size of other
requests.

**The times are those of HTTP/1.1**, for each request, and `write_stall_ms` for the connection as
well. A request that waits for its turn among the streams is not timed: those ahead of it are.

**A connection error ends every request on it**, each with what is known of whether it was acted
on. Floods of control frames, empty frames and interim responses end the connection or the
request at `ghoti.io-http`'s limits, and nothing is read while the server does not take what this
end answers.

**A connection serves one origin.** RFC 9113 section 9.1.1 allows a client to send requests for
another origin on it when the certificate and the address fit. This one does not.

## Which version

`protocol` in a client's settings or a request's options says what may be spoken.

| `protocol` | Over TLS | In the clear |
| --- | --- | --- |
| `GHCLI_PROTOCOL_ANY`, the default | `h2` and `http/1.1` are offered, and the server chooses | HTTP/1.1 |
| `GHCLI_PROTOCOL_HTTP1` | only `http/1.1` is offered | HTTP/1.1 |
| `GHCLI_PROTOCOL_HTTP2` | only `h2` is offered | HTTP/2 at once |

**HTTP/2 asked for is never changed to HTTP/1.1 quietly.** Without `h2` in the server's answer the
request fails before any of it is sent. In the clear nothing can be negotiated, so HTTP/2 there is
for a server that is known to speak it (RFC 9113 section 3.3).

**A server that says `HTTP_1_1_REQUIRED`** gets the request again over HTTP/1.1, and its origin is
remembered for as long as the client lives, so the next request goes there directly. The last 1,024
such origins are kept. A request that asked for HTTP/2 fails with the server's code instead.

## Requests

`src/client/request.c` is a request from its start to its end. It waits for a connection,
begins on it, and may do so again.

**A request is told exactly one end**, from its loop, and nothing is told from inside
the start, the cancel or the release. A failure found at once is told on the loop's next
turn. The end says what went wrong (`GHCLI_Cause`), how far the request had come
(`GHCLI_Phase`), whether the server may have acted on it (`GHCLI_Processed`), which
limit or time limit it was, and what `net` said of connecting.

**Threads.** A client can be used from any thread, and its requests can be on any number of
loops. A request belongs to the loop it was started on; its cancel and its release can
come from any thread. They set a flag under the request's lock and post one record to the
loop, which allocates nothing and so cannot fail for want of memory. Nothing begins
after a release: the callbacks look at it first.

**Counts.** The application's handle, the run from start to end, a posted record and a
timer hold one count each, and the last frees the request. A client refuses to be
destroyed while a request or a connection is left.

**Calls inside calls.** The application may consume, send, cancel, release and start other
requests from a callback. Each way into a request is counted, and only the outermost one
moves octets, sets the timer and takes the request apart, so nothing is freed under a call
that is using it.

**Memory** is taken from one budget for each client, `max_memory_bytes`, and what a server can
make a request hold is bounded: the engine's `max_stream_buffered_bytes`, what `net` hands over
in one read, and what `net` holds while reading is paused. Reading stops there, and the
server waits.

**`ghcli_fetch()` has no default for how much it holds**, and refuses 0. A default that is right
for one program is a hole in another.

**`User-Agent`** is this library's name without a version, which would tell a server which
defects a program has. A request's own replaces it, and an empty one leaves it out.

## Connections

`src/client/link.c` joins an engine to a connection of `net`: the engine knows the
protocol and has no socket, and the connection has the socket and knows no protocol. A
link belongs to its place in a pool and never to a request.

`src/client/lane.c` has one of `net`'s pools for each loop that requests are started on,
made with the first and gone when nothing is left in it. The pools of a client share its
`max_connections` and `max_waiting`. A lane's pool decides who gets which connection;
`net`'s design document has its rules.

**What a connection is shared by.** Requests for the same scheme, host and port, with the
same TLS settings, client certificate and choice of version, by the same proxies, under the same address
rule. The rule is part of it because a request that may only reach public addresses must not ride on a connection
that another one made to a private address.

**When a connection is not used again.** For HTTP/2, a GOAWAY, an error of the connection or the
end of the stream numbers. For HTTP/1.1, its response said so or was HTTP/1.0 without
`keep-alive`, or ended with the connection; octets came after the response, which would
be read as the next one's; or the response was given up with more left than is worth
reading. HTTP/1.1's engine knows all of these, and says that it has no room.

**Requests that start together** share the first connection if it turns out to be HTTP/2. While the
first dial goes on, those behind it wait for it up to 300 ms, and then dial for themselves, so a slow
handshake does not hold them for its whole length. Where only HTTP/1.1 is possible nobody waits.

**How long one is kept**: `pool_idle_ms`, and for new requests no longer than
`connection_life_ms`. A `Keep-Alive: timeout=` makes the first shorter and never longer,
by a second less than it says, or by half when it says two or less. The field is in no
current standard, and servers send it; a connection that is kept past it fails the request
that is put on it. Closing is in order, with a `close_notify` over TLS and a FIN.

**A connection outlives the request it was opened for.** When that is canceled, the dial goes
on, for the next request in turn or as an idle connection. It is closed when something
else needs its place.

**Destroying a client** lets its idle connections go, each on its own loop. A loop that is
destroyed first takes its connections with it.

## Sending a request again

`src/client/retry.c` decides, from facts and with no clock or socket of its own. Unasked, a
request is repeated only where that cannot do harm:

| What happened | Sent again |
| --- | --- |
| It was not acted on: the connection ended before the request was sent, or the server refused the stream | any request |
| A connection that was kept ended, and no octet of a response came | an idempotent request, once, on a new connection |
| 408 on a connection that was kept | the same |
| 421 | any request, once, on a new connection |
| 417 to the library's own `Expect` | any request, once, without it |
| `HTTP_1_1_REQUIRED` on a stream with no response | any request, over HTTP/1.1 (*Which version*) |

It is sent three times at most. The retry after an unclear failure is not followed by
another of its kind, as RFC 9110 section 9.2.2 has it, and it goes to a new connection
because one that was kept as long is as likely to be dead. A failure on a connection that
was new is told: nothing says that the next would go better.

**Idempotent** are the methods for which IANA's registry says so. `idempotent` in a request's options says so of
another, and `once` keeps any request from being repeated.

**By a policy**, off unless it is given a count, the statuses it names are repeated, 429 and 503
unless it says otherwise, and of idempotent requests only. The delay is random below a bound that
doubles, and at least what a `Retry-After` asks. If that is more than the policy's longest
delay, or than the request has left, the response is told at once. In one minute a client's
retries by policy are at most ten and a tenth of its requests, so a server that is failing
gets little more than its usual load.

**Content** that was given as bytes, or of which none was taken, can be repeated. What the
application streams can be only if its `on_rewind` goes back to the start.

**The application is told of the last attempt only**: no head, content or end of the others,
though interim responses are told as they come. `processed` in the end is the worst of all
attempts, so a request that may have been acted on is never told as one that was not.

## Early data

A request may go in the first flight of a resumed TLS 1.3 connection, before the
handshake is over (RFC 8446 section 2.3). Whoever records it can send it again, so it is
off unless a request asks (`early_data`), and even then only for a safe method without
content, to an `https:` server that is not reached by handing the request to a proxy
(RFC 8470 section 4). `GHCLI_EARLY_ANONYMOUS` also keeps back a request that says who is
asking: one with credentials or a cookie, or on a session made with a client certificate.

**The engine exists before the connection is open.** The session says which protocol the
server chose last time, and the request is written for that one. What `tls` takes early is
kept until the handshake says what became of it. Refused, it is written again as ordinary
data on the same connection. The request has to reach the new connection before the server's
answer is read, so the pool is served at once (`gnio_pool_serve`) and not on the loop's next
turn. If the server now chooses another protocol, the bytes are
wrong for it: the connection is closed and the request sent again, the handshake first.

**425 (Too Early)** is answered by sending the request again after the handshake
(RFC 8470 section 5.2), once. A request with no room in the server's early allowance, or
on a session that permits none, goes after the handshake without being told apart.
`GHCLI_Attempt.early` says that some of a request went early.

**The offer is made only for a request that may go early**, so a server is never told that
early data was accepted on a connection for one that may not, or that answered 425 before.

## Redirects

`src/client/redirect.c` decides, from the status, the method, `Location` and the settings, and has
no state. Up to ten are followed for a request (RFC 9110 section 15.4), and the application is told
of the last response only. `GHCLI_End.redirect_stop` says why a redirect was told and not followed.

| Status | The method after it |
| --- | --- |
| 301, 302 | a POST becomes a GET unless `keep_post` is set; any other stays |
| 303 | GET; HEAD stays |
| 307, 308 | stays |

**300 and 304 are not followed**: the first asks for a choice, and the second is about a copy the
application has. More than one `Location` is not followed, because it is not known which is meant.

**What a place was trusted with stays with it.** At another origin, another port included, these are
dropped: `Authorization`, `Proxy-Authorization`, `Cookie`, `Referer`, `Origin`, every field marked
`sensitive`, the credentials of a store, and the client's certificate. They stay dropped if the
request is led back, since the other origin then chooses what they are used for.

**A place is judged as the first one was**, by the address rule and by `allow`. A place that is
refused ends the request with `policy`, rather than looking like the last response. From `https:` to
`http:` is not followed unless that is allowed.

**A method that loses its content loses the fields that were about it.** Content that is sent again
has to be repeatable, as for a retry; if it is not, the redirect is the response.

**The connection is kept** if what is left of the redirect's content is short, as after a cancel.

## Decoding

`src/decode/decode.c` undoes a response's `Content-Encoding`: gzip, deflate, br and zstd, which a
request asks for in `Accept-Encoding`. The application gets the content and never sees that it was
coded, but for `GHCLI_Head.decoded`. The fields are told as they came, so `Content-Length` and a
strong `ETag` are then those of the coded form.

**A request that says something of codings itself gets what comes as it is**: one with an
`Accept-Encoding` or a `Range` of its own, or with `as_sent`. So does a 206, of which only a part of
the coded form may be there, and a response with an unknown coding or more than two.

**Small content that becomes large ends the request.** `max_content_bytes` counts what was decoded,
and `max_decoded_ratio` bounds how much larger than its coded form that may be, once it is past
1 MiB. Both are looked at while it is decoded. zstd's window is bounded at 8 MiB (RFC 9659).

**It is whole or an error.** Content that ends inside its coding fails, and so do octets after its
end; several gzip members or zstd frames in a row are one content, as their formats say. `deflate` is
taken with its zlib wrapping and without, as servers send both. No content at all is taken for empty
content.

**An application that does not read stops the decoding**, and with it the reading: what waits is
the coded form, and one piece of what came of it.

## Authentication

`src/auth`: `challenge.c` reads `WWW-Authenticate`, `digest.c` computes, and `credentials.c` is the
store, with who may be told what. `request.c` calls it before a request goes and when a 401 comes.

**One answer to a 401**, with the strongest scheme it offers that the store has something for. Then
the next 401 is the response, except that a Digest nonce which the server calls aged is answered once
more. When the store has nothing, `on_challenge` may give credentials for that one request; it is
asked once.

**The order** is Digest with SHA-512-256, Digest with SHA-256, Bearer, Basic, Digest with MD5. In the
clear, MD5 comes before Basic. MD5, and Digest without `qop`, need `allow_old_digest`, because a
password can be searched for in what they send (RFC 7616 section 5).

**What was accepted is sent unasked** where the challenge said that it belongs: for Basic at and below
the directory it was asked for in (RFC 7617 section 2.2), for Digest what `domain` lists or the whole
origin, with a count that goes up. What was refused is not sent unasked again.

**A server that says who it is has to prove it.** An `Authentication-Info` with a wrong `rspauth`
fails the request.

**`auth-int` is used only if it is all that is offered**, and for content whose octets are there from
the start.

**Names in Unicode** are normalized to NFC, as RFC 7616 and RFC 7617 ask, when the server says that it
reads UTF-8.

**No secret goes in the clear** (RFC 10095): a request that carries one to `http:` fails before a
connection is made, with `insecure`. Excepted are this machine, and origins that the client's
settings name.

**Digest with SHA-512-256 is the hash of that name in FIPS 180-4**, which has initial values of its
own. The example in RFC 7616 section 3.9.2 was computed with SHA-512 cut short, and does not
agree.

**A redirect to another origin ends the use of the store for the request.**

**A proxy's 407 is answered by the same rules**, from the proxy's own credentials and never from the
server's (*Proxies*).

## Proxies

`src/proxy`: `chain.c` reads what a proxy is and keeps them in a row, `rules.c` says which URL goes by
which, `connect.c` is the CONNECT exchange, with no socket, and `way.c` makes `net`'s route of them.
`net` dials the first proxy, runs the exchanges, and hands over a connection to the far end.

**Which one.** `proxy` is one chain for everything, and `choose_proxy` a function that is asked for
each URL, redirects included. `ghcli_proxy_rules_choose()` is such a function. Its rules come from
settings or from the environment, `http_proxy`, `https_proxy`,
`all_proxy` and `no_proxy`, and the environment is read only when a program asks for that. `HTTP_PROXY`
in capitals is not read: in a CGI program anyone who sends a `Proxy:` field sets it (RFC 3875 section
4.1.18). A variable that is empty means no proxy.

**This machine is never reached by a proxy** under rules: `localhost`, the names under it and the
loopback addresses. A proxy has a `localhost` of its own.

**`https:` is a tunnel.** The proxy sees a host and a port, and TLS is with the server. **`http:` is
handed to the last proxy of a chain when that is an HTTP one**, as RFC 9112 section 3.2.2 has it, and
is a tunnel through SOCKS5. A client that is set to HTTP/2 alone tunnels it as well.

**A name is looked up by the proxy**, SOCKS5 included, so that nothing about where a request goes
reaches the local resolver. `socks5:` and `socks5h:` are the same here.

**Trust.** What a proxy says in place of a tunnel is never the server's response, since it would
come with an `https:` URL's authority: the request fails with `proxy-refused` or `proxy-auth`, and the
report has the proxy's status, fields and up to 64 KiB of its content. A 407 from inside a tunnel is the
server's own response. A 407 that cannot be answered for an `http:` URL fails the request too.

**Credentials for a proxy** are sent when it asks, or at once if they are marked so. They go to the
proxy and into no tunnel. They go in the clear to a proxy that is reached so, because the program named
that proxy together with them; the rule about secrets without TLS is about where a URL leads. A request
cannot have a `Proxy-Authorization` field of its own, which might reach a server. TRACE carries none,
since it is sent back.

**A proxy that closes after its 407** is dialed again, no more than twice for each proxy in the chain,
within the one time for connecting.

**TLS with a proxy** has the client's settings without its certificates, which are for servers;
`proxy_tls` gives other settings. It is not resumed.

**An address rule cannot see past a proxy**, which looks up the name itself. So a request under a rule
fails with `policy` when it would go by one, unless `proxy_past_rule` says that the proxy is trusted
to decide. A URL that has an address for its host is judged even so. The proxies' own addresses are
not judged: the program named them, and they are often private.

**A connection is used again** only for requests that go by the same chain, and one on which requests are
handed to a proxy never has a tunnel's place. A client remembers the routes of 64 chains.

**Left out.** SOCKS4, which has no way to say IPv6; SOCKS5's BIND and UDP ASSOCIATE; GSSAPI; SOCKS5
over TLS; and automatic configuration by a script, which would need an interpreter of one.

## WebSockets

A WebSocket is a request that ends its life as an exchange when the server agrees to switch, and
goes on as a tunnel: octets both ways until either side ends. So it has everything a request has
before that, the proxies, the trust, the address rules, the answer to a challenge and the retries,
and nothing of a response after it, the total time and the retries included. The frames, the
closing handshake and the clocks are `http`'s session. `websocket.c` moves octets between the two.

**The answer is checked before anything is sent or told** (RFC 6455 section 4.1): the accept value
made from this attempt's key, and that no subprotocol or extension was chosen that was not
offered. An answer that is wrong ends it without a word to the server, which is no WebSocket
server. Any other status is told, with its fields and up to 64 KiB of its content.

**A redirect is not followed.** The RFC leaves it to the client. What is behind one is another
server that would be sent the application's messages for as long as the connection lasts.

**One at a time** is opened to a place in HTTP/1.1, as section 4.1 has it, so that a page cannot use
its readers to flood a server with handshakes. The section counts by address, which is not known
before a name is looked up and a connection made, so a turn is taken twice: by the host and port
before anything is done, and by the address that was reached before the handshake is sent. Two names
of one server may so connect at the same time, and only one asks. Through a proxy the address is
not known, and the name decides. Whoever waits gives its connection back, and waits
no longer than `pool_wait_ms`. A turn ends with any answer or failure, and while a retry is
waited for.

**Over HTTP/2** (RFC 8441) it is one more stream, and needs no turn. It goes that way when a
connection is there whose server said that it takes them. It is not asked of a server that did not
say so, and no connection is opened to find out, since most servers do not take them and a second
one would follow. A request that insists on HTTP/2 waits for the server's settings and fails if
they do not have it.

**Compression** is offered only when asked for, and then with `client_max_window_bits`, so a
server that keeps small windows can ask for one (RFC 7692 section 7.1.2.2). A message in more than
`max_fragments` frames ends the WebSocket as one over `max_message_bytes` does: a frame of one octet
costs as much work as a large one.

**Connections of their own.** One in HTTP/1.1 is never used again, so `max_websockets_per_key` counts
them apart from those that requests share. `max_connections` counts both. The first may be larger
than the second: which of the two holds is then the second.

**The end.** The server closes the connection first (section 7.1.1), and is given `close_ms` for its
Close and as long again for the connection. An HTTP/2 server ends the stream, and one that does not is
reset after `close_ms`. An end that both sides agreed on stays good however the connection then
goes. Without a Close it is `cut`, with 1006 as its code.

**Pace.** One message is told at a time, and the next is read when the callback returned, or when
reading was resumed. While nothing is read, the server is not timed either: its pings and its Close
would be among what waits. What is sent waits here up to `max_output_bytes`; more is not taken, and
`on_room` says when to go on, or that nothing can be sent any more. Pausing stops the reading of
frames and not only the telling of messages, so that an answer given in parts is whole before the
server's Close is seen.

**Compression is off** unless asked for. It lets whoever chooses part of a message and sees its length
learn the rest.

**Left out.** Extensions other than permessage-deflate, and messages kept for a connection that is made
again: what the server had is known only to the application.

## Cookies

`src/state/cookies.c` is a jar, which is there only when a client is given one. Several clients
may share it. It follows the draft step by step: reading a field (section 5.6), dates in their
loose form (5.1.1), what is kept (5.7) and what goes with a request, and in which order (5.8).

**When.** `Set-Cookie` is taken from every final head, those of redirects, of challenges and of
answers that are tried again too, and not from a 1xx, from trailers, or from a proxy that refuses a tunnel.
A `Cookie` field is made for every exchange, so what a redirect sets goes with the request it leads
to. One that the caller wrote is sent alone, and what the jar has is not added to it. When there
is no memory for a cookie the request fails: one that is silently missing would look like a
server's mistake.

**Public suffixes.** A jar needs a list, or it has to be said that there is none
(`without_suffixes`): forgetting it would let `co.uk` set cookies for every company below it.
Without a list, a cookie with a `Domain` is kept for the very host that set it. The library has no
list of its own, because one that is built in is as old as the program.

**Who caused a request.** `SameSite` is about that, and a library cannot know. `site` in a
request's options names the page or program, and `navigation` says that a page is opened. When
nothing is said the request is as one that a person typed in, so every cookie goes. After a
redirect it is the URL that is asked then that counts, and not those before it, as section 5.2 has it.

**Room.** 3,000 cookies in all and 50 of a domain. The expired go first, then those of a domain
that has too many, and then the longest unused; of each kind those without `Secure` before those with it.

**Where browsers and the draft differ.** Where the browsers agree with each other, the jar does as
they do, and each time that is the stricter: a `Domain` that is a dot alone is refused; a `__Host-`
cookie has to say `Path=/`, where the draft would let an empty one do; and the prefixes `__Http-` and
`__Host-Http-`, which only the draft that comes after has, promise that no script set the cookie.
Left out are partitioned cookies, which are not in the draft, and "Lax-allowing-unsafe" (section
5.6.7.2), which a user agent may have for a while, and which sends a new cookie without `SameSite`
with another site's POST.

**Secrets.** What a cookie says is overwritten when it goes, and is in no report. A saved jar has
all of them in the clear, which `cookies.h` says.

## Hosts that want TLS

`src/state/hsts.c` holds the hosts whose `Strict-Transport-Security` field said so (RFC 6797). A
client has a store of its own unless it is given one, or told `without_hsts`. An `http:` or `ws:`
URL of such a host becomes `https:` or `wss:` before anything is sent, and before a redirect is judged; port 80
becomes 443 and any other stays (section 8.3). Without TLS in the client such a request fails:
sending it in the clear is what the host asked to be protected from.

The field counts only over TLS, never from an address, and only the first of several (section
8.1). A name with a dot at its end is the same as without. There is room for 10,000 hosts, and the
oldest goes first. There is no list built in; `ghcli_hsts_add()` and loading do what one would.

Both stores are saved and loaded through a callback, as text whose first line has its version. Text
that is not as it was written is refused whole, with the number of the line.

## The cache

A client has no cache unless it is given one, `GHCLI_Cache`, which several clients may share. It
is a private cache in the sense of RFC 9111: it keeps what is marked `private`, and takes no
notice of `s-maxage` or `proxy-revalidate`. `src/cache/rules.c` holds what the texts say, as
functions of fields and times; `src/cache/store.c` the store in memory; `src/client/cached.c` what
a request does with them.

**What is stored** is a response to GET that came whole, with its content as it came, still coded,
so that each request has it decoded under its own limits. 206 is not stored. Nothing is stored for
a request with `no-store`, and nothing that could never be used or asked about.

**What is used.** A fresh one is told to the request without anything being sent, and
`GHCLI_End.cache` says so. A stale one is asked about with `If-None-Match` and
`If-Modified-Since`; a 304 about it makes it new, and a 304 about another asks for all of it. It
is used stale where the request says `max-stale`, while the server is asked behind it where the
response says `stale-while-revalidate`, and in place of an error (500, 502, 503, 504, or no
answer) where `stale-if-error` or its freshness allows. `only-if-cached` without one that serves
ends with a 504 made here.

**What is left alone.** A request with content, with credentials of its own, with conditions or a
range that the caller wrote, and a tunnel, neither use the cache nor fill it.

**Whose it is.** A response that was asked for with `Authorization` is used for that value of it
only, and one asked for without for requests without. A client with credentials or certificates
of its own uses only what it stored itself, since what it is told may depend on who it is.
`Vary` is compared with the fields as they were sent, `Host` and the jar's `Cookie` included.

**What does not count twice.** The fields of a stored response are told as they were, but its
cookies, its `Strict-Transport-Security` and its challenges are not acted on again.

**Changes.** A successful request with an unsafe method removes what is stored for its URL, and
for a `Location` or `Content-Location` of the same origin (section 4.4). Removing is not a
promise against other caches, or against a response that is on its way.

**The store.** In memory, the least recently used goes first, and what is removed is overwritten.
A store of the application's is a table of functions that may answer later, on the loop of the
request; what it is given holds what servers sent to the user, in the clear. What it gives back is
read as anything from outside is. Trailers are not stored.

## Where a request may go

A client has an address rule, `net`'s `GNIO_AddressRule`, and a request can have one too. **A
request's can only be stricter**: what applies is what both allow. It is judged for each
address before any is connected to, whether the host was a name, an address or `localhost`,
and one refused address refuses the name in both families. The connection is made to an
address that was judged, so a name that answers differently the next time gains nothing. The
cause is `policy`, apart from a lookup that failed.

**The default allows every address.** Most clients are made to talk to servers their own
configuration names, and those are often private. A program that fetches URLs others chose
sets a rule of zero, which allows public addresses only; the header says so where the
setting is, and `examples/get.c` does it.

`GHCLI_ClientConfig.allow` judges the URL before that, for a rule by host or port. It cannot
say where a name leads.

**`localhost`, and every name under it, is this machine** (RFC 6761 section 6.3): `::1` and
`127.0.0.1`, without a lookup, and then judged like any address.

What this does not see: an address behind a NAT64 prefix of the network's own, which nothing
in the address tells apart from any other.

## TLS

`https:` is HTTP over TLS 1.3 or 1.2, with the version chosen by ALPN (*Which version*). The settings
are `GHCLI_TlsSettings`, in `tls.h`.

**No setting skips a check.** Such a setting is found, copied and shipped. A program that
talks to a server under a private authority, or a test to its own, trusts that authority's
root and has every check. The server is checked against the host in the URL (RFC 9110 section
4.3.4), `localhost` and addresses included.

**The system's roots are the default**, and are read once, when the client is made. A system
without any that can be read fails the making of the client, with a sentence that says so,
rather than every request later. A client without TLS (`GHCLI_TLS_NONE`) needs none, and
refuses `https:` when the request is made. The roots come from the application's allocator and
not from the client's budget, since how many there are is not a request's doing.

**Each failure of a certificate has its own cause**: the wrong name, expired, not yet valid,
no trusted issuer, revoked, not checked, invalid, or refused by the application's own check
(`peer_policy`, which runs last and can only refuse). Anything else is `tls`, and
`GHCLI_End.tls` has the failure, the alert sent and the alert received. A failed handshake
means that nothing of the request was sent (`GHCLI_PROCESSED_NO`). A TLS 1.3 server refuses a
client's certificate after the client believes the handshake is over, so that failure can come
once the request has gone, and is then `GHCLI_PROCESSED_MAYBE`.

**A certificate of the client's is for a host and a port**, or for the names one label below
one, and there is no way to say every server: each server that asks for a certificate learns
who is asking. An endpoint of `net` is made for each identity, and one for none, so neither a
certificate nor a session made with it can reach another origin's connection. A server may ask
after it has seen the request, which HTTP/1.1 has room for (RFC 9846 section 4.7.2). In HTTP/2 that
ends the connection (RFC 9113 section 9.2.3), as does a renegotiation of TLS 1.2 (section 9.2.1): a
server that has to ask there says `HTTP_1_1_REQUIRED`.

**The suites HTTP/2 prohibits** (RFC 9113 appendix A) cannot be negotiated, because every TLS 1.2
suite `tls` has is ephemeral and authenticated encryption.

**Sessions** are kept in memory to resume with: two for an origin and identity, and
`max_sessions` in all, the oldest dropped first. A TLS 1.3 ticket is used once, so that two
connections cannot be linked by it (RFC 9846 appendix C.4); a TLS 1.2 session serves again. A
resumed handshake checks no certificate, so `net` ties a session to the settings it was made
under, and here a failure of TLS forgets those of its origin. They are never written out.

**Revocation.** What a server staples is asked for and checked, and a certificate shown to be
revoked is refused. What nothing says anything about is accepted by default, as browsers do,
and reported in `GHCLI_End.tls.revocation`; `GTLS_REVOCATION_HARD` refuses it. Fetching what
is missing is off by default, because it tells the certificate's authority who visits what,
and the handshake waits for it. The fetched URLs come from the server's certificate, so they
may go to public addresses only, whatever the client's own rule is. The answers are kept for
the client's other connections. The time of a fetch has to be below the handshake's, which goes
on meanwhile, or the handshake would always end first.

**The versions, suites and groups** are `tls`'s defaults, with TLS 1.2 allowed.
`ghcli_tls_nist_preset()` sets what NIST SP 800-52 Rev. 2 recommends.

**After a failure of TLS** the socket stays for up to two seconds, so that the server can read
the alert, and `ghcli_client_destroy()` refuses until it has gone.

## Conventions the code will follow

- **Results.** A function that can fail returns `GHCLI_Result`; zero is
  success. Output parameters come last and are written only on success, and on
  failure nothing is left allocated for the caller to free.
- **Allocation.** Everything allocated for a caller goes through the allocator
  the caller gave, NULL meaning `ghcli_allocator_default()`, and is freed by
  the matching `_free` or `_destroy`. Nothing calls `malloc` directly.
- **Limits.** Every quantity a peer or an input can make unbounded gets a cap
  in `GHCLI_Limits`, set by `ghcli_limits_default()`. Exceeding a cap is
  `GHCLI_ERR_LIMIT`, never a silent truncation.
- **Threads.** An object is used from one thread at a time unless its header
  says otherwise.
- **Names.** Every public type, function and macro starts with `GHCLI_` or
  `ghcli_`, and every exported symbol is renamed into the version namespace in
  `namespace.h`.

## What a client says about itself

A request reports its timing and its octets in its end, and every time it was sent in
`on_attempt`. `on_sending` takes the trace it belongs to, for `traceparent` and `tracestate`.
Only numbers are reported: no URL, field or content is in an attempt or in a client's counts,
so both can be logged as they are. An application that logs a URL has it from
ghcli_request_url() and decides what of it to keep.

ghcli_client_stats() reads the counts, from any thread:

<!-- counters -->
| Member | Counts | Does not move for |
|---|---|---|
| `requests` | requests that a loop took up | one that was made and never started; a cache's own question |
| `ended` | those that are over | one that is still under way |
| `causes` | ends, by cause; `GHCLI_CAUSE_NONE` is a whole response, of any status | an attempt that was followed by another |
| `cache` | ends, by what a cache had to do with them | a question that a cache asks on its own |
| `cache_checks` | questions asked behind a stale response | a question that a request waits for |
| `attempts` | heads that were sent | a connection that could not be made |
| `retries` | times sent again at the same place: a failure, a status, a challenge | a redirect |
| `redirects` | redirects followed | one that is not followed |
| `content_sent` | octets of request content taken | a request without content |
| `content_received` | octets of content from servers, as they came, of requests that are over | what a cache gave |
| `content_told` | octets of content given to applications, decoded | a redirect's content |
| `connections_opened` | connections made | a connection that is used again |
| `connections_failed` | connections that could not be made | an answer that says no |
| `connections_reused` | times a request got a connection that had served | the first use |
| `connections_open` | now | a connection that could not be made |
| `connections_idle` | now, of those | one with a request on it |
| `connecting` | now | one that is made |
| `waiting` | requests waiting for a connection, now | one that has a connection |
<!-- /counters -->

## Draining and new settings

ghcli_client_drain() finishes a client. What has not been sent is not sent: a request that
waits for a connection, a turn or a retry ends with `GHCLI_CAUSE_DRAINING`, and so does one
started afterwards. What has been sent may have been acted on, so it gets until the deadline,
and one canceled then says that it may have been processed. A WebSocket is closed with 1001.
Cache questions that nothing waits for are canceled. When the last request is over the idle
connections are closed, HTTP/2 ones with GOAWAY.

ghcli_client_configure() replaces all of the settings at once. A request holds the ones it was
created with until it is over, so one exchange never goes by two sets of rules. A connection
belongs to the settings that made it: a later request does not take it, so that new TLS
settings, proxies and limits hold for everything asked afterwards. An old one is closed when
it has nothing left to do. Where the client has credentials or a certificate of its own,
what was cached before is not given out afterwards: it may have been for who the client was
then.

What is stored or counted for the client as a whole (the cache, cookies, HSTS, credentials and
the bounds on memory, connections and waiting requests) cannot be replaced while it runs.

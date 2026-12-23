# HTTP Client: design

**Status:** design. *What exists*, *Settings*, *URLs*, *Engines* and
*HTTP/1.1* describe the code. The rest
describes what is planned, and none of it is implemented yet.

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
| RFC 3986 | how a URL is read, resolved and written |
| RFC 9110, 9112, 9113 | HTTP, HTTP/1.1 and HTTP/2 |
| UTS #46, revision 35 | the ASCII form of a host in Unicode |

## Scope

- **Protocols.** The ones the suite's consumers need: HTTP/1.1, HTTP/2 and
  WebSocket, and HTTP/3 once a QUIC library exists.
- **Revocation of a server's certificate.** The evidence is fetched by
  [certificate-fetch](https://github.com/Ghoti-io/certificate-fetch), which
  `http-server` uses as well. Neither runtime depends on the other.
- **Proxies and pooling.** SOCKS5 and HTTP CONNECT proxies and connection
  pooling come through `net`, which is planned to grow them with the first
  client that needs them.

Its protocol engines are its own. What it shares with `http-server` is the
codec, `http`: the server's engines are written for the server's role throughout,
and sharing them would make their insides public.

## Outside this library

A URL-driven front end that dispatches by scheme to several clients waits until
several clients exist.

## Dependencies

It depends on `cutil` today, for the allocator. A library is declared as a
dependency only once code here calls into it, so each of these is added by the
commit that first does:

- `tls`, for TLS on the connections it opens.
- `net`, for dialing, connections and deadlines.
- `http`, for the HTTP codecs.
- `certificate-fetch`, for the evidence that a server's certificate is revoked.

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
- The interface of the protocol engines, internal (*Engines*, below), and the HTTP/1.1
  engine (*HTTP/1.1*). Nothing connects them to a socket yet.
- Unit tests of all of the above; fuzz harnesses for the URL reader,
  `tests/fuzz/fuzz_url.cpp`, and the HTTP/1.1 engine, `tests/fuzz/fuzz_h1_client.cpp`; and the gates `make test` runs.
- The library is compiled and linked with the hardening flags the compiler has,
  and `make check-harden` reads them back from what was built.
- `tools/check-defects.sh` plants one defect at a time and requires the test
  written for it to fail.

## Settings

`limits.h` holds how much a client may take in or hold, and how long it waits.
Every field is a `uint64_t`, as in `net`. Every wait ends and every quantity has a
bound, with two exceptions that have to be written `GHCLI_UNLIMITED`: the content
of a response and the time of a whole request. Zero is always refused, so it can be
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
| `max_stream_buffered_bytes` | 256 KiB | keeps a fast connection busy between reads, and holds little for each response |
| `max_memory_bytes` | 256 MiB | the total, whatever the others add up to |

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
HTTP/1.1 is written (*HTTP/1.1*, below) and HTTP/2 is not. The tests of the common half
use a protocol that follows a script.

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

**An answer before the content is sent** stops the content if its status is 300 or more, or
if the connection will close (RFC 9112 section 9.5), and the head's report says so. Any
other answer does not: a server may answer while it reads, and stopping would cut the
content short. If the response is over before the content is, the request ends with it.

**To a server that last answered with HTTP/1.0** no chunks and no `Expect` are sent. Content of
unknown length is refused there.

**Content that is not read** stops the reading, at `max_stream_buffered_bytes`. At most
64 KiB of a request's content waits to be written; the rest waits with the caller.

**One wait is timed at a time**: writing (`write_stall_ms`), the 100 (`expect_ms`), the
response's head from the end of the request (`response_head_ms`; interim responses do not
make it later), and content (`read_stall_ms`). While the application is the one that has
not read or not sent, nothing is timed here.

**Canceling** drops a request that was not written at all. Otherwise the rest of the
response is read and dropped if its length is known, at most 64 KiB of it is left and it
comes within a second; if not, the connection is closed.

`CONNECT` is refused here: a tunnel is not an exchange.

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

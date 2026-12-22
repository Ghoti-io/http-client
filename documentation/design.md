# HTTP Client: design

**Status:** design. The library is a scaffold: apart from *What exists*, this
document describes what is planned, and none of it is implemented yet.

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

## Scope

- **Protocols.** The ones the suite's consumers need: HTTP/1.1, HTTP/2 and
  WebSocket, and HTTP/3 once a QUIC library exists.
- **Revocation of a server's certificate.** The evidence is fetched by
  [certificate-fetch](https://github.com/Ghoti-io/certificate-fetch), which
  `http-server` is to use as well. Neither runtime depends on the other.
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
  one every Ghoti.io library shares, in the same order; nothing returns a
  result yet, and a code this library comes to need is added before
  `GHCLI_RESULT_COUNT`.
- The version: `GHCLI_VERSION_MAJOR`, `_MINOR`, `_PATCH`, `_STRING` and
  `_NUMBER` for the headers, and `ghcli_version_string` and
  `ghcli_version_number` for the linked library. The version and the symbol
  namespace token are generated from the Makefile, so the token in every
  exported symbol is the one that names the shared library, the pkg-config file
  and the install directory.
- `GHCLI_Allocator`, cutil's `GCU_Allocator` under this library's name, and
  `ghcli_allocator_default`.
- Unit tests of all of the above; a fuzz harness, `tests/fuzz/fuzz_core.cpp`,
  that drives the same entry points until the first function that reads input
  brings a harness for its format; and the gates `make test` runs.

## Conventions the code will follow

- **Results.** A function that can fail returns `GHCLI_Result`; zero is
  success. Output parameters come last and are written only on success, and on
  failure nothing is left allocated for the caller to free.
- **Allocation.** Everything allocated for a caller goes through the allocator
  the caller gave, NULL meaning `ghcli_allocator_default()`, and is freed by
  the matching `_free` or `_destroy`. Nothing calls `malloc` directly.
- **Limits.** Every quantity a peer or an input can make unbounded gets a cap
  in a `GHCLI_Limits` structure with a `ghcli_limits_default()` initializer,
  added with the first code that meets such a quantity. Exceeding a cap is
  `GHCLI_ERR_LIMIT`, never a silent truncation.
- **Threads.** An object is used from one thread at a time unless its header
  says otherwise.
- **Names.** Every public type, function and macro starts with `GHCLI_` or
  `ghcli_`, and every exported symbol is renamed into the version namespace in
  `namespace.h`.

# Ghoti.io HTTP Client

An HTTP client runtime (`GHCLI`): requests written and responses read with the
[http](https://github.com/Ghoti-io/http) codec over connections that
[net](https://github.com/Ghoti-io/net) dials, in the clear or over TLS through
[tls](https://github.com/Ghoti-io/tls). It is the client counterpart of
[http-server](https://github.com/Ghoti-io/http-server), on the same layers. It
is part of the [Ghoti.io suite](https://github.com/Ghoti-io/suite).

## Status

**Scaffold only.** Nothing under *Scope* is implemented yet. The library
builds, installs, reports its version, and carries the suite's result
vocabulary and allocator, and its gates and test harnesses are in place for the
code to come. No interface is stable until the suite's first release.

## Scope

What the library is for, as planned:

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

A URL-driven front end that dispatches by scheme to several clients waits until
several clients exist.

## Where it sits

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

## Dependencies

It depends on `cutil` today, for the allocator. A library is declared as a
dependency only once code here calls into it, so each of these is added by the
commit that first does:

- `tls`, for TLS on the connections it opens.
- `net`, for dialing, connections and deadlines.
- `http`, for the HTTP codecs.
- `certificate-fetch`, for the evidence that a server's certificate is revoked.

pkg-config is the only way the library finds another; a dependency it cannot
find is a hard error naming the fix.

## Example

```c
#include <ghoti.io/http-client/http-client.h>

#include <stdio.h>

int main(void) {
  printf("Ghoti.io HTTP Client %s (0x%06x)\n", ghcli_version_string(),
      ghcli_version_number());
  return 0;
}
```

`examples/version.c` is this program; `make examples` builds it.

## The API so far

- `core.h`: `GHCLI_Result`, the result vocabulary every Ghoti.io library
  shares, and `ghcli_result_string`; the version of the linked library
  (`ghcli_version_string`, `ghcli_version_number`) beside the `GHCLI_VERSION_*`
  macros of the headers.
- `allocator.h`: `GHCLI_Allocator`, which is cutil's `GCU_Allocator`, and
  `ghcli_allocator_default`.
- `http-client.h` includes everything.

The design, and the conventions the code to come will follow, are in
[documentation/design.md](documentation/design.md).

## Building

```bash
export PKG_CONFIG_PATH="<prefix>/share/pkgconfig"
make test PREFIX=<prefix>
```

`<prefix>` holds the dependencies, installed by the suite's `install.sh` or by
each library's `make install PREFIX=<prefix>`. Pass `PREFIX` on every make: it
is also what gives the built programs their run path. Once installed, a program
links with `pkg-config --cflags --libs ghoti.io-http-client-0`.

`make test` runs the unit tests and the gates: every exported symbol carries
the version namespace (`check-symbols`), strict-aliasing warnings are armed
(`check-aliasing`), every compile rule records its flags (`check-stamps`), the
library includes and links nothing but its declared dependencies
(`check-edges`), the examples build, and the ASan+UBSan test programs build
(`check-sanitizer-build`). `make test-asan` and `make test-valgrind` run the
tests under the sanitizers and Valgrind, and `make fuzz` runs the fuzz harness
(it needs clang). `make help` lists every target.

## License

LGPL-3.0-only. `COPYING` holds the GPL-3.0 and `COPYING.LESSER` the LGPL-3.0
that is written as additional permissions on top of it. Contributions are not
being accepted at this time; `CONTRIBUTING.md` says why. `SECURITY.md` says how
to report a vulnerability.

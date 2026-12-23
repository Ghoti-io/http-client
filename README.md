# Ghoti.io HTTP Client

**This library does not do anything useful yet.** It builds and installs, but it
cannot make a request.

It is meant to become a client for HTTP and WebSocket. It is written in C17,
works from C++, and is part of the
[Ghoti.io suite](https://github.com/Ghoti-io/suite).

## What's planned

- HTTP/1.1, HTTP/2 and WebSocket, with or without TLS.
- Checking whether a server's certificate has been revoked.
- Proxies and reusing connections.

It will be built on [HTTP](https://github.com/Ghoti-io/http),
[Net](https://github.com/Ghoti-io/net) and
[TLS](https://github.com/Ghoti-io/tls).

The [design](documentation/design.md) has the details, and what is left out.

## What's there today

Mostly the parts every Ghoti.io library shares. The library has not had its first
release, so even these can still change.

- The version: `ghcli_version_string()` and `ghcli_version_number()` in
  [`http-client.h`](include/ghoti.io/http-client/http-client.h).
- Result codes and their text: `ghcli_result_string()` in
  [`core.h`](include/ghoti.io/http-client/core.h).
- The limits and time limits a client will have, with their defaults, in
  [`limits.h`](include/ghoti.io/http-client/limits.h).
- Reading, resolving and comparing `http:` and `https:` URLs, in
  [`url.h`](include/ghoti.io/http-client/url.h).
- A way to plug in your own memory allocator, in
  [`allocator.h`](include/ghoti.io/http-client/allocator.h).

This program prints the version:

```c
#include <ghoti.io/http-client/http-client.h>
#include <stdio.h>

int main(void) {
  printf("%s\n", ghcli_version_string());
  return 0;
}
```

```
0.0.0
```

To build it, follow the [suite's instructions](https://github.com/Ghoti-io/suite)
to install the libraries, then run:

```bash
cc -o version version.c $(pkg-config --cflags --libs ghoti.io-http-client-0)
```

## Working on HTTP Client

It needs [CUtil](https://github.com/Ghoti-io/cutil),
[Unicode](https://github.com/Ghoti-io/unicode) and
[HTTP](https://github.com/Ghoti-io/http), which the suite installs for you. The tests need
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

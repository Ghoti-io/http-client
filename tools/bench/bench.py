#!/usr/bin/env python3
#
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io HTTP Client.
#
# Ghoti.io HTTP Client is free software: you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License version 3 as
# published by the Free Software Foundation.
"""Print the client's figures, against http-server's echo_server on this host.

    bench.py --bench PROGRAM --echo PROGRAM

Requests a second for both versions, on kept and on new connections, plain and over TLS;
heap for a running request and an idle connection; and one HTTP/2 response through a relay
that delays each way by half of 100 ms. The figures are for comparing one tree with
another on one quiet host: nothing fails for being slow.
"""

import argparse
import asyncio
import base64
import os
import pathlib
import socket
import subprocess
import tempfile
import threading

HERE = pathlib.Path(__file__).resolve().parent
DATA = HERE.parent.parent / "tests/data/tls"
BIG = 4 * 1024 * 1024
DELAY = 0.05  # each way


def serve(echo, *more):
    p = subprocess.Popen([echo, "--port", "0", *more], stdout=subprocess.PIPE, text=True)
    line = p.stdout.readline()
    if not line.startswith("listening on "):
        raise SystemExit("bench: the server did not start: %r" % line)
    return p, int(line.strip().rsplit(":", 1)[1])


def write_pem(into):
    for source, name, label in (("server.der", "server.pem", "CERTIFICATE"),
                                ("server.pkcs8", "server.key", "PRIVATE KEY")):
        body = base64.encodebytes((DATA / source).read_bytes()).decode()
        (into / name).write_text("-----BEGIN %s-----\n%s-----END %s-----\n"
                                 % (label, body, label))
    return ["--cert", str(into / "server.pem"), "--key", str(into / "server.key")]


async def carry(reader, writer):
    """What is read is written DELAY later, in order."""
    queue = asyncio.Queue()
    loop = asyncio.get_running_loop()

    async def write():
        while True:
            due, data = await queue.get()
            await asyncio.sleep(max(0, due - loop.time()))
            if not data:
                writer.close()
                return
            writer.write(data)

    writing = asyncio.ensure_future(write())
    try:
        while True:
            data = await reader.read(65536)
            queue.put_nowait((loop.time() + DELAY, data))
            if not data:
                break
    except ConnectionError:
        queue.put_nowait((0, b""))
    await writing


def relay(to):
    """A port that carries to @p to, late. It runs until the program ends."""
    held = socket.socket()
    held.bind(("127.0.0.1", 0))
    port = held.getsockname()[1]

    async def take(reader, writer):
        far_reader, far_writer = await asyncio.open_connection("127.0.0.1", to)
        await asyncio.gather(carry(reader, far_writer), carry(far_reader, writer),
                             return_exceptions=True)

    async def main():
        server = await asyncio.start_server(take, sock=held)
        async with server:
            await server.serve_forever()

    threading.Thread(target=asyncio.run, args=(main(),), daemon=True).start()
    return port


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--bench", required=True)
    p.add_argument("--echo", required=True)
    args = p.parse_args()

    def bench(*a):
        r = subprocess.run([args.bench, *a], stdout=subprocess.PIPE, text=True,
                           timeout=300, check=True)
        return r.stdout.strip()

    servers = []
    with tempfile.TemporaryDirectory() as held:
        try:
            for more in ([], write_pem(pathlib.Path(held)), ["--size", str(BIG)]):
                servers.append(serve(args.echo, *more))
            plain, tls, big = (port for _, port in servers)
            root = ["--ca", str(DATA / "root.der")]
            late = relay(big)
            print("bench: %d processors" % os.cpu_count())
            for scheme, port, trust in (("http", plain, []), ("https", tls, root)):
                url = "%s://127.0.0.1:%d/whoami" % (scheme, port)
                for version, how in (("HTTP/1.1", []), ("HTTP/2", ["--http2"])):
                    for kept, fresh, count in (("kept", [], "20000"),
                                               ("new", ["--fresh"], "2000")):
                        print("bench: %s %s, %s connections, 32 at once: %s" % (
                            scheme, version, kept,
                            bench("rate", *how, *fresh, *trust, url, count, "32")))
                print("bench: %s HTTP/1.1, heap octets for each of 200: %s" % (
                    scheme, bench("memory", *trust, url, "1", "200")))
            print("bench: one HTTP/2 response of %d octets at %d ms: %s" % (
                BIG, round(2000 * DELAY),
                bench("stream", "--http2", "http://127.0.0.1:%d/" % late, "1", "1")))
        finally:
            for server, _ in servers:
                server.terminate()
                server.wait()


if __name__ == "__main__":
    main()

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
"""Run the client against real servers.

    interop.py --ask PROGRAM --echo PROGRAM [--mount DIR[:PLACE]]...

PROGRAM is ask (ask.c), and http-server's echo_server example. The other servers are in
the image containers/IMAGES names. Ours run in the image they were built in
($GHCLI_BUILD_IMAGE), with each --mount readable at PLACE, or at its own path.

Nothing is skipped: an image, a version or a server that is not as pinned is a failure.
Every case also names the server it expects to have answered, and once the servers have
been stopped the first case of each must fail to connect, so that a case cannot pass
without its server.
"""

import argparse
import os
import pathlib
import random
import shutil
import socket
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
ENGINE = os.environ.get("GHCLI_CONTAINER") or (
    shutil.which("podman") and "podman") or "docker"
BUILD_IMAGE = os.environ.get("GHCLI_BUILD_IMAGE", "ghoti-build:gcc16")
# More flags for each `run`, for a host that needs its own (a control group).
EXTRA = os.environ.get("GHCLI_CONTAINER_ARGS", "").split()
# The most a container lives, whatever becomes of this program.
LIFETIME = "900"
BIG = 5 * 1024 * 1024


class Failure(Exception):
    pass


def fnv(data):
    h = 0xcbf29ce484222325
    for b in data:
        h = (h ^ b) * 0x100000001b3 & 0xffffffffffffffff
    return "%016x" % h


def text(size):
    """What ask sends and the servers have as big.bin."""
    lines = b"".join(b"%07d\n" % (i % 9999991) for i in range(size // 8 + 1))
    return lines[:size]


def content(data):
    return {"bytes": str(len(data)), "hash": fnv(data)}


def run(*args, check=True, **more):
    r = subprocess.run([ENGINE, *args], stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, timeout=120, **more)
    if check and r.returncode != 0:
        raise Failure("%s %s: %s" % (ENGINE, " ".join(args[:3]),
                                     r.stderr.decode(errors="replace").strip()))
    return r.stdout


def pins():
    """name -> (image, version), of containers/IMAGES."""
    out = {}
    for line in (HERE / "containers/IMAGES").read_text().splitlines():
        if line and not line.startswith("#"):
            name, image, version, _ = line.split("\t")
            out[name] = (image, version)
    return out


def check_pins(peers):
    images = {image for image, _ in peers.values()}
    if len(images) != 1:
        raise Failure("containers/IMAGES names %d images, not one" % len(images))
    image = images.pop()
    said = dict(line.split("\t") for line in run(
        "run", "--rm", *EXTRA, image, "/usr/local/bin/serve", "--versions"
    ).decode().splitlines())
    wanted = {name: version for name, (_, version) in peers.items()}
    if said != wanted:
        raise Failure("the image has %r, containers/IMAGES says %r" % (said, wanted))
    for path in sorted((HERE / "containers/peers").iterdir()):
        there = run("run", "--rm", *EXTRA, image, "cat",
                    "/usr/local/share/oracle-inputs/" + path.name)
        if there != path.read_bytes():
            raise Failure("the image was built from another %s" % path.name)
    return image


def free_ports(count):
    held, ports = [], []
    for port in random.sample(range(20000, 32000), 400):
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            s.close()
            continue
        held.append(s)
        ports.append(port)
        if len(ports) == count:
            break
    for s in held:
        s.close()
    if len(ports) != count:
        raise Failure("no free ports")
    return ports


def wait_for(port, name):
    end = time.monotonic() + 30
    while time.monotonic() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            return
        except OSError:
            time.sleep(0.1)
    raise Failure("%s did not start" % name)


def cases(big):
    """(peer, name, ask's arguments with @ for the server, what it must say)."""
    whole = {"cause": "none", "processed": "2"}
    ok = dict(whole, status="200")
    small = dict(ok, **content(b"hello\n"))
    file_big = dict(ok, **content(big))
    none = content(b"")
    sent = ["--size", str(BIG)]
    stream = ["--stream", str(BIG)]
    return [
        ("nginx", "a file", ["GET", "@/small.txt"], small),
        ("nginx", "a large file", ["GET", "@/big.bin"], file_big),
        ("nginx", "an empty file", ["GET", "@/empty.txt"], dict(ok, **none)),
        ("nginx", "HEAD has no content", ["HEAD", "@/big.bin"], dict(ok, **none)),
        ("nginx", "204 has none either", ["GET", "@/nothing"],
         dict(whole, status="204", **none)),
        ("nginx", "a range", ["--field", "Range", "bytes=8-15", "GET", "@/big.bin"],
         dict(whole, status="206", **content(b"0000001\n"))),
        ("nginx", "a redirect is a response", ["GET", "@/moved"],
         dict(whole, status="302")),
        ("nginx", "content that ends with the connection", ["GET", "@/close.shtml"],
         dict(ok, **content(b"GET ends with the connection\n"))),
        ("nginx", "an upload refused by its length", sent + ["POST", "@/small.txt"],
         {"status": "413", "stopped": "1"}),
        ("nginx", "and refused before it is sent",
         ["--expect"] + sent + ["POST", "@/small.txt"],
         dict(whole, status="413", interim="0", stopped="1")),
        ("apache2", "a file", ["GET", "@/small.txt"], small),
        ("apache2", "a large file", ["GET", "@/big.bin"], file_big),
        ("apache2", "304 has no content",
         ["--field", "If-None-Match", "*", "GET", "@/big.bin"],
         dict(whole, status="304", **none)),
        ("apache2", "HEAD has no content", ["HEAD", "@/big.bin"], dict(ok, **none)),
        ("apache2", "an upload of a known length comes back",
         sent + ["POST", "@/cgi/echo"], file_big),
        ("apache2", "an upload in chunks comes back",
         stream + ["POST", "@/cgi/echo"], file_big),
        ("apache2", "it says to continue",
         ["--expect"] + sent + ["POST", "@/cgi/echo"], dict(file_big, interim="100")),
        ("apache2", "a path with an escape and a query",
         ["GET", "@/%73mall.txt?a=b&c"], small),
        ("go", "an upload in chunks with a trailer, and one back",
         stream + ["--sum", "POST", "@/echo"], dict(file_big, read="%d whole" % BIG)),
        ("go", "an upload of a known length", sent + ["PUT", "@/echo"],
         dict(file_big, read="%d" % BIG)),
        ("go", "it says to continue", ["--expect"] + sent + ["PUT", "@/echo"],
         dict(file_big, interim="100")),
        ("go", "early hints", ["GET", "@/hints"],
         dict(ok, interim="103103", **content(b"after hints"))),
        ("go", "an answer before the content is read",
         ["--stream", str(BIG * 8), "POST", "@/early"],
         {"status": "403", "stopped": "1"}),
        ("go", "content as it is made", ["GET", "@/slow"],
         dict(ok, **content(b"".join(b"part %d\n" % i for i in range(5))))),
        ("go", "content that is cut", ["GET", "@/cut"],
         {"status": "200", "cause": "cut", "bytes": "14", "processed": "2"}),
        ("http-server", "an upload of a known length comes back",
         sent + ["POST", "@/any"], file_big),
        ("http-server", "an upload in chunks comes back",
         stream + ["POST", "@/any"], file_big),
        ("http-server", "it says to continue",
         ["--expect"] + sent + ["POST", "@/any"], dict(file_big, interim="100")),
        ("http-server", "what it knows of the request", ["GET", "@/whoami"], ok),
    ]


SAYS = {"nginx": "nginx/", "apache2": "Apache/", "go": "go1.", "http-server": ""}


def ask(box, args, port):
    args = [a.replace("@", "http://127.0.0.1:%d" % port, 1) if a.startswith("@") else a
            for a in args]
    out = run("exec", box, ARGS.ask, *args).decode()
    return dict(p.split("=", 1) for p in out.rstrip("\n").split("\t"))


def main():
    peers = pins()
    image = check_pins(peers)
    big = text(BIG)
    started = []
    failed = done = 0
    try:
        def start(*args):
            name = run("run", "-d", "--rm", "--init", "--network=host", *EXTRA,
                       *args).decode().strip()
            started.append(name)
            return name
        ports = dict(zip(["nginx", "apache2", "go", "http-server"], free_ports(4)))
        servers = [start("-e", "NGINX_PORT=%d" % ports["nginx"],
                         "-e", "APACHE_PORT=%d" % ports["apache2"],
                         "-e", "GO_PORT=%d" % ports["go"], image,
                         "timeout", LIFETIME, "/usr/local/bin/serve")]
        mounts = [x for d in ARGS.mount for x in ("-v", (d if ":" in d else d + ":" + d) + ":ro")]
        servers.append(start(*mounts, BUILD_IMAGE, "timeout", LIFETIME, ARGS.echo,
                             "--port", str(ports["http-server"])))
        box = start(*mounts, BUILD_IMAGE, "sleep", LIFETIME)
        for name, port in ports.items():
            wait_for(port, name)
        table = cases(big)
        for peer, name, args, wanted in table:
            done += 1
            got = ask(box, args, ports[peer])
            wrong = ["%s is %r, not %r" % (k, got.get(k), v)
                     for k, v in wanted.items() if got.get(k) != v]
            if not got["server"].startswith(SAYS[peer]):
                wrong.append("server is %r" % got["server"])
            failed += bool(wrong)
            print("interop: %s: %s: %s" % (
                peer, name, "; ".join(wrong) + " " + repr(got) if wrong else "ok"))
        for c in servers:
            run("stop", "-t", "3", c, check=False)
            started.remove(c)
        for peer in ports:
            args = next(a for p, _, a, _ in table if p == peer)
            got = ask(box, args, ports[peer])
            done += 1
            if got["cause"] != "connect":
                failed += 1
                print("interop: %s: a case passes without its server: %r" % (peer, got))
    finally:
        for c in started:
            run("rm", "-f", c, check=False)
    print("interop: %d cases, %d failed" % (done, failed))
    return 1 if failed or done == 0 else 0


if __name__ == "__main__":
    P = argparse.ArgumentParser()
    P.add_argument("--ask", required=True)
    P.add_argument("--echo", required=True)
    P.add_argument("--mount", action="append", default=[])
    ARGS = P.parse_args()
    try:
        sys.exit(main())
    except Failure as e:
        print("interop: FAILED: %s" % e, file=sys.stderr)
        sys.exit(1)

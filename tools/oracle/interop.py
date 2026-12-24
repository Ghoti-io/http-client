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
import base64
import os
import pathlib
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse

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


PLAIN = ["nginx", "apache2", "go", "go/other", "caddy", "httpbin", "http-server"]
# HTTP/2: the environment's name for the port. All but the last over TLS.
H2 = {"nginx/h2": "NGINX_H2_PORT", "apache2/h2": "APACHE_H2_PORT", "go/h2": "GO_H2_PORT",
      "nghttpd/h2": "NGHTTPD_PORT", "nghttpd/plain": "NGHTTPD_PLAIN_PORT"}
# In front of http-server, over TLS.
FRONTS = {"haproxy": "HAPROXY_PORT", "nghttpx": "NGHTTPX_PORT"}
# The proxies: the environment's name for the port, and how each is spoken with.
PROXIES = {"squid": ("SQUID_PORT", "http"), "squid/basic": ("SQUID_BASIC_PORT", "http"),
           "squid/digest": ("SQUID_DIGEST_PORT", "http"), "squid/tls": ("SQUID_TLS_PORT", "https"),
           "tinyproxy": ("TINYPROXY_PORT", "http"), "dante": ("DANTE_PORT", "socks5"),
           "microsocks": ("MICROSOCKS_PORT", "socks5")}
# The TLS servers: serve's words, without the port.
TLS = [p + "/" + c for p in ("openssl", "gnutls")
       for c in ("server", "server+12", "server+asks", "server+12+asks", "other",
                 "expired", "future", "stranger", "misused")]


def tls_cases():
    """The table of certificates, against each program."""
    ca = ["--ca", "/certs/root.der"]
    mine = ca + ["--cert", "/certs/client.der", "/certs/client.pkcs8"]
    get = ["GET", "@/small.txt"]
    good = {"status": "200", "cause": "none", "processed": "2"}
    refused = {"status": "0", "phase": "securing", "processed": "0", "bytes": "0"}
    out = []
    for program in ("openssl", "gnutls"):
        def add(kind, name, args, wanted):
            out.append((program + "/" + kind, name, args, wanted))
        add("server", "TLS 1.3", ca + get, dict(good, tls="0304", resumed="0"))
        add("server", "TLS 1.3, resumed", ["--times", "2"] + ca + get,
            dict(good, tls="0304", resumed="1"))
        add("server+12", "TLS 1.2", ca + get, dict(good, tls="0303", resumed="0"))
        add("server+12", "TLS 1.2, resumed", ["--times", "2"] + ca + get,
            dict(good, tls="0303", resumed="1"))
        for kind, version in (("server+asks", "0304"), ("server+12+asks", "0303")):
            add(kind, "a certificate it asks for", mine + get,
                dict(good, tls=version, shown="1"))
            add(kind, "none for one that must have it", ca + get,
                {"status": "0", "cause": "tls", "shown": "0"})
        add("server", "an authority not trusted",
            ["--ca", "/certs/other.der"] + get, dict(refused, cause="cert-issuer"))
        for kind, cause in (("other", "cert-name"), ("expired", "cert-expired"),
                            ("future", "cert-not-yet-valid"),
                            ("stranger", "cert-issuer"), ("misused", "cert-invalid")):
            add(kind, "a certificate that is " + cause, ca + get,
                dict(refused, cause=cause))
    return out


def h2_cases(big):
    """HTTP/2, chosen by ALPN unless the arguments say otherwise."""
    whole = {"cause": "none", "processed": "2", "version": "2"}
    ok = dict(whole, status="200")
    small = dict(ok, **content(b"hello\n"))
    file_big = dict(ok, **content(big))
    none = content(b"")
    sent = ["--size", str(BIG)]
    stream = ["--stream", str(BIG)]
    get = ["GET", "@/small.txt"]
    out = []

    def add(peer, name, args, wanted):
        ca = [] if peer in ("nghttpd/plain", "http-server") else ["--ca", "/certs/root.der"]
        out.append((peer, "HTTP/2: " + name, ca + args, wanted))
    for peer in ("nginx/h2", "apache2/h2", "nghttpd/h2"):
        add(peer, "a file", get, small)
        add(peer, "a large file", ["GET", "@/big.bin"], file_big)
        add(peer, "HEAD has no content", ["HEAD", "@/big.bin"], dict(ok, **none))
        add(peer, "the connection is kept", ["--times", "20"] + get,
            dict(small, same="20", reused="19"))
        add(peer, "60 at once", ["--at-once", "60"] + get, dict(small, same="60"))
        add(peer, "8 large ones at once", ["--at-once", "8", "GET", "@/big.bin"],
            dict(file_big, same="8"))
    for peer in ("nginx/h2", "apache2/h2", "go/h2"):
        page = "@/hints" if peer == "go/h2" else "@/small.txt"
        add(peer, "HTTP/1.1 when asked for", ["--http1", "GET", page],
            {"status": "200", "cause": "none", "version": "1"})
    add("nginx/h2", "204", ["GET", "@/nothing"], dict(whole, status="204", **none))
    add("nginx/h2", "an upload refused by its length", sent + ["POST", "@/small.txt"],
        dict(whole, status="413", stopped="1"))
    add("nginx/h2", "a connection for 7 requests, 50 times",
        ["--times", "50", "GET", "@/few/small.txt"], dict(small, same="50"))
    add("nginx/h2", "and 50 at once", ["--at-once", "50", "GET", "@/few/small.txt"],
        dict(small, same="50"))
    for name, how in (("a known length", sent), ("no known length", stream)):
        add("apache2/h2", "an upload of %s comes back" % name,
            how + ["POST", "@/cgi/echo"], file_big)
        add("nghttpd/h2", "an upload of %s comes back" % name,
            how + ["POST", "@/any"], file_big)
        add("nghttpd/plain", "an upload of %s comes back" % name,
            ["--http2"] + how + ["POST", "@/any"], file_big)
        add("http-server", "an upload of %s comes back" % name,
            ["--http2"] + how + ["POST", "@/any"], file_big)
    add("apache2/h2", "304 has no content",
        ["--field", "If-None-Match", "*", "GET", "@/big.bin"],
        dict(whole, status="304", **none))
    add("go/h2", "an upload with a trailer, and one back",
        stream + ["--sum", "POST", "@/echo"], dict(file_big, read="%d whole" % BIG))
    add("go/h2", "8 uploads at once", ["--at-once", "8"] + sent + ["PUT", "@/echo"],
        dict(file_big, same="8", read="%d" % BIG))
    add("go/h2", "it says to continue", ["--expect"] + sent + ["PUT", "@/echo"],
        dict(file_big, interim="100"))
    add("go/h2", "early hints", ["GET", "@/hints"],
        dict(ok, interim="103103", **content(b"after hints")))
    add("go/h2", "an answer before the content is read",
        ["--stream", str(BIG * 8), "POST", "@/early"],
        dict(whole, status="403", stopped="1"))
    add("go/h2", "content as it is made", ["GET", "@/slow"],
        dict(ok, **content(b"".join(b"part %d\n" % i for i in range(5)))))
    add("go/h2", "content that is cut by a reset", ["GET", "@/cut"],
        {"status": "200", "cause": "refused", "bytes": "14", "processed": "2"})
    add("nghttpd/plain", "a file", ["--http2"] + get, small)
    add("http-server", "40 at once", ["--http2", "--at-once", "40", "GET", "@/whoami"],
        dict(ok, same="40"))
    return out


def proxy_cases(big):
    """Through proxies. The peer is the first one; a word NAME% is where NAME listens."""
    ok = {"cause": "none", "processed": "2", "status": "200", "failed": "0"}
    small = dict(ok, **content(b"hello\n"))
    large = dict(ok, **content(big))
    root = ["--ca", "/certs/root.der"]
    plain = ["GET", "http://127.0.0.1:nginx%/small.txt"]
    secure = ["GET", "https://127.0.0.1:nginx/h2%/small.txt"]
    here = "://127.0.0.1:%d/"
    out = []

    def by(*names, who=None):
        args = list(root)
        for n in names:
            args += ["--proxy", PROXIES[n][1], "127.0.0.1", n + "%"]
            if who or n in ("squid/basic", "squid/digest", "tinyproxy", "microsocks"):
                args += ["--proxy-user", *(who or ("a", "b"))]
        return args

    def add(names, name, args, wanted, **more):
        names = names.split()
        out.append((names[0], "%s: %s" % (" then ".join(names), name),
                    by(*names, **more) + args, dict({"proxies": str(len(names))}, **wanted)))
    knows = {"squid/basic": "basic", "squid/digest": "digest", "tinyproxy": "basic"}
    for p in PROXIES:
        # Of a tunnel that was opened nothing is told.
        told = {"knows": knows.get(p, "none"), "ptls": "0304" if p == "squid/tls" else "0000"}
        add(p, "http:", plain, dict(small, version="1", **told))
        add(p, "https:, and HTTP/2 inside", secure, dict(small, version="2", tls="0304"))
        add(p, "https:, and HTTP/1.1 inside", ["--http1"] + secure,
            dict(small, version="1", tls="0304"))
        for scheme, where in (("http", "apache2"), ("https", "apache2/h2")):
            add(p, scheme + ": a large file", ["GET", "%s://127.0.0.1:%s%%/big.bin" % (scheme, where)],
                large)
            # tinyproxy closes on content it has not asked for, and its 407 is lost.
            add(p, scheme + ": an upload comes back",
                ["--proxy-ahead" if p == "tinyproxy" else "--again", "--size", str(BIG), "POST", "%s://127.0.0.1:%s%%/cgi/echo" % (scheme, where)], large)
        add(p, "https:, 20 at once", ["--at-once", "20"] + secure, dict(small, same="20"))
        add(p, "the connection is kept", ["--times", "10"] + secure,
            dict(small, same="10", reused="9"))
        add(p, "a certificate of another name",
            ["GET", "https://127.0.0.1:openssl/other%/small.txt"],
            {"status": "0", "cause": "cert-name", "failed": "0"})
        if p in knows or p == "microsocks":
            add(p, "a wrong password", secure,
                {"status": "0", "cause": "proxy-auth", "failed": "1", "bytes": "0",
                 "said": "0" if p == "microsocks" else "407"} if p != "tinyproxy" else
                # It asks with a 407 and refuses with a 401.
                {"status": "0", "cause": "proxy-refused", "failed": "1", "said": "401"},
                who=("a", "c"))
            add(p, "a wrong password, http:", plain,
                {"status": "0", "cause": "proxy-auth", "failed": "1", "bytes": "0"}
                if p != "tinyproxy" else {"status": "401", "cause": "none", "failed": "0"},
                who=("a", "c"))
    no = {"status": "0", "bytes": "0", "cause": "proxy-refused", "failed": "1"}
    add("squid", "a place it refuses", ["GET", "https" + here % 9], dict(no, said="403"))
    # An http: request is the proxy's to answer.
    add("squid", "a place it refuses, http:", ["GET", "http" + here % 9],
        {"status": "403", "cause": "none", "failed": "0"})
    add("dante", "a place it refuses", ["GET", "http" + here % 9], dict(no, socks="2"))
    add("squid", "where nobody is", ["GET", "https" + here % 1], dict(no, said="503"))
    add("dante", "where nobody is", ["GET", "https" + here % 1], dict(no, socks="5"))
    for names in ("squid dante", "dante squid/tls", "squid/tls microsocks", "microsocks squid/digest",
                  "squid/tls dante squid/tls", "tinyproxy dante squid/basic microsocks"):
        add(names, "http:", plain, small)
        add(names, "https:", secure, dict(small, version="2", tls="0304"))
        add(names, "a large file", ["GET", "https://127.0.0.1:apache2/h2%/big.bin"], large)
    add("squid dante", "the second refuses", ["GET", "http" + here % 9],
        dict(no, failed="2", socks="2"))
    add("dante squid", "the second refuses", ["GET", "https" + here % 9],
        dict(no, failed="2", said="403"))
    return out


def ws_cases():
    """WebSockets, with http-server alone, behind two servers and through proxies."""
    ok = {"cause": "none", "code": "1000", "opened": "1", "refusal": ""}
    hello = dict(ok, messages="1", **content(b"hello"))
    size = 900000
    large = dict(ok, **content(text(size)))
    say = ["--bytes", "hello", "SAY", "@/ws/echo"]
    out = []

    def add(peer, name, args, wanted):
        ca = [] if peer == "http-server" else ["--ca", "/certs/root.der"]
        out.append((peer, "WebSocket, " + name, ca + args, wanted))
    for peer in ("http-server", *FRONTS):
        for how, version in ("--http1", "1"), ("--http2", "2"):
            def one(name, args, wanted):
                add(peer, "HTTP/%s: %s" % (version, name), [how] + args,
                    dict({"version": version}, **wanted))
            one("a message comes back", say, dict(hello, compressed="0"))
            one("compressed", ["--compress"] + say, dict(hello, compressed="1"))
            one("a large message", ["--size", str(size), "SAY", "@/ws/echo"], large)
            one("a large message, compressed",
                ["--compress", "--size", str(size), "SAY", "@/ws/echo"], large)
            one("20 at once", ["--at-once", "20"] + say, dict(hello, same="20", opened="20"))
            one("20 one after another", ["--times", "20"] + say,
                dict(hello, same="20", opened="20"))
            one("the server's own code", ["ECHO", "@/ws/close/4001"], dict(ok, code="4001"))
            one("the server speaks", ["ECHO", "@/ws/push?n=100&ms=1"],
                dict(ok, messages="100"))
            one("octet by octet", ["ECHO", "@/ws/slow?n=50&ms=1"],
                dict(ok, messages="1", bytes="50"))
            one("there is none", ["--bytes", "x", "SAY", "@/"],
                {"cause": "refused", "opened": "0", "code": "0", "version": "0"})
    # Its server speaks no extended CONNECT.
    add("nginx/h2", "HTTP/2 without them", ["--http2"] + say,
        {"cause": "protocol", "status": "0", "opened": "0"})
    add("nginx/h2", "a server that has none", say, {"cause": "refused", "opened": "0"})
    for p, (_, kind) in PROXIES.items():
        who = ["--proxy-user", "a", "b"] if p in (
            "squid/basic", "squid/digest", "tinyproxy", "microsocks") else []
        for how, version in ("--http1", "1"), ("--http2", "2"):
            for scheme, where in ("http", "http-server"), ("https", "haproxy"):
                add(p, "HTTP/%s, %s:" % (version, scheme),
                    ["--proxy", kind, "127.0.0.1", p + "%", *who, how, "--bytes", "hello", "SAY",
                     "%s://127.0.0.1:%s%%/ws/echo" % (scheme, where)],
                    dict(hello, version=version, proxies="1"))
    return out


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
        ("nginx", "a redirect is a response", ["--redirects", "0", "GET", "@/moved"],
         dict(whole, status="302", redirects="0")),
        ("nginx", "a redirect is followed", ["GET", "@/moved"], dict(small, redirects="1")),
        ("nginx", "content that ends with the connection", ["GET", "@/close.shtml"],
         dict(ok, **content(b"GET ends with the connection\n"))),
        ("nginx", "an upload refused by its length", sent + ["POST", "@/small.txt"],
         {"status": "413", "stopped": "1"}),
        ("nginx", "and refused before it is sent",
         ["--expect"] + sent + ["POST", "@/small.txt"],
         dict(whole, status="413", interim="0", stopped="1")),
        # nginx says when a connection has had its last request, and not when it has
        # waited long enough: then a request can cross the end of its connection.
        ("nginx", "a connection for 7 requests, 50 times",
         ["--times", "50", "GET", "@/few/small.txt"],
         dict(small, same="50", reused="42", attempts="1")),
        ("nginx", "a connection for 100 ms, asked again after about as long",
         ["--times", "120", "--pause", "90", "109", "GET", "@/brief/small.txt"],
         dict(small, same="120", reused=range(1, 119))),
        ("apache2", "a file", ["GET", "@/small.txt"], small),
        ("apache2", "the connection is kept", ["--times", "20", "GET", "@/small.txt"],
         dict(small, same="20", reused="19")),
        ("apache2", "and after an upload",
         ["--times", "3"] + sent + ["POST", "@/cgi/echo"],
         dict(file_big, same="3", reused="2")),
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
        ("go", "chunks and trailers, on one connection",
         ["--times", "5"] + stream + ["--sum", "POST", "@/echo"],
         dict(file_big, same="5", reused="4")),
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
        ("http-server", "the connection is kept",
         ["--times", "20", "GET", "@/whoami"], dict(ok, same="20", reused="19")),
        ("http-server", "what it knows of the request", ["GET", "@/whoami"], ok),
    ]


def early_cases():
    """TLS 1.3 early data, with http-server and with nginx, which is OpenSSL's."""
    ok = {"cause": "none", "processed": "2", "status": "200", "resumed": "1",
          "attempts": "1"}
    again = dict(ok, attempts="2", early="1")
    root = ["--ca", "/certs/root.der"]
    twice = root + ["--fresh", "--times", "2"]
    early = twice + ["--early"]
    out = []
    for name, version, speaks in (("HTTP/2", [], "2"), ("HTTP/1.1", ["--http1"], "1")):
        def add(peer, what, args, wanted):
            out.append((peer, "early data, %s: %s" % (name, what), version + args,
                        dict(wanted, version=speaks)))
        add("http-server/early", "taken", early + ["GET", "@/early/safe"],
            dict(ok, early="1", text="early=before-handshake"))
        add("http-server/early", "not asked for", twice + ["GET", "@/early/safe"],
            dict(ok, early="0", text="early=none"))
        add("http-server/early", "one the server waits for",
            early + ["GET", "@/early/unsafe"], dict(ok, early="1", text="early=deferred"))
        add("http-server/early", "too early", early + ["GET", "@/early/refuse"],
            dict(again, text="early=none"))
        add("http-server/early", "one that says who asks",
            early + ["--field", "Authorization", "x", "GET", "@/early/safe"],
            dict(ok, early="0", text="early=none"))
        add("nginx/h2", "taken", early + ["GET", "@/early/small.txt"],
            dict(ok, early="1", header="1"))
        add("nginx/h2", "not asked for", twice + ["GET", "@/early/small.txt"],
            dict(ok, early="0", header=""))
        # nginx refuses only while the handshake is unfinished when it looks, which is its
        # own timing: either way the request has to succeed.
        add("nginx/h2", "too early, or not",
            early + ["GET", "@/late/small.txt"],
            dict(ok, attempts=range(1, 3), early="1"))
    return out


def content_cases(big):
    """Codings, and servers that want to know who asks."""
    ok = {"cause": "none", "processed": "2", "status": "200"}
    small = dict(ok, **content(b"hello\n"))
    coded = dict(ok, decoded="1", **content(big))
    me = ["--user", "a", "b"]
    out = []
    for peer, path in (("nginx", "gz"), ("nginx", "br"), ("nginx/h2", "gz"),
                       ("caddy", "gz"), ("caddy", "zs")):
        ca = ["--ca", "/certs/root.der"] if peer == "nginx/h2" else []
        page = "@/%s/big.txt" % path
        out += [(peer, "coded, " + path, ca + ["GET", page], coded),
                (peer, "coded, %s, on a connection that is kept" % path,
                 ca + ["--times", "3", "GET", page], dict(coded, same="3", reused="2")),
                (peer, "not coded, " + path, ca + ["--as-sent", "GET", page],
                 dict(coded, decoded="0")),
                (peer, "HEAD of what is coded, " + path, ca + ["HEAD", page],
                 dict(ok, decoded="0", **content(b"")))]
    for path in ("deflate", "gzip", "brotli"):
        out.append(("httpbin", "coded, " + path, ["GET", "@/" + path],
                    dict(ok, decoded="1", text="{")))
    for peer, page in (("nginx", "@/private/small.txt"), ("nginx/h2", "@/private/small.txt"),
                       ("apache2", "@/basic/small.txt"), ("caddy", "@/private/small.txt")):
        ca = ["--ca", "/certs/root.der"] if peer == "nginx/h2" else []
        out += [(peer, "Basic", ca + me + ["GET", page], dict(small, auth="basic", attempts="2")),
                (peer, "Basic, unasked", ca + me + ["--ahead", "GET", page],
                 dict(small, auth="basic", attempts="1")),
                (peer, "Basic, a wrong password", ca + ["--user", "a", "c", "GET", page],
                 dict(ok, status="401", auth="basic", attempts="2")),
                (peer, "nobody", ca + ["GET", page],
                 dict(ok, status="401", auth="none", attempts="1"))]
    digest = me + ["--old-digest"]
    page = ["GET", "@/digest/small.txt?q=a%20b"]
    out += [("apache2", "Digest, MD5", digest + page, dict(small, auth="digest", attempts="2")),
            ("apache2", "Digest, MD5, 5 times", digest + ["--times", "5"] + page,
             dict(small, same="5", reused="5", auth="digest")),
            ("apache2", "Digest, MD5, not allowed", me + page,
             dict(ok, status="401", auth="none", attempts="1")),
            ("apache2", "Digest, a wrong password",
             ["--user", "a", "c", "--old-digest"] + page,
             dict(ok, status="401", auth="digest", attempts="2")),
            ("apache2", "Digest, a nonce for a second",
             digest + ["--times", "3", "--pause", "2100", "2100", "GET", "@/aging/small.txt"],
             dict(small, same="3", auth="digest", attempts="2"))]
    for qop in ("auth", "auth-int"):
        for hash_ in ("SHA-256", "MD5"):
            out.append(("httpbin", "Digest, %s, %s" % (hash_, qop),
                        digest + ["GET", "@/digest-auth/%s/a/b/%s" % (qop, hash_)],
                        dict(ok, auth="digest", attempts="2")))
    return out


def redirect_cases(port, other):
    """(name, method, fields, URL, what our request arrived as, and curl's where it differs)."""
    here, there = ("http://127.0.0.1:%d" % p for p in (port, other))

    def to(status, url, base=here):
        return "%s/to?status=%d&u=%s" % (base, status, urllib.parse.quote(url, safe=""))

    def said(method, path="/said", mine=False, body="", kind=""):
        return '%s %s auth="%s" cookie="%s" referer="%s" type="%s" content="%s"' % (
            method, path, *(("Mine x", "c=1", "http://r.example/") if mine else ("", "", "")),
            kind, body)
    mine = [("Authorization", "Mine x"), ("Cookie", "c=1"), ("Referer", "http://r.example/")]
    form = [("Content-Type", "text/x-order")]
    posted = {"body": "order", "kind": "text/x-order"}
    out = []
    for status in (301, 302, 303, 307, 308):
        out.append(("GET, %d" % status, "GET", [], to(status, "/said"), said("GET"), None))
        out.append(("HEAD, %d" % status, "HEAD", [], to(status, "/said"), "", None))
        again = status in (307, 308)
        # The new request has no content, so nothing says of which type it is (RFC 9110
        # section 15.4); curl keeps a field it was given.
        out.append(("POST, %d" % status, "POST", form, to(status, "/said"),
                    said("POST", **posted) if again else said("GET"),
                    None if again else said("GET", kind="text/x-order")))
    # Section 15.4 of RFC 9110: what is for one origin is not for another. curl keeps a
    # Referer it was given.
    kept = said("GET").replace('referer=""', 'referer="http://r.example/"')
    out += [("fields, the same origin", "GET", mine, to(307, here + "/said"),
             said("GET", mine=True), None),
            ("fields, another port", "GET", mine, to(307, there + "/said"), said("GET"), kept),
            # What another origin sent back may be led there by it. curl gives it again.
            ("fields, another port and back", "GET", mine,
             to(307, to(307, here + "/said", there)), said("GET"), said("GET", mine=True)),
            ("a relative place", "GET", [], here + "/dir/../to?status=302&u=dir/./said%3Fa%3Db",
             said("GET", "/dir/said?a=b"), None),
            ("a query alone", "GET", [], here + "/said?a=1", said("GET", "/said?a=1"), None),
            # As the URL standard of browsers has it; curl writes a form's +.
            ("a space in it", "GET", [], to(302, "/said?a b"), said("GET", "/said?a%20b"),
             said("GET", "/said?a+b")),
            ("two in a row", "GET", [], to(301, to(308, "/said")), said("GET"), None)]
    url = here + "/said"
    for _ in range(11):
        url = to(302, url)
    # The last response is what there is; curl says that it is too many.
    out.append(("eleven in a row", "GET", [], url, "", None))
    return out


def follow(box, servers, port, other):
    """Our redirects beside curl's. Returns how many there were, and how many were wrong."""
    failed = 0
    table = redirect_cases(port, other)
    for name, method, fields, url, wanted, theirs in table:
        body = method == "POST"
        got = dict(p.split("=", 1) for p in run(
            "exec", box, ARGS.ask, *[x for f in fields for x in ("--field", *f)],
            *(["--bytes", "order"] if body else []), method, url
        ).decode().rstrip("\n").split("\t"))
        curl = run("exec", servers, "curl", "-s", "-L", "--max-redirs", "10",
                   *[x for f in fields for x in ("-H", "%s: %s" % f)],
                   *(["--data-binary", "order"] if body else ["-I", "-o", "/dev/null"]
                     if method == "HEAD" else []), url, check=False).decode()
        wrong = []
        if got["text"] != wanted or got["cause"] != "none":
            wrong.append("ours is %r" % got["text"])
        if curl != (wanted if theirs is None else theirs):
            wrong.append("curl's is %r" % curl)
        failed += bool(wrong)
        print("interop: redirect: %s: %s" % (
            name, "; ".join(wrong) + ", not %r" % wanted if wrong
            else "ok" if theirs is None else "ok, and curl differs as written"))
    return len(table), failed


SAYS = {"caddy": "Caddy", "httpbin": "gunicorn", "nginx": "nginx/", "apache2": "Apache/", "go": "go1.", "nghttpd": "nghttpd"}


def fill(word, ports):
    """NAME% in a word is the port of NAME."""
    head, percent, rest = word.partition("%")
    if not percent:
        return word
    before, colon, name = head.rpartition(":")
    return before + colon + str(ports[name]) + rest


def ask(box, peer, args, port, ports):
    scheme = "https" if (peer in TLS or peer in FRONTS or peer == "http-server/early"
                       or peer in H2 and peer != "nghttpd/plain") else "http"
    args = [a.replace("@", "%s://127.0.0.1:%d" % (scheme, port), 1) if a.startswith("@") else a
            for a in args]
    if peer in PROXIES:
        args = [fill(a, ports) for a in args]
    out = run("exec", box, ARGS.ask, *args).decode()
    return dict(p.split("=", 1) for p in out.rstrip("\n").split("\t"))


def write_pem(into):
    """The certificate of tests/data/tls and its key, as http-server's program reads them."""
    into.chmod(0o755)
    for source, name, label in (("server.der", "server.pem", "CERTIFICATE"),
                                ("server.pkcs8", "server.key", "PRIVATE KEY")):
        der = (pathlib.Path(ARGS.certs) / source).read_bytes()
        body = base64.encodebytes(der).decode()
        (into / name).write_text("-----BEGIN %s-----\n%s-----END %s-----\n"
                                 % (label, body, label))
        (into / name).chmod(0o644)
    # A ticket key's name and key; http-server takes no early data without one.
    (into / "ticket.key").write_bytes(os.urandom(48))
    (into / "ticket.key").chmod(0o644)
    return str(into)


def main():
    peers = pins()
    image = check_pins(peers)
    big = text(BIG)
    started = []
    failed = done = 0
    held = tempfile.TemporaryDirectory()
    pem = write_pem(pathlib.Path(held.name))
    try:
        def start(*args):
            name = run("run", "-d", "--rm", "--init", "--network=host", *EXTRA,
                       *args).decode().strip()
            started.append(name)
            return name
        names = PLAIN + list(H2) + list(FRONTS) + TLS + list(PROXIES) + ["http-server/early"]
        ports = dict(zip(names, free_ports(len(names))))
        servers = [start("-e", "NGINX_PORT=%d" % ports["nginx"],
                         "-e", "APACHE_PORT=%d" % ports["apache2"],
                         "-e", "GO_PORT=%d" % ports["go"],
                         "-e", "GO_OTHER_PORT=%d" % ports["go/other"],
                         "-e", "CADDY_PORT=%d" % ports["caddy"],
                         "-e", "HTTPBIN_PORT=%d" % ports["httpbin"],
                         *[x for name, env in H2.items()
                           for x in ("-e", "%s=%d" % (env, ports[name]))],
                         *[x for name, env in FRONTS.items()
                           for x in ("-e", "%s=%d" % (env, ports[name]))],
                         "-e", "BEHIND_PORT=%d" % ports["http-server"],
                         *[x for name, (env, _) in PROXIES.items()
                           for x in ("-e", "%s=%d" % (env, ports[name]))],
                         "-e", "TLS_SERVERS=" + " ".join(
                             "%s:%d" % (p, ports[p]) for p in TLS),
                         "-v", ARGS.certs + ":/certs:ro", image,
                         "timeout", LIFETIME, "/usr/local/bin/serve")]
        mounts = [x for d in ARGS.mount for x in ("-v", (d if ":" in d else d + ":" + d) + ":ro")]
        servers.append(start(*mounts, BUILD_IMAGE, "timeout", LIFETIME, ARGS.echo,
                             "--port", str(ports["http-server"])))
        servers.append(start(*mounts, "-v", pem + ":/pem:ro", BUILD_IMAGE, "timeout",
                             LIFETIME, ARGS.echo, "--port",
                             str(ports["http-server/early"]), "--cert", "/pem/server.pem",
                             "--key", "/pem/server.key", "--early-bytes", "16384",
                             "--ticket-key", "/pem/ticket.key"))
        box = start(*mounts, "-v", ARGS.certs + ":/certs:ro", BUILD_IMAGE, "sleep", LIFETIME)
        for name, port in ports.items():
            wait_for(port, name)
        table = cases(big) + h2_cases(big) + tls_cases() + content_cases(big)
        table += early_cases()
        table += proxy_cases(big) + ws_cases()
        table.append(("go/other", "it is there", ["GET", "@/hints"], {"status": "200"}))
        done, failed = follow(box, servers[0], ports["go"], ports["go/other"])
        for peer, name, args, wanted in table:
            done += 1
            got = ask(box, peer, args, ports[peer], ports)
            wrong = ["%s is %r, not %r" % (k, got.get(k), v)
                     for k, v in wanted.items() if not (
                         int(got.get(k, -1)) in v if isinstance(v, range)
                         else got.get(k) == v)]
            if peer in PROXIES or wanted.get("status") == "0":
                pass  # Nobody answered, as where a proxy refuses; or the case says what came.
            elif not got["server"].startswith(SAYS.get("" if peer in TLS else peer.split("/")[0], "")):
                wrong.append("server is %r" % got["server"])
            failed += bool(wrong)
            print("interop: %s: %s: %s" % (
                peer, name, "; ".join(wrong) + " " + repr(got) if wrong else "ok"))
        for c in servers:
            run("stop", "-t", "3", c, check=False)
            started.remove(c)
        for peer in ports:
            args = next(a for p, _, a, _ in table if p == peer)
            got = ask(box, peer, args, ports[peer], ports)
            done += 1
            if got["why" if peer in PROXIES else "cause"] != "connect":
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
    P.add_argument("--certs", default=str(HERE.parent.parent / "tests/data/tls"),
                   help="tests/data/tls, as the container engine sees it")
    ARGS = P.parse_args()
    try:
        sys.exit(main())
    except Failure as e:
        print("interop: FAILED: %s" % e, file=sys.stderr)
        sys.exit(1)

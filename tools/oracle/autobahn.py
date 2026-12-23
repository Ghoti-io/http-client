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
"""Run the client against the Autobahn test suite for WebSockets.

    autobahn.py --ask PROGRAM [--quick] [--over 1|2]... [--mount DIR[:PLACE]]...

`wstest -m fuzzingserver`, in the image containers/AUTOBAHN pins, has 517 cases of RFC 6455 and
RFC 7692; PROGRAM is ask (ask.c), which sends back what each case says. Over HTTP/1.1 it is
asked itself, and over HTTP/2 (RFC 8441) HAProxy is between, from the image containers/IMAGES
names.

The suite keeps every octet of every case until it is asked for its report, so it is started
again for each of PARTS. autobahn-known-differences.tsv has a line for each case that is not
`OK`, with why that is right. A run fails for a case that differs from its line or has none, a
line whose case passes, a case without a result, and a suite that has not 517 cases. --quick
leaves out the cases of 1000 messages that take four fifths of the time.
"""

import argparse
import json
import subprocess
import sys
import time

import interop
from interop import HERE, Failure, free_ports, run, wait_for

CASES = 517
LEFT_OUT = 84  # Those of LONG, of 12 groups.
LONG = [9, 10, 14, 15, 16, 17, 18]
PARTS = [["1.*", "2.*", "3.*", "4.*", "5.*", "6.*", "7.*", "9.*", "10.*"],
         ["12.1.*"], ["12.2.*"], ["12.3.*"], ["12.4.*"], ["12.5.*"],
         ["13.1.*", "13.2.*"], ["13.3.*", "13.4.*"], ["13.5.*", "13.6.*"], ["13.7.*"]]
# How many are asked in one go. One, so that a case that has no end is known.
AT_A_TIME = 1


def pin():
    for line in (HERE / "containers/AUTOBAHN").read_text().splitlines():
        if line and not line.startswith("#"):
            return line.split("\t")[1]
    raise Failure("containers/AUTOBAHN names no image")


def known():
    """(over, case) -> what is expected of it."""
    out = {}
    for line in (HERE / "autobahn-known-differences.tsv").read_text().splitlines():
        if line and not line.startswith("#"):
            overs, case, behavior, close, why = line.split("\t")
            if len(why) < 20:
                raise Failure("%s: a difference needs its reason" % case)
            for over in overs.split(","):
                out[over, case] = (behavior, close)
    return out


# Ten Pings that come together may be answered with one Pong, of the last (RFC 6455 section
# 5.5.3); the suite calls that FAILED. How they come together is up to the machine.
PINGS = ("2.10", "2.11")


def lawful(frames):
    """Whether @p frames, [kind, payload, ...], are Pongs of the ten Pings, in their order,
    none twice, and the last Ping's among them."""
    sent = ["payload-%d" % n for n in range(10)]
    got = [f[1] for f in frames if f[0] == "pong" and f[1] in sent]
    at = [sent.index(p) for p in got]
    return len(got) == len(frames) and at == sorted(set(at)) and at[-1:] == [9]


def ask(box, args):
    try:
        out = run("exec", box, ARGS.ask, *args).decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        raise Failure("no end came: %s" % " ".join(args))
    return dict(p.split("=", 1) for p in out.rstrip("\n").split("\t") if "=" in p)


def part(started, box, image, front, over, patterns):
    """The suite's results for @p patterns, and how many cases it says they are."""
    def start(*args):
        name = run("run", "-d", "--rm", "--init", "--network=host", *interop.EXTRA,
                   *args).decode().strip()
        started.append(name)
        return name
    port, web, h2 = free_ports(3)
    # HAProxy keeps the authority it was asked for, and the suite wants its own.
    spec = {"url": "ws://127.0.0.1:%d" % port, "outdir": "/tmp/reports", "cases": patterns,
            "options": {"failByDrop": False}, "exclude-agent-cases": {},
            "exclude-cases": ["%s.*.%d" % (g, n) for g in (12, 13) for n in LONG]
            if ARGS.quick else []}
    suite = start(image, "timeout", interop.LIFETIME, "sh", "-c",
                  "printf %s \"$1\" > /tmp/spec.json && exec wstest -m fuzzingserver "
                  "-s /tmp/spec.json --webport \"$2\"", "sh", json.dumps(spec), str(web))
    wait_for(port, "the suite")
    here = [suite]
    to = "ws://127.0.0.1:%d" % port
    how = ["--http1"]
    if over == "2":
        config = """
global
  maxconn 100
defaults
  mode http
  timeout connect 5s
  timeout client 60s
  timeout server 60s
  timeout tunnel 600s
frontend f
  bind 127.0.0.1:%d ssl crt /tmp/both.pem alpn h2
  http-request set-header host 127.0.0.1:%d
  default_backend b
backend b
  server s 127.0.0.1:%d
""" % (h2, port, port)
        here.append(start(
            "-v", ARGS.certs + ":/certs:ro", front, "timeout", interop.LIFETIME, "sh", "-ec",
            "{ openssl x509 -inform der -in /certs/server.der; "
            "openssl pkey -inform der -in /certs/server.pkcs8; } > /tmp/both.pem; "
            "printf %s \"$1\" > /tmp/h.cfg; exec haproxy -db -f /tmp/h.cfg", "sh", config))
        wait_for(h2, "HAProxy")
        to = "wss://127.0.0.1:%d" % h2
        how = ["--http2", "--ca", "/certs/root.der"]
    got = ask(box, how + ["ECHO", to + "/getCaseCount"])
    if got["cause"] != "none" or not got["text"].isdigit():
        raise Failure("the suite did not say how many cases it has: %r" % got)
    count = int(got["text"])
    for first in range(1, count + 1, AT_A_TIME):
        last = min(count, first + AT_A_TIME - 1)
        began = time.monotonic()
        got = ask(box, how + ["--compress", "--cases", str(first), str(last), "ECHO",
                              to + "/runCase?case=@@&agent=ghoti"])
        if got["opened"] != str(last - first + 1) or got["version"] != over:
            raise Failure("cases %d to %d were not all opened: %r" % (first, last, got))
        if ARGS.times and time.monotonic() - began > 2:
            print("autobahn: HTTP/%s: %s, number %d: %.1f s, %s" % (
                over, patterns[0], first, time.monotonic() - began, got))
    got = ask(box, how + ["ECHO", to + "/updateReports?agent=ghoti"])
    if got["opened"] != "1":
        raise Failure("no report was made: %r" % got)
    report = json.loads(run("exec", suite, "cat", "/tmp/reports/index.json"))["ghoti"]
    for case in set(PINGS) & set(report):
        one = json.loads(run("exec", suite, "cat",
                             "/tmp/reports/" + report[case]["reportfile"]))
        if report[case]["behavior"] == "FAILED" and lawful(one["received"]):
            report[case]["behavior"] = "OK"
    for c in here:
        run("rm", "-f", c, check=False)
        started.remove(c)
    return report, count


def self_test():
    pongs = [["pong", "payload-%d" % n, False] for n in range(10)]
    for frames, want in ((pongs, True), (pongs[-1:], True), (pongs[2:4] + pongs[-1:], True),
                         ([], False), (pongs[:-1], False), (pongs[:1] + pongs, False),
                         (pongs[-1:] + pongs[:1], False),
                         (pongs + [["message", "x", False]], False)):
        if lawful(frames) != want:
            raise Failure("the Pongs %r were misjudged" % frames)


def main():
    self_test()
    expected = known()
    front = next(iter(interop.pins().values()))[0]
    image = pin()
    started = []
    failed = 0
    try:
        mounts = [x for d in ARGS.mount for x in ("-v", (d if ":" in d else d + ":" + d) + ":ro")]
        box = run("run", "-d", "--rm", "--init", "--network=host", *interop.EXTRA, *mounts,
                  "-v", ARGS.certs + ":/certs:ro", interop.BUILD_IMAGE, "sleep", "7200",
                  ).decode().strip()
        started.append(box)
        for over in ARGS.over or ("1", "2"):
            results = {}
            for patterns in PARTS:
                report, count = part(started, box, image, front, over, patterns)
                if len(report) != count or set(report) & set(results):
                    raise Failure("%s: %d cases, and %d in the report" % (
                        patterns, count, len(report)))
                results.update(report)
            wanted = CASES - (LEFT_OUT if ARGS.quick else 0)
            if len(results) != wanted:
                failed += 1
                print("autobahn: the suite ran %d cases, not %d" % (len(results), wanted))
            for case in sorted(results, key=lambda c: [int(n) for n in c.split(".")]):
                r = results[case]
                got = (r["behavior"], r["behaviorClose"])
                want = expected.get((over, case), ("OK", "OK"))
                if got != want:
                    failed += 1
                    print("autobahn: HTTP/%s: %s: is %r, not %r, code %s" % (
                        over, case, got, want, r.get("remoteCloseCode")))
            for o, case in expected:
                if o == over and case not in results:
                    failed += 1
                    print("autobahn: HTTP/%s: %s: a line without a case" % (over, case))
            print("autobahn: HTTP/%s: %d cases" % (over, len(results)))
    finally:
        for c in started:
            run("rm", "-f", c, check=False)
    print("autobahn: %d failed" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    P = argparse.ArgumentParser()
    P.add_argument("--ask", required=True)
    P.add_argument("--quick", action="store_true")
    P.add_argument("--times", action="store_true", help="say which cases take longer than 2 s")
    P.add_argument("--over", action="append", choices=("1", "2"))
    P.add_argument("--mount", action="append", default=[])
    P.add_argument("--certs", default=str(HERE.parent.parent / "tests/data/tls"),
                   help="tests/data/tls, as the container engine sees it")
    ARGS = P.parse_args()
    try:
        sys.exit(main())
    except Failure as e:
        print("autobahn: FAILED: %s" % e, file=sys.stderr)
        sys.exit(1)

#!/usr/bin/env python3
"""Fail if a number a client counts has no exact test, no control or no row in the manual.

GHCLI_ClientStats in observe.h is every number. For each member this requires, under
tests/unit/, COUNTER_READS("name") where an exact number of it is read and
COUNTER_CONTROL("name") where it is read unmoved although something near it happened;
and, in documentation/design.md, exactly one row of the table between the markers
"<!-- counters -->" and "<!-- /counters -->", whose first cell names it and whose other two
cells, what it counts and what does not move it, are not empty.

Usage: check-counters.py [root]
"""

import re
import sys
from pathlib import Path

root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent
problems = []

header = (root / "include/ghoti.io/http-client/observe.h").read_text()
body = re.search(r"typedef struct GHCLI_ClientStats \{(.*?)\} GHCLI_ClientStats;", header, re.S)
names = re.findall(r"^\s*uint64_t (\w+)", body.group(1), re.M) if body else []
if not names:
    sys.exit("check-counters: no member of GHCLI_ClientStats found")

marks = {"READS": set(), "CONTROL": set()}
for path in sorted((root / "tests/unit").glob("*.cpp")):
    text = re.sub(r"//[^\n]*|/\*.*?\*/|^#define[^\n]*", " ", path.read_text(), flags=re.S | re.M)
    for kind, name in re.findall(r'\bCOUNTER_(READS|CONTROL)\(\s*(?:\w+\s*,\s*)?(\w+)', text):
        marks[kind].add(name)

design = (root / "documentation/design.md").read_text()
table = re.search(r"<!-- counters -->(.*?)<!-- /counters -->", design, re.S)
rows = []
if table is None:
    sys.exit("check-counters: design.md has no table of counters")
for line in table.group(1).splitlines():
    if not line.startswith("|") or re.match(r"\|[\s|:-]*$", line):
        continue
    cells = [c.strip() for c in line.strip().strip("|").split("|")]
    listed = re.findall(r"`([^`]+)`", cells[0])
    if not listed:
        continue  # the heading
    if len(cells) != 3 or not cells[1] or not cells[2]:
        problems.append("design.md: the row of %s is not filled" % listed[0])
    rows += listed

for name in names:
    if name not in marks["READS"]:
        problems.append("%s: no test reads an exact number of it" % name)
    if name not in marks["CONTROL"]:
        problems.append("%s: no test shows what does not move it" % name)
    if rows.count(name) != 1:
        problems.append("%s: %d rows of design.md's table" % (name, rows.count(name)))
for name in sorted((set(rows) | marks["READS"] | marks["CONTROL"]) - set(names)):
    problems.append("%s is named and is not counted" % name)

for problem in problems:
    print("check-counters: " + problem, file=sys.stderr)
if problems:
    sys.exit(1)
print("check-counters: %d numbers, each with its tests and its row" % len(names))

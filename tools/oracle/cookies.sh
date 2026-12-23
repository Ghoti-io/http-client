#!/usr/bin/env bash
#
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io HTTP Client.
#
# Ghoti.io HTTP Client is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License version 3 as
# published by the Free Software Foundation.
#
# Ghoti.io HTTP Client is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
# FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public License
# for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
#
# Run the cookie cases of the web platform tests and those of the Public Suffix List against
# the jar (cookies.mjs, jar.c).
#
# Usage: cookies.sh <the jar program> <directory with the cases>
#
# The cases are data that tools/specs/fetch.sh fetches and checks. Node.js runs the pages'
# scripts: $GHCLI_NODE, or `node`, version 22 or later. Without either of them this fails.

set -eu
jar=$1
cases=$2
here=$(cd "$(dirname "$0")" && pwd)
node=${GHCLI_NODE:-node}
if ! command -v "$node" >/dev/null 2>&1; then
  echo "cookies.sh: there is no $node; GHCLI_NODE names one" >&2
  exit 2
fi
if [ ! -f "$cases/psl.dat" ]; then
  echo "cookies.sh: there are no cases in $cases; tools/specs/fetch.sh fetches them" >&2
  exit 2
fi
coproc JAR { exec "$jar" "$cases/psl.dat"; }
# What it finds goes to standard error; the two others are the jar's.
"$node" "$here/cookies.mjs" "$cases" >&"${JAR[1]}" <&"${JAR[0]}"

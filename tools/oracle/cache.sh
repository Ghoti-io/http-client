#!/usr/bin/env bash
#
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io HTTP Client. It is free software under the GNU Lesser
# General Public License version 3, without any warranty; see COPYING.LESSER.
#
# Run the cache tests of http-tests/cache-tests against the client, through cache_proxy.
#
# Usage: cache.sh <the proxy program> <the tests' archive>
#
# Node.js runs the tests and their origin server: $GHCLI_NODE, or `node`, version 22.19 or
# later. Without it or the archive this fails.

set -eu
proxy=$1
archive=$2
here=$(cd "$(dirname "$0")" && pwd)
node=${GHCLI_NODE:-node}
port=${GHCLI_CACHE_PORT:-18011}
if ! command -v "$node" >/dev/null 2>&1; then
  echo "cache.sh: there is no $node; GHCLI_NODE names one" >&2
  exit 2
fi
if [ ! -f "$archive" ]; then
  echo "cache.sh: there is no $archive; tools/specs/fetch.sh fetches it" >&2
  exit 2
fi
work=$(mktemp -d)
pids=
trap 'for p in $pids; do kill "$p" 2>/dev/null || true; done; rm -rf "$work"' EXIT
mkdir "$work/tests"
tar -xzf "$archive" -C "$work/tests" --strip-components=1
(cd "$work/tests" && npm_config_protocol=http npm_config_port="$port" \
  npm_config_pidfile="$work/pid" exec "$node" test-engine/server/server.mjs >"$work/origin.log" 2>&1) &
pids="$!"
"$proxy" "$port" >"$work/base" 2>"$work/proxy.log" &
pids="$pids $!"
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  [ -s "$work/base" ] && grep -q Listening "$work/origin.log" && break
  sleep 0.5
done
status=0
"$node" --no-warnings "$here/cache.mjs" "$work/tests" "$(cat "$work/base")" \
  "$here/cache-known-differences.tsv" || status=$?
grep -v '^$' "$work/proxy.log" | head -20 || true
exit $status

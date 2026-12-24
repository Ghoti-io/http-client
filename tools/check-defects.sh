#!/bin/sh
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
#
# check-defects: show that the tests turn red for each planted defect.
#
# A gate that has never been seen to fail is not known to be a gate. This
# copies the tree, plants one defect in the copy by an exact textual edit,
# builds it and runs the one test program (or the fuzz replay) written to
# catch it, and requires that the run FAIL and that the failure name the test
# (or the fuzz invariant) written for that defect. It first runs the unpatched
# copy, which must pass: if the control fails, every "caught" below would only
# be a build broken for another reason.
#
# The edit is checked, not assumed. A patch whose anchor text has been
# re-wrapped or renamed matches nothing and would leave a pristine copy that
# passes - reported as a surviving defect, which looks like a gap in the tests
# and is a stale patch - so an anchor that does not match exactly once is its
# own error, named as such.
#
# The verdict is the last thing in this file, and tools/check-defects-selftest.sh
# (a prerequisite of `make test`) shows that a plant at the very end, and a
# plant that fails, turn it red.
#
# This file is the library's plant list: each `plant` line below is one defect
# the tests are known to catch. documentation/design.md, "Plants", says what
# each one stands for.
#
# The plants run on parallel workers. Each plant gets a copy of the finished
# control, build directory included, so no two share a file, and the copy is
# deleted as soon as its run ends (its log is kept until the gate ends): the
# gate holds the control and one tree per worker on disk, never one per plant.
# The `plant` lines below only queue; the queue runs after the last of them.
# Results are printed whole, in the order the plants are listed. A plant with no
# result (its worker died, or its result was lost) did not run, and that is a
# failure. With more than one worker the unpatched copy is also run again for
# each test program, in among the plants and so under the same load: a test
# that fails there is one that could have "caught" a defect it cannot see.
#
# Usage (from the library root, by `make check-defects`):
#   tools/check-defects.sh <make> <build-dir> <exe-extension> [make arguments...]
# The make arguments (PREFIX=..., BUILD=...) are passed to every nested make.
#
# Environment:
#   GHOTI_PLANT_WORKERS   plants run at once. Default: half the CPUs this
#                         process may use, fewer if the memory available (the
#                         machine's, or a control group's limit) does not hold
#                         that many at GHOTI_PLANT_WORKER_MIB each with 1 GiB
#                         to spare; at least 1. Set 1 to run one at a time.
#                         A cap this script cannot read, such as one enforced
#                         by watching resident sizes, needs it set by hand.
#   GHOTI_PLANT_WORKER_MIB  memory one worker is allowed for, default 1024.
#   GHOTI_CHECK_JOBS      the nested makes' -j; `make check-defects` passes
#                         the outer make's own -j. Capped at 4; a plant's
#                         make is also held to the CPUs divided by the
#                         workers (never below 1).
#   GHOTI_PLANT_TIMEOUT   seconds one run (the control, or one plant) may
#                         take; default 900. A run that takes longer is a
#                         failure of this gate, never a pass: a plant that
#                         makes the code hang has not been shown to turn the
#                         tests red, and a hung control proves nothing.
#   GHOTI_PLANT_ONLY      shell patterns, separated by spaces: only the plants
#                         whose names match one are run, and the gate says how many it skipped.
#                         For trying new plants; the gate is the full list.
#                         A pattern that matches no plant is an error.

set -u

MAKE_CMD="${1:?usage: check-defects.sh <make> <build-dir> <exe-ext> [make args]}"
BUILD_DIR="${2:?usage: check-defects.sh <make> <build-dir> <exe-ext> [make args]}"
EXE="${3?usage: check-defects.sh <make> <build-dir> <exe-ext> [make args]}"
shift 3
JOBS=${GHOTI_CHECK_JOBS:-1}
case $JOBS in
  ''|*[!0-9]*) JOBS=1 ;;
esac
[ "$JOBS" -gt 4 ] && JOBS=4
[ "$JOBS" -lt 1 ] && JOBS=1
# Kept in a variable: inside a function "$@" is the function's own arguments.
EXTRA="$*"
LIMIT=${GHOTI_PLANT_TIMEOUT:-900}

# Run a command with the time limit, where the platform has `timeout`; exit
# status 124 means it was stopped at the limit.
bounded() {
  if command -v timeout >/dev/null 2>&1; then
    timeout -k 10 "$LIMIT" "$@"
  else
    "$@"
  fi
}

# The CPUs this process may use: its affinity, cut to a control group's quota.
cpu_count() {
  n=$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)
  if [ -r /sys/fs/cgroup/cpu.max ]; then
    read -r quota period < /sys/fs/cgroup/cpu.max
    case $quota in
      ''|*[!0-9]*) ;;
      *) q=$((quota / period)); [ "$q" -lt "$n" ] && n=$q ;;
    esac
  fi
  [ "$n" -ge 1 ] || n=1
  echo "$n"
}

# MiB that can still be allocated: the machine's MemAvailable, or less if a
# control group above this process has less room (its limit, less what it
# holds that cannot be reclaimed). Prints 0 when neither can be read.
available_mib() {
  have=$(awk '/^MemAvailable:/ { print int($2 / 1024) }' /proc/meminfo 2>/dev/null)
  have=${have:-0}
  group=$(sed -n 's/^0:://p' /proc/self/cgroup 2>/dev/null)
  dir="/sys/fs/cgroup${group%/}"
  while :; do
    if [ -r "$dir/memory.max" ]; then
      limit=$(cat "$dir/memory.max")
      if [ "$limit" != max ]; then
        used=$(cat "$dir/memory.current")
        idle=$(awk '$1 == "inactive_file" { print $2 }' "$dir/memory.stat")
        room=$(( (limit - used + ${idle:-0}) / 1048576 ))
        [ "$room" -lt "$have" ] && have=$room
      fi
    fi
    [ "$dir" = /sys/fs/cgroup ] && break
    dir=${dir%/*}
    case $dir in /sys/fs/cgroup*) ;; *) break ;; esac
  done
  echo "$have"
}

CPUS=$(cpu_count)
WORKERS=${GHOTI_PLANT_WORKERS:-}
if [ -z "$WORKERS" ]; then
  per=${GHOTI_PLANT_WORKER_MIB:-1024}
  case $per in
    ''|*[!0-9]*|0*)
      printf 'check-defects: GHOTI_PLANT_WORKER_MIB is not a positive number: %s\n' "$per" >&2
      exit 2 ;;
  esac
  WORKERS=$((CPUS / 2))
  fit=$(( ($(available_mib) - 1024) / per ))
  [ "$fit" -lt "$WORKERS" ] && WORKERS=$fit
  [ "$WORKERS" -ge 1 ] || WORKERS=1
fi
case $WORKERS in
  ''|*[!0-9]*|0*)
    printf 'check-defects: GHOTI_PLANT_WORKERS is not a positive number: %s\n' "$WORKERS" >&2
    exit 2 ;;
esac
# The control runs alone, so it is not held to a worker's share.
CARGS="-j$JOBS $EXTRA"
share=$((CPUS / WORKERS))
[ "$share" -ge 1 ] || share=1
[ "$JOBS" -gt "$share" ] && JOBS=$share
MARGS="-j$JOBS $EXTRA"

# The parent make's flags (a jobserver whose descriptors this shell does not
# have, -j, variable overrides) would only confuse the nested makes; what they
# need is passed in MARGS.
unset MAKEFLAGS MFLAGS

ROOT=$(pwd)
SCRATCH="$ROOT/build/defects"
rm -rf "$SCRATCH"
mkdir -p "$SCRATCH"
trap 'rm -rf "$SCRATCH"' EXIT

# A copy of everything the build reads, and NOT of the build tree: this gate
# runs as a prerequisite of `make test`, so under -j the original tree can be
# half written while it is copied. The control builds from nothing in its own
# directory, and each defect copies the finished control.
copy_tree() {
  dest=$1
  mkdir -p "$dest"
  for d in src include tests tools pkgconfig documentation examples; do
    [ -e "$ROOT/$d" ] && cp -a "$ROOT/$d" "$dest/"
  done
  cp -a "$ROOT/Makefile" "$ROOT/Doxyfile" "$dest/"
}

fail=0

copy_tree "$SCRATCH/control"
if ! ( cd "$SCRATCH/control" && bounded "$MAKE_CMD" --no-print-directory test TEST_GATES= $CARGS \
    && bounded "$MAKE_CMD" --no-print-directory fuzz-replay $CARGS ) \
    > "$SCRATCH/control.log" 2>&1; then
  printf 'check-defects: the CONTROL (unpatched) copy fails its own tests (or\n' >&2
  printf 'passed the %ss limit), so no\n' "$LIMIT" >&2
  printf 'result below would mean anything. Its log:\n' >&2
  tail -40 "$SCRATCH/control.log" >&2
  exit 1
fi
printf 'check-defects: control passes\n'

# plant <name> <file> <program> <expected failure> <old> <new> [<old> <new>]...
#
# Each <old> must occur exactly once in <file> when its edit is applied; the
# edits are applied in order, so one plant can add a field and use it.
#
# <program> is a unit-test executable, whose <expected failure> is the name of
# the test that must fail, or `fuzz-replay`, whose <expected failure> is the
# invariant message the fuzz harness prints before it aborts. Only that one
# program is run: `make test` stops at the first executable that fails, so a
# defect that breaks an earlier one as well would otherwise never reach the
# test named for it.
#
# An <expected failure> of the form `Suite.Test @ tag` names one assertion:
# the defect is caught only if the run prints `[check: tag]`, which that
# assertion, and no other, carries in its failure message. A test can fail
# at a precondition, or together with others for a reason that has nothing
# to do with the defect; naming the assertion rules that out. It also holds
# when the defect then crashes the program, which prints no FAILED line
# (the tests' allocator poisons freed memory, so a read after free faults).
QUEUE="$SCRATCH/.queue"
mkdir "$QUEUE"
queued=0
controlled=''
skipped=0
total=0
caught=0
failed_plants=0
plant() {
  name=$1 file=$2 exe=$3 expect=$4
  shift 4
  total=$((total + 1))
  if [ -n "${GHOTI_PLANT_ONLY:-}" ]; then
    wanted=0
    n_only=0
    for only in $GHOTI_PLANT_ONLY; do
      n_only=$((n_only + 1))
      # shellcheck disable=SC2254
      case $name in
        $only) wanted=1; : > "$QUEUE/only.$n_only" ;;
      esac
    done
    if [ $wanted -eq 0 ]; then
      skipped=$((skipped + 1))
      return
    fi
  fi
  case $expect in
    *" @ "*)
      tag="[check: ${expect#* @ }]"
      uses=$(cat "$ROOT"/tests/*.h "$ROOT"/tests/unit/*.cpp | grep -F -c -- "$tag")
      if [ "$uses" -ne 1 ]; then
        printf 'check-defects: %s: %s is in the tests %s times, not once, so a match would not name one assertion\n' \
          "$name" "$tag" "$uses" >&2
        failed_plants=$((failed_plants + 1)); fail=1
        return
      fi
      ;;
  esac
  # A plant's tree and log carry its name, and two can be on the go at once.
  if [ -e "$QUEUE/name.$name" ]; then
    printf 'check-defects: %s: two plants have this name\n' "$name" >&2
    failed_plants=$((failed_plants + 1)); fail=1
    return
  fi
  : > "$QUEUE/name.$name"
  # With several workers, the unpatched copy also runs each test program
  # once, just ahead of the first plant that needs it.
  if [ "$WORKERS" -gt 1 ]; then
    case " $controlled " in
      *" $exe "*) ;;
      *)
        controlled="$controlled $exe"
        enqueue "control-load-$exe" "" "$exe" ""
        ;;
    esac
  fi
  enqueue "$name" "$file" "$exe" "$expect" "$@"
}

# enqueue <name> <file> <program> <expected failure> [<old> <new>]...
# Each edit goes to a file of its own, byte for byte.
enqueue() {
  queued=$((queued + 1))
  q="$QUEUE/$queued"
  mkdir "$q"
  printf '%s\n' "$1" "$2" "$3" "$4" > "$q/meta"
  shift 4
  edits=0
  for edit in "$@"; do
    edits=$((edits + 1))
    printf '%s' "$edit" > "$q/edit.$edits"
  done
  echo "$edits" >> "$q/meta"
}

# Run queued item $1 in a tree of its own. Status 0: the plant was caught (or
# the unpatched copy passed); 1: anything else, said on stderr.
run_one() {
  { IFS= read -r name; IFS= read -r file; IFS= read -r exe
    IFS= read -r expect; IFS= read -r edits; } < "$QUEUE/$1/meta"
  dir="$SCRATCH/$name"
  cp -a "$SCRATCH/control" "$dir"
  if [ -n "$file" ]; then
    python3 - "$dir/$file" "$QUEUE/$1" "$edits" <<'PY'
import sys
path, queued, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
if not count or count % 2:
    sys.stderr.write("edits come in <old> <new> pairs\n")
    sys.exit(3)
edits = [open("%s/edit.%d" % (queued, n), newline="").read()
         for n in range(1, count + 1)]
text = open(path).read()
for old, new in zip(edits[0::2], edits[1::2]):
    if text.count(old) != 1:
        sys.stderr.write("anchor matched %d times in %s\n" % (text.count(old), path))
        sys.exit(3)
    text = text.replace(old, new)
open(path, "w").write(text)
PY
    rc=$?
    if [ $rc -ne 0 ]; then
      printf 'check-defects: %s: THE PATCH DID NOT APPLY (stale anchor), nothing was tested\n' "$name" >&2
      rm -rf "$dir"
      return 1
    fi
    if cmp -s "$ROOT/$file" "$dir/$file"; then
      printf 'check-defects: %s: the patched file equals the original\n' "$name" >&2
      rm -rf "$dir"
      return 1
    fi
    # A fresh timestamp, so that make rebuilds the object whatever the clock.
    touch "$dir/$file"
  fi
  if [ "$exe" = fuzz-replay ]; then
    ( cd "$dir" && bounded "$MAKE_CMD" --no-print-directory fuzz-replay $MARGS ) > "$dir.log" 2>&1
    rc=$?
    pattern="invariant: $expect"
  else
    ( cd "$dir" && bounded "$MAKE_CMD" --no-print-directory test TEST_GATES= \
        TEST_EXECUTABLES="$BUILD_DIR/apps/$exe$EXE" $MARGS ) > "$dir.log" 2>&1
    rc=$?
    case $expect in
      *" @ "*) pattern="\[check: ${expect#* @ }\]" ;;
      *) pattern="FAILED.*$expect" ;;
    esac
  fi
  ok=1
  if [ -z "$file" ]; then
    if [ $rc -eq 0 ]; then
      printf 'check-defects: control under load: %s passes\n' "$exe"
      ok=0
    else
      printf '\033[0;31mcheck-defects: control under load: %s fails with no defect planted (exit %s), so what it "catches" proves nothing\033[0m\n' \
        "$exe" "$rc" >&2
      tail -40 "$dir.log" >&2
    fi
  elif [ $rc -eq 124 ] || [ $rc -eq 137 ]; then
    printf '\033[0;31mcheck-defects: %s: %s did not finish in %ss; a hang is not a caught defect\033[0m\n' \
      "$name" "$exe" "$LIMIT" >&2
  elif [ $rc -eq 0 ]; then
    printf '\033[0;31mcheck-defects: %s: %s PASSED with the defect planted\033[0m\n' "$name" "$exe" >&2
  elif grep -q -- "$pattern" "$dir.log"; then
    ok=0
    # What the plant made fail, so a plant caught only by a test's
    # precondition, or by a whole family of tests at once, shows here.
    if [ "$exe" = fuzz-replay ]; then
      printf 'check-defects: %s: caught by %s\n' "$name" "$expect"
    else
      failed=$(grep -o '^\[  FAILED  \] [A-Za-z0-9_/]*\.[A-Za-z0-9_/]*' "$dir.log" |
        sort -u | wc -l | tr -d ' ')
      first=$(grep -m1 -o '[A-Za-z0-9_./-]*:[0-9]*: Failure' "$dir.log" |
        sed 's/: Failure$//')
      printf 'check-defects: %s: caught by %s (%s tests failed; first failure at %s)\n' \
        "$name" "$expect" "$failed" "${first:-none, the program ended}"
    fi
  else
    printf '\033[0;31mcheck-defects: %s: the run failed, but not in %s - read %s\033[0m\n' \
      "$name" "$expect" "$dir.log" >&2
    tail -20 "$dir.log" >&2
  fi
  rm -rf "$dir"
  return $ok
}

# A worker takes queued items until none is left unclaimed; mkdir makes the
# claim, so that each item goes to one worker. Its output is kept whole, and
# the status file, renamed into place last, is what says the item ran.
worker() {
  exec < /dev/null
  item=0
  while [ "$item" -lt "$queued" ] && [ ! -e "$QUEUE/stop" ]; do
    item=$((item + 1))
    [ -d "$QUEUE/$item/claim" ] && continue
    mkdir "$QUEUE/$item/claim" 2>/dev/null || continue
    run_one "$item" > "$QUEUE/$item/out" 2> "$QUEUE/$item/err"
    echo $? > "$QUEUE/$item/status.new"
    mv "$QUEUE/$item/status.new" "$QUEUE/$item/status"
  done
}

# Print item $1's output and count its result.
collect() {
  { IFS= read -r name; IFS= read -r file; } < "$QUEUE/$1/meta"
  verdict=lost
  if [ -f "$QUEUE/$1/status" ]; then
    cat "$QUEUE/$1/out"
    cat "$QUEUE/$1/err" >&2
    read -r verdict < "$QUEUE/$1/status"
  else
    printf '\033[0;31mcheck-defects: %s: DID NOT RUN: there is no result (its worker was lost, or never reached it)\033[0m\n' \
      "$name" >&2
  fi
  if [ -z "$file" ]; then
    [ "$verdict" = 0 ] || fail=1
  elif [ "$verdict" = 0 ]; then
    caught=$((caught + 1))
  else
    failed_plants=$((failed_plants + 1)); fail=1
  fi
}

run_queued() {
  [ "$queued" -gt 0 ] || return 0
  # The control's programs would come along in every copy. One whose path did
  # not match make's rule exactly would be taken as already built and the OLD
  # program run against nothing patched: a green run that planted nothing. So
  # they are removed, and a path that cannot be built is an error.
  rm -rf "$SCRATCH/control/$BUILD_DIR"/apps/test* "$SCRATCH/control/$BUILD_DIR"/apps/*.a \
    "$SCRATCH/control/$BUILD_DIR"/apps/*.so* "$SCRATCH/control/$BUILD_DIR"/apps/fuzz
  printf 'check-defects: %s plants on %s workers, make -j%s each\n' \
    "$((total - skipped))" "$WORKERS" "$JOBS"
  # An interrupted gate lets each worker finish the plant it is on.
  trap 'touch "$QUEUE/stop"; wait; exit 130' INT TERM HUP
  pids=''
  w=0
  while [ "$w" -lt "$WORKERS" ]; do
    w=$((w + 1))
    ( ( worker ); echo $? > "$QUEUE/exit.$w" ) &
    pids="$pids $w:$!"
  done
  next=1
  while [ "$next" -le "$queued" ]; do
    if [ -f "$QUEUE/$next/status" ]; then
      collect "$next"
      next=$((next + 1))
      continue
    fi
    alive=0
    for p in $pids; do
      [ -f "$QUEUE/exit.${p%:*}" ] && continue
      kill -0 "${p#*:}" 2>/dev/null && alive=1
    done
    [ $alive -eq 1 ] || break
    sleep 1
  done
  wait
  # No worker is left: what has no result now did not run.
  while [ "$next" -le "$queued" ]; do
    collect "$next"
    next=$((next + 1))
  done
  w=0
  while [ "$w" -lt "$WORKERS" ]; do
    w=$((w + 1))
    status=none
    [ -f "$QUEUE/exit.$w" ] && read -r status < "$QUEUE/exit.$w"
    if [ "$status" != 0 ]; then
      printf '\033[0;31mcheck-defects: worker %s was lost (exit status %s)\033[0m\n' "$w" "$status" >&2
      fail=1
    fi
  done
  trap - INT TERM HUP
}

# ---- The settings --------------------------------------------------------------

# A zero taken as no limit.
plant settings-zero-taken src/core/settings.c testSettings \
  'Settings.EachFieldOutOfItsRangeIsNamed @ settings-zero' \
    '  return value >= least && value <= most;' \
    '  return (value == 0 || value >= least) && value <= most;'

# The least of a range not asked.
plant settings-least-dropped src/core/settings.c testSettings \
  'Settings.EachFieldOutOfItsRangeIsNamed @ settings-least' \
    '  return value >= least && value <= most;' \
    '  return value != 0 && least != 0 && value <= most;'

# The most of a range not asked.
plant settings-most-dropped src/core/settings.c testSettings \
  'Settings.EachFieldOutOfItsRangeIsNamed @ settings-most' \
    '  return value >= least && value <= most;' \
    '  return value >= least && most != 0;'

# No limit taken for a field that needs one.
plant settings-all-unlimited src/core/settings.c testSettings \
  'Settings.EachFieldOutOfItsRangeIsNamed @ settings-unlimited' \
    '    return unlimited;' \
    '    return unlimited | 1;'

# A field left unset by the defaults.
plant settings-default-short src/core/settings.c testSettings \
  'Settings.TheDefaultsAreTheStatedOnesAndAreAccepted @ settings-default' \
    '#define SET(i, field, value, least, most, unlimited) into->field = (value);' \
    '#define SET(i, field, value, least, most, unlimited) into->field = (i) == 2 ? 1u : (value);'

# More connections to one place than in all.
plant settings-key-unbounded src/core/settings.c testSettings \
  'Settings.ALimitAboveTheOneItIsPartOfIsRefused @ settings-key' \
    'from->max_connections_per_key > from->max_connections)' \
    'from->max_connections_per_key > from->max_connections + 1)'

# A head that the memory cannot hold.
plant settings-head-unbounded src/core/settings.c testSettings \
  'Settings.ALimitAboveTheOneItIsPartOfIsRefused @ settings-head' \
    'from->max_response_head_bytes > from->max_memory_bytes)' \
    'from->max_response_head_bytes > from->max_memory_bytes + 1)'

# A window that the memory cannot hold.
plant settings-stream-unbounded src/core/settings.c testSettings \
  'Settings.ALimitAboveTheOneItIsPartOfIsRefused @ settings-stream' \
    'from->max_stream_buffered_bytes > from->max_memory_bytes)' \
    'from->max_stream_buffered_bytes > from->max_memory_bytes + 1)'

# A connection kept idle past its life.
plant settings-idle-unbounded src/core/settings.c testSettings \
  'Settings.ALimitAboveTheOneItIsPartOfIsRefused @ settings-idle' \
    'from->pool_idle_ms > from->connection_life_ms)' \
    'from->pool_idle_ms > from->connection_life_ms + 1)'

# ---- URLs --------------------------------------------------------------------

# User information skipped instead of refused.
plant url-userinfo-taken src/url/url.c testUrl \
  'Url.UserInformationIsRefused @ url-userinfo' \
    '    host = take(&text, find(text, ":"));' \
    '    const size_t user = find(text, "@");
    if (user < text.n) {
      (void)take(&text, user + 1);
    }
    host = take(&text, find(text, ":"));'

# 127.1 taken as a name.
plant url-number-is-a-name src/url/url.c testUrl \
  'Url.HostsThatAreAddresses @ url-number-host' \
    '  if (!ends_in_a_number(out->host, out->host_len)) {' \
    '  if (!ends_in_a_number(out->host, out->host_len) || is_plain_ipv4(out->host)) {'

# A percent sign let into a host.
plant url-host-escape src/url/url.c testUrl \
  'Url.HostNames @ url-host-octets' \
    'c != '\''-'\'' && c != '\''_'\'') {
      return GHCLI_ERR_INVALID;' \
    'c != '\''-'\'' && c != '\''_'\'' && c != '\''%'\'') {
      return GHCLI_ERR_INVALID;'

# A label of 64 octets.
plant url-label-unbounded src/url/url.c testUrl \
  'Url.HostNames @ url-label' \
    '    if (++label > LABEL_MAX_OCTETS) {' \
    '    if (++label > LABEL_MAX_OCTETS + 1) {'

# A name of 254 octets.
plant url-name-unbounded src/url/url.c testUrl \
  'Url.HostNames @ url-name' \
    '  if (host.n - dot > NAME_MAX_OCTETS) {' \
    '  if (host.n > NAME_MAX_OCTETS + 1 + 0 * dot) {'

# A host in Unicode refused.
plant url-host-unicode src/url/url.c testUrl \
  'Url.HostsInUnicode @ url-host-unicode' \
    '  if (!is_ascii(host)) {' \
    '  if (!is_ascii(host) && host.n == 0) {'

# What the conversion gave taken as a name without looking at it.
plant url-host-unicode-trusted src/url/url.c testUrl \
  'Url.HostsInUnicode @ url-host-unicode-rules' \
    '    if (!is_alpha(c) && !is_digit(c) && c != '\'-\'' && c != '\'_\'') {' \
    '    if (host.s != ascii && !is_alpha(c) && !is_digit(c) && c != '\'-\'' &&
        c != '\'_\'') {'

# A name in Unicode held to rules that one in ASCII is not held to.
plant url-host-unicode-hyphens src/url/url.c testUrl \
  'Url.HostsInUnicode @ url-host-unicode-hyphens' \
    '            GUNI_IDNA_ANY_HYPHENS | GUNI_IDNA_ANY_ASCII |' \
    '            GUNI_IDNA_ANY_ASCII |'

plant url-host-unicode-underscore src/url/url.c testUrl \
  'Url.HostsInUnicode @ url-host-unicode-underscore' \
    '            GUNI_IDNA_ANY_HYPHENS | GUNI_IDNA_ANY_ASCII |' \
    '            GUNI_IDNA_ANY_HYPHENS |'

plant url-host-unicode-dot src/url/url.c testUrl \
  'Url.HostsInUnicode @ url-host-unicode-dot' \
    '                GUNI_IDNA_ANY_LENGTH,' \
    '                0,'

# The case of a host kept.
plant url-host-case src/url/url.c testUrl \
  'Url.ItsPartsAreRead @ url-lowercase' \
    '    out->host[i] = lower(host.s[i]);' \
    '    out->host[i] = host.s[i];'

# An address kept as it was spelled.
plant url-ipv6-as-written src/url/url.c testUrl \
  'Url.HostsThatAreAddresses @ url-ipv6-form' \
    '  if (kind == GHCLI_HOST_IPV6) {
    // One' \
    '  if (kind == GHCLI_HOST_IPV6 && out->host_len == 0) {
    // One'

# An address read up to a zero in it.
plant url-ipv6-cut-at-zero src/url/url.c testUrl \
  'Url.HostsThatAreAddresses @ url-ipv6-zero' \
    '    if (memchr(out->host, '\''\0'\'', out->host_len) != NULL) {' \
    '    if (memchr(out->host, '\''\0'\'', 1) != NULL) {'

# An IPv6 address written without brackets.
plant url-no-brackets src/url/url.c testUrl \
  'Url.HostsThatAreAddresses @ url-brackets' \
    '  const int brackets = u->host_kind == GHCLI_HOST_IPV6;' \
    '  const int brackets = u->host_kind == GHCLI_HOST_IPV4;'

# The wrong port for a scheme.
plant url-https-port-80 src/url/url.c testUrl \
  'Url.WhatIsNotWrittenIsMissingAndWhatIsEmptyIsNot @ url-https-port' \
    '  return scheme == GHCLI_SCHEME_HTTPS ? 443 : 80;' \
    '  return scheme == GHCLI_SCHEME_HTTPS ? 80 : 80;'

# The scheme's own port written.
plant url-port-always-written src/url/url.c testUrl \
  'Url.Ports @ url-port' \
    '  if (u->port != default_port(u->scheme)) {' \
    '  if (u->port != 0) {'

# A port past 65535 taken for its low bits.
plant url-port-wraps src/url/url.c testUrl \
  'Url.Ports @ url-port-range' \
    '    if (port > UINT16_MAX) {' \
    '    if (port > UINT32_MAX / 20u) {'

# Port 0.
plant url-port-zero src/url/url.c testUrl \
  'Url.Ports @ url-port-range' \
    '    if (port == 0) {' \
    '    if (port == 0 && text.n > 3) {'

# A backslash in a path.
plant url-octets-unchecked src/url/url.c testUrl \
  'Url.OctetsThatAreNotAllowedAreRefused @ url-octets' \
    '"-._~!$&'\''()*+,;=:@/"' \
    '"-._~!$&'\''()*+,;=:@/\\"'

# A percent sign with one hex digit after it.
plant url-percent-unchecked src/url/url.c testUrl \
  'Url.OctetsThatAreNotAllowedAreRefused @ url-percent' \
    '!is_hex(t.s[i + 1]) || !is_hex(t.s[i + 2])' \
    '!is_hex(t.s[i + 1])'

# A dot segment kept.
plant url-dots-kept src/url/url.c testUrl \
  'Url.DotSegmentsAreRemoved @ url-dots' \
    '    if (k == 1 || k == 2) {' \
    '    if (k == 2) {'

# An encoded dot segment kept.
plant url-encoded-dots-kept src/url/url.c testUrl \
  'Url.DotSegmentsAreRemoved @ url-dots' \
    '        lower(s[i + 2]) == '\''e'\'') {' \
    '        s[i + 2] == '\''e'\'') {'

# The query of the base lost.
plant url-resolve-query-lost src/url/url.c testUrl \
  'Url.ResolvesTheExamplesOfTheRfc @ url-resolve' \
    '    if (parts.query.s == NULL) {' \
    '    if (parts.query.s != NULL) {'

# A reference put after the base's last segment.
plant url-resolve-in-file src/url/url.c testUrl \
  'Url.ResolvesTheExamplesOfTheRfc @ url-resolve' \
    '    before = (Text){base->path, n};' \
    '    before = (Text){base->path, base->path_len + 0 * n};'

# The base's port given to another host.
plant url-base-port-kept src/url/url.c testUrl \
  'Url.WhatAReferenceKeepsOfItsBase @ url-base-port' \
    '    return make_own(scheme, &parts, lenient, allocator, out_url);' \
    '    const GHCLI_Result r = make_own(scheme, &parts, lenient, allocator, out_url);
    if (r == GHCLI_OK && parts.scheme.s == NULL) {
      (*out_url)->port = base->port;
    }
    return r;'

# The base's fragment kept.
plant url-base-fragment-kept src/url/url.c testUrl \
  'Url.WhatAReferenceKeepsOfItsBase @ url-base-fragment' \
    '  if (parts.path.n == 0) {
    before' \
    '  if (parts.fragment.s == NULL && base->fragment != NULL) {
    parts.fragment = (Text){base->fragment, base->fragment_len};
  }
  if (parts.path.n == 0) {
    before'

# A Location with a space refused.
plant url-location-strict src/url/url.c testUrl \
  'Url.ALocationMayHaveSpacesAndOctetsThatAreNotAscii @ url-lenient' \
    '      if (!lenient || (u != '\'' '\'' && u < 0x80)) {' \
    '      if (!lenient || u < 0x80) {'

# A space encoded where it is to be refused.
plant url-always-lenient src/url/url.c testUrl \
  'Url.ALocationMayHaveSpacesAndOctetsThatAreNotAscii @ url-strict' \
    '      if (!lenient || (u != '\'' '\'' && u < 0x80)) {' \
    '      if (u != '\'' '\'' && u < 0x80 + 0 * lenient) {'

# Every octet of a Location encoded.
plant url-location-any-octet src/url/url.c testUrl \
  'Url.ALocationMayHaveSpacesAndOctetsThatAreNotAscii @ url-lenient-only' \
    '      if (!lenient || (u != '\'' '\'' && u < 0x80)) {' \
    '      if (!lenient) {'

# Origins compared without the scheme.
plant url-origin-any-scheme src/url/url.c testUrl \
  'Url.OriginsAreSchemeHostAndPort @ url-origin-scheme' \
    'a->scheme == b->scheme &&' \
    '1 &&'

# Origins compared without the port.
plant url-origin-any-port src/url/url.c testUrl \
  'Url.OriginsAreSchemeHostAndPort @ url-origin-port' \
    '      a->port == b->port && a->host_kind' \
    '      a->host_kind'

# Origins compared by the length of the host.
plant url-origin-any-host src/url/url.c testUrl \
  'Url.OriginsAreSchemeHostAndPort @ url-origin-host' \
    'memcmp(a->host, b->host, a->host_len) == 0;' \
    'a->host[0] != 0;'

# The query left in a report.
plant url-report-with-query src/url/url.c testUrl \
  'Url.WritingLeavesOutWhatIsAskedAndNeverCutsShort @ url-no-query' \
    '(without & GHCLI_URL_NO_QUERY) == 0' \
    '(without & GHCLI_URL_NO_FRAGMENT) == 0'

# Part of a URL given as the whole.
plant url-write-cut-short src/url/url.c testUrl \
  'Url.WritingLeavesOutWhatIsAskedAndNeverCutsShort @ url-write-cut' \
    '    o->at[fits ? o->len : 0]' \
    '    o->at[fits ? o->len : o->size - 1]'

# A URL one octet too long.
plant url-length-unbounded src/url/url.c testUrl \
  'Url.HowLongItMayBe @ url-long' \
    '  if (len > GHCLI_URL_MAX) {
    return GHCLI_ERR_LIMIT;
  }
  Parts parts;
  if (!split((Text){text, len}' \
    '  Parts parts;
  if (!split((Text){text, len}'

# A URL that encoding made too long.
plant url-encoded-length-unbounded src/url/url.c testUrl \
  'Url.HowLongItMayBe @ url-long-encoded' \
    '      whole > GHCLI_URL_MAX) {' \
    '      whole > 3 * GHCLI_URL_MAX) {'

# A refused URL left allocated.
plant url-refused-leaks src/url/url.c testUrl \
  'Url.ArgumentsThatAreWrongAndMemoryThatRunsOut @ url-leak' \
    'invalid:
  ghcli_url_free(u);' \
    'invalid:'

# ---- What the fuzz harness of the HTTP/1.1 engine checks ----------------------

plant fuzz-h1-window src/engine/h1.c fuzz-replay \
  'unread content is bounded' \
    '    if (h->head_done && allowance(e, h) < most) {' \
    '    if (h->interim && allowance(e, h) < most) {'

plant fuzz-h1-no-deadline src/engine/h1.c fuzz-replay \
  'a wait has a deadline' \
    '  if (!h->head_done) {
    *out_setting = "response_head_ms";
    return later(h->sent_ms, e->timeouts.response_head_ms);' \
    '  if (!h->head_done) {
    return GHCLI_NO_DEADLINE;'

plant fuzz-h1-end-lost src/engine/h1.c fuzz-replay \
  'one end for each request' \
    '  shut(h, GHCLI_ENGINE_ABORT);
  if (s != NULL) {' \
    '  shut(h, GHCLI_ENGINE_ABORT);
  if (s != NULL && cause != GHCLI_CAUSE_CUT) {'

plant fuzz-h1-cut-is-whole src/engine/h1.c fuzz-replay \
  'a whole response is whole' \
    '  if (r == GHTTP_ERR_OOM) {
    fail_http(h, r);
  } else if (' \
    '  if (r == GHTTP_ERR_OOM) {
    fail_http(h, r);
  } else if (h->head_done) {
    complete(e, h, 0);
  } else if ('

plant fuzz-h1-head-content src/engine/h1.c fuzz-replay \
  'HEAD has no content' \
    '    r = ghttp_parser_expect_response_to(h->parser, ghttp_request_method(out));' \
    '    r = ghttp_parser_expect_response_to(h->parser, "GET");'

plant fuzz-h1-dead-has-room src/engine/h1.c fuzz-replay \
  'a connection that ended carries no more' \
    '  return h->dead == GHCLI_ENGINE_OPEN && is_idle(h) ? 1 : 0;' \
    '  return is_idle(h) ? 1 : 0;'

plant fuzz-h1-twice src/engine/h1.c fuzz-replay \
  'no octet is given twice' \
    '    (void)ghcli_engine_report_content(h->stream, data, len);' \
    '    if (ghcli_engine_report_content(h->stream, data, len) && len > 40) {
      (void)ghcli_engine_report_content(h->stream, data, 1);
    }'

# ---- What the fuzz harness of the HTTP/2 engine checks ------------------------

# A request that waits for a stream where the server allows none, waiting for ever.
plant h2-no-place-untimed src/engine/h2.c testH2 \
  'H2Streams.AServerThatAllowsNoneIsNotWaitedForForever @ h2-no-place-timed' \
  '    if (h->unsent == h->count && !h->checking) {' \
  '    if (0) {'

plant fuzz-h2-content-astray src/engine/h2.c fuzz-replay \
  'the reports are in order' \
    '  while (x != NULL && (x->ask != NULL || x->id != id)) {' \
    '  while (x != NULL && (x->ask != NULL || id == 0)) {'

plant fuzz-h2-cut-is-whole src/engine/h2.c fuzz-replay \
  'a whole response is whole' \
    '  if (ev->end_stream) {
    all_came(e, x);
  }
}

// The server ended' \
    '  if (ev->end_stream || ev->data_len == 20) {
    all_came(e, x);
  }
}

// The server ended'

plant fuzz-h2-answered-is-refused src/engine/h2.c fuzz-replay \
  'what was answered was acted on' \
    '  return x->answered                                  ? GHCLI_PROCESSED_YES' \
    '  return x->head_done                                 ? GHCLI_PROCESSED_YES'

plant fuzz-h2-no-deadline src/engine/h2.c fuzz-replay \
  'a wait has a deadline' \
    '    return later(x->sent_ms, e->timeouts.response_head_ms);' \
    '    return GHCLI_NO_DEADLINE;'

# ---- What the engines share ------------------------------------------------------

plant engine-target-unchecked src/engine/engine.c testEngine \
  'EngineTest.ARequestThatCouldNotBeWrittenAsMeantIsRefused @ engine-request' \
    '      !is_visible(q->target, q->target_len) ||' \
    '      q->target_len == 0 ||'

# A line break in a field.
plant engine-field-split src/engine/engine.c testEngine \
  'EngineTest.AFieldThatSplitsTheHeadOrIsTheLibrarysIsRefused @ engine-field-split' \
    '    if (!ghttp_field_is_sendable(f->name, f->name_len, f->value, f->value_len) ||
        is_owned(f) || (trace && is_secret(f))) {' \
    '    if (f->name_len == 0 || is_owned(f) || (trace && is_secret(f))) {'

# A Content-Length of the caller sent beside the one of the library.
plant engine-field-owned src/engine/engine.c testEngine \
  'EngineTest.AFieldThatSplitsTheHeadOrIsTheLibrarysIsRefused @ engine-field-owned' \
    '  static const char * const owned[] = {"host", "content-length",' \
    '  static const char * const owned[] = {"host",'

plant engine-begin-left src/engine/engine.c testEngine \
  'EngineTest.ABeginThatFailsReportsNothingAndLeavesTheStreamFree @ engine-begin-failed' \
    '  if (r != GHCLI_OK) {
    unlink_stream(e, s);' \
    '  if (r != GHCLI_OK) {'

plant engine-room-ignored src/engine/engine.c testEngine \
  'EngineTest.NothingIsBegunWithoutRoomOrWhileDraining @ engine-room' \
    '  if (ghcli_engine_room(e) == 0) {' \
    '  if (e->draining) {'

plant engine-drain-ignored src/engine/engine.c testEngine \
  'EngineTest.NothingIsBegunWithoutRoomOrWhileDraining @ engine-drain' \
    '  return e == NULL || e->draining ? 0 : e->ops->room(e);' \
    '  return e == NULL ? 0 : e->ops->room(e);'

# Content passed on before a head.
plant engine-content-early src/engine/engine.c testEngine \
  'EngineTest.AReportOutOfOrderEndsTheRequest @ engine-order' \
    '  if (s->phase != GHCLI_ENGINE_PHASE_CONTENT) {
    return out_of_order(s);
  }
  if (len == 0) {' \
    '  if (len == 0) {'

plant engine-end-headless src/engine/engine.c testEngine \
  'EngineTest.AWholeResponseHasAHead @ engine-end-headless' \
    '  if (told.result == GHCLI_OK && s->phase == GHCLI_ENGINE_PHASE_WAITING) {' \
    '  if (told.result == GHCLI_OK && s->phase == GHCLI_ENGINE_PHASE_IDLE) {'

# A request that was answered called safe to repeat.
plant engine-processed-unsaid src/engine/engine.c testEngine \
  'EngineTest.TheEndSaysWhetherTheServerActed @ engine-processed' \
    '  if (s->phase != GHCLI_ENGINE_PHASE_WAITING) {
    told.processed' \
    '  if (told.result == GHCLI_OK) {
    told.processed'

# A canceled stream still called alive.
plant engine-watch-unset src/engine/engine.c testEngine \
  'EngineTest.ARequestCanBeCanceledInsideEachReport @ engine-watch' \
    '  if (w->ended) {
    return 0;
  }' \
    '  if (w->ended) {
    return 1;
  }'

plant engine-reentered src/engine/engine.c testEngine \
  'EngineTest.WhatRunsAnEngineCannotBeCalledFromAReport @ engine-busy' \
    '  if (e == NULL || e->busy || !set_time(e, now_ms)) {' \
    '  if (e == NULL || !set_time(e, now_ms)) {'

# Requests in progress forgotten with the engine.
plant engine-destroy-silent src/engine/engine.c testEngine \
  'EngineTest.DestroyingAnEngineEndsWhatIsInProgress @ engine-destroy' \
    '  while (e->streams != NULL) {
    cancel_stream(e->streams);' \
    '  while (e->streams != NULL) {
    unlink_stream(e, e->streams);'

plant engine-destroy-begins src/engine/engine.c testEngine \
  'EngineTest.DestroyingAnEngineEndsWhatIsInProgress @ engine-destroy-begin' \
    '  // A handler told of an end may not begin another request here.
  e->draining = 1;
' \
    ''

plant engine-content-short src/engine/engine.c testEngine \
  'EngineTest.ContentHasToAddUpToItsDeclaredLength @ engine-content-short' \
    '      (end && ghttp_sent_length_end(&after) != GHTTP_OK)) {' \
    '      (end && len > SIZE_MAX / 2)) {'

plant engine-content-long src/engine/engine.c testEngine \
  'EngineTest.ContentHasToAddUpToItsDeclaredLength @ engine-content-long' \
    '  if (ghttp_sent_length_add(&after, len) != GHTTP_OK ||
      (end' \
    '  if ((ghttp_sent_length_add(&after, len) != GHTTP_OK && end) ||
      (end'

plant engine-room-unasked src/engine/engine.c testEngine \
  'EngineTest.RoomIsReportedAfterASendThatTookLess @ engine-room-unasked' \
    '  if (!s->short_taken || !s->sending) {' \
    '  if (!s->sending) {'

plant engine-room-repeated src/engine/engine.c testEngine \
  'EngineTest.RoomIsReportedAfterASendThatTookLess @ engine-room-once' \
    '  if (end && taken == len) {
    s->sending = 0;' \
    '  if (end && taken == len) {
    s->short_taken = 1;'

plant engine-overtaken src/engine/engine.c testEngine \
  'EngineTest.AProtocolThatTakesMoreThanItWasGivenIsStopped @ engine-overtaken' \
    '  if (ghttp_sent_length_add(&s->sent, taken) != GHTTP_OK || taken > len) {' \
    '  if (ghttp_sent_length_add(&s->sent, taken) != GHTTP_OK) {'

plant engine-trailers-after-length src/engine/engine.c testEngine \
  'EngineTest.TrailersFollowOnlyStreamedContent @ engine-trailers-length' \
    '  if (s == NULL || s->engine == NULL || !s->sending || !s->streamed ||' \
    '  if (s == NULL || s->engine == NULL || !s->sending ||'

plant engine-trailers-any-field src/engine/engine.c testEngine \
  'EngineTest.TrailersFollowOnlyStreamedContent @ engine-trailers-field' \
    '        !ghttp_field_may_be_trailer(f->name, f->name_len)) {' \
    '        f->name_len == 0) {'

plant engine-trailers-no-end src/engine/engine.c testEngine \
  'EngineTest.TrailersFollowOnlyStreamedContent @ engine-trailers-end' \
    '  if (unwatch(s, &w) && r == GHCLI_OK) {
    s->sending = 0;' \
    '  if (unwatch(s, &w) && r == GHCLI_OK) {
    s->short_taken = 0;'

plant engine-consume-unbounded src/engine/engine.c testEngine \
  'EngineTest.NoMoreIsGivenBackThanWasReported @ engine-consume' \
    '  if (s == NULL || s->engine == NULL || n > s->unread ||' \
    '  if (s == NULL || s->engine == NULL ||'

plant engine-clock-back src/engine/engine.c testEngine \
  'EngineTest.TheClockDoesNotGoBack @ engine-clock' \
    '  if (now_ms < e->now_ms) {' \
    '  if (now_ms == 0) {'

plant engine-output-unbounded src/engine/engine.c testEngine \
  'EngineTest.TheRestIsPassedOn @ engine-output' \
    '  if (n > waiting || !enter(e, now_ms)) {' \
    '  if (!enter(e, now_ms)) {'

# ---- The HTTP/1.1 engine ----------------------------------------------------------

plant engine-trace-secret src/engine/engine.c testEngine \
  'EngineTest.ATraceCarriesNothingThatShouldNotComeBack @ engine-trace-secret' \
    '        is_owned(f) || (trace && is_secret(f))) {' \
    '        is_owned(f) || (trace && f->sensitive)) {'

plant engine-trace-content src/engine/engine.c testEngine \
  'EngineTest.ATraceCarriesNothingThatShouldNotComeBack @ engine-trace-content' \
    '  if (trace && q->content != GHCLI_ENGINE_CONTENT_NONE) {' \
    '  if (trace && q->content == GHCLI_ENGINE_CONTENT_LENGTH) {'

plant h1-host-last src/engine/message.c testH1 \
  'H1Request.HostIsFirstAndTheCallersFieldsAreKept @ h1-host-first' \
    '  if (r == GHTTP_OK) {
    const GHCLI_EngineField host = {"Host", 4, q->authority, q->authority_len, 0};
    r = ghcli_engine_add_field(a, fields, &host);
  }
  for (size_t i = 0; r == GHTTP_OK && i < q->field_count; i++) {
    r = ghcli_engine_add_field(a, fields, &q->fields[i]);
  }' \
    '  for (size_t i = 0; r == GHTTP_OK && i < q->field_count; i++) {
    r = ghcli_engine_add_field(a, fields, &q->fields[i]);
  }
  if (r == GHTTP_OK) {
    const GHCLI_EngineField host = {"Host", 4, q->authority, q->authority_len, 0};
    r = ghcli_engine_add_field(a, fields, &host);
  }'

plant h1-length-zero-unsaid src/engine/message.c testH1 \
  'H1Request.AMethodThatExpectsContentSaysThatThereIsNone @ h1-length-zero' \
    '      ghcli_engine_method_is(q, "PUT") || ghcli_engine_method_is(q, "PATCH")) {' \
    '      ghcli_engine_method_is(q, "PUT")) {'

plant h1-trailers-lost src/engine/h1.c testH1 \
  'H1Request.ContentOfNoKnownLengthIsWrittenInChunks @ h1-trailers-sent' \
    'ghttp_write_chunked_end(h->back, h->trailers)' \
    'ghttp_write_chunked_end(h->back, NULL)'

plant h1-output-unbounded src/engine/h1.c testH1 \
  'H1Request.OutputIsBoundedAndRoomIsReported @ h1-output-bound' \
    '  const size_t n = len < room ? len : room;' \
    '  const size_t n = room == 0 ? 0 : len;'

plant h1-room-unsaid src/engine/h1.c testH1 \
  'H1Request.OutputIsBoundedAndRoomIsReported @ h1-room' \
    '  if (h->stream != NULL && h->send == SEND_OPEN &&
      pending(h) <=' \
    '  if (h->stream != NULL && h->send == SEND_HOLD &&
      pending(h) <='

plant h1-trailers-unread src/engine/h1.c testH1 \
  'H1Response.ByItsLastChunk @ h1-trailers-read' \
    'ghttp_headers_count(trailers) > 0 &&' \
    'ghttp_headers_count(trailers) > 1 &&'

plant h1-eof-unclean-whole src/engine/h1.c testH1 \
  'H1Response.ByTheEndOfTheConnectionIfThatIsAProperOne @ h1-eof-unclean' \
    'h->head_done && clean) {' \
    'h->head_done && clean >= 0) {'

plant h1-head-with-content src/engine/h1.c testH1 \
  'H1Response.WithItsHeadWhereThereIsNoContent @ h1-head' \
    '    r = ghttp_parser_expect_response_to(h->parser, ghttp_request_method(out));' \
    '    r = ghttp_parser_expect_response_to(h->parser, "GET");'

plant h1-cut-is-whole src/engine/h1.c testH1 \
  'H1Response.CutShortIsAnErrorAndKeepsWhatArrived @ h1-cut' \
    '  if (r == GHTTP_ERR_OOM) {
    fail_http(h, r);
  } else if (' \
    '  if (r == GHTTP_ERR_OOM) {
    fail_http(h, r);
  } else if (h->head_done) {
    complete(e, h, 0);
  } else if ('

plant h1-answered-unsaid src/engine/h1.c testH1 \
  'H1Response.CutShortIsAnErrorAndKeepsWhatArrived @ h1-answered' \
    '    h->answered |= used > 0;' \
    '    h->answered |= h->head_done;'

plant h1-coded-content src/engine/h1.c testH1 \
  'H1Response.WhatIsWrongIsAnErrorAndTheConnectionIsNotUsedAgain @ h1-refused' \
    '    if (other > 0) {' \
    '    if (chunked == 0) {'

plant h1-interims-unbounded src/engine/h1.c testH1 \
  'H1Response.ALimitIsNamed @ h1-limit' \
    '    if (++h->interims > e->limits.max_interim_responses) {' \
    '    if (++h->interims > UINT64_MAX - 1) {'

plant h1-limit-misnamed src/engine/h1.c testH1 \
  'H1Response.ALimitIsNamed @ h1-limit-name' \
    '      setting = "max_response_fields";' \
    '      setting = "max_response_head_bytes";'

plant h1-close-unread src/engine/message.c testH1 \
  'H1Persistence.IsWhatTheResponseSays @ h1-persist' \
    '  return no == 0 && (minor >= 1 || yes > 0);' \
    '  return minor >= 1 || (no == 0 && yes > 0);'

plant h1-method-kept src/engine/h1.c testH1 \
  'H1Persistence.OneRequestAfterAnother @ h1-method-told' \
    '  if (r == GHTTP_OK) {
    r = ghttp_parser_expect_response_to(' \
    '  if (r == GHTTP_OK && h->peer_is_1_0) {
    r = ghttp_parser_expect_response_to('

plant h1-rest-ignored src/engine/h1.c testH1 \
  'H1Persistence.ASecondResponseIsNotTheNextOne @ h1-rest' \
    '      take_end(e, h, off < len);' \
    '      take_end(e, h, 0);
      off = len;'

plant h1-unsolicited-ignored src/engine/h1.c testH1 \
  'H1Persistence.ASecondResponseIsNotTheNextOne @ h1-unsolicited' \
    '        shut(h, GHCLI_ENGINE_ABORT);
      }
      break;' \
    '        off = len;
      }
      break;'

plant h1-answer-before-request src/engine/h1.c testH1 \
  'H1Persistence.ASecondResponseIsNotTheNextOne @ h1-before-request' \
    '    if (!h->touched && !h->discarding) {' \
    '    if (h->dead != GHCLI_ENGINE_OPEN) {'

plant h1-drain-idle-open src/engine/h1.c testH1 \
  'H1Persistence.DrainingClosesWhenTheRequestHasEnded @ h1-drain-idle' \
    '  if (h->dead == GHCLI_ENGINE_OPEN && h->stream == NULL) {' \
    '  if (h->dead == GHCLI_ENGINE_OPEN && h->discarding) {'

plant h1-drain-kept src/engine/h1.c testH1 \
  'H1Persistence.DrainingClosesWhenTheRequestHasEnded @ h1-drain' \
    '!rest && !e->draining) {' \
    '!rest && e->now_ms != UINT64_MAX) {'

plant h1-chunks-to-10 src/engine/h1.c testH1 \
  'H1Persistence.AServerOfHttp10IsSentNoChunksAndNoExpectation @ h1-chunks-to-10' \
    '  h->peer_is_1_0 = head.minor == 0;' \
    '  h->peer_is_1_0 = 0;'

plant h1-expect-not-held src/engine/h1.c testH1 \
  'H1Expect.ContentWaitsForTheHundred @ h1-expect-held' \
    'SEND_DONE : expect ? SEND_HOLD : SEND_OPEN;' \
    'SEND_DONE : SEND_OPEN;'

plant h1-expect-any-interim src/engine/h1.c testH1 \
  'H1Expect.ContentWaitsForTheHundred @ h1-expect-103' \
    '        head.status == 100) {' \
    '        head.status >= 100) {'

plant h1-expect-for-ever src/engine/h1.c testH1 \
  'H1Expect.TheWaitEnds @ h1-expect-time' \
    '    // RFC 9110 section 10.1.1: a client does not wait for ever for a 100.
    (void)release(e, h);' \
    '    h->held_ms = e->now_ms;'

plant h1-expect-end-lost src/engine/h1.c testH1 \
  'H1Expect.AnEndThatWasHeldIsWrittenAfterTheHundred @ h1-expect-end' \
    '  if (h->end_wanted) {' \
    '  if (h->end_wanted && !h->chunked) {'

plant h1-expect-final-ignored src/engine/h1.c testH1 \
  'H1Expect.AFinalAnswerMeansNoContent @ h1-expect-final' \
    '      (h->send == SEND_HOLD || head.status >= 300)) {' \
    '      (head.status >= 400)) {'

plant h1-stopped-kept src/engine/h1.c testH1 \
  'H1Expect.AFinalAnswerMeansNoContent @ h1-stopped-close' \
    '    h->stopped = 1;
    h->send = SEND_DONE;' \
    '    h->sent = 1;
    h->send = SEND_DONE;'

plant h1-early-refusal-ignored src/engine/h1.c testH1 \
  'H1Early.ARefusalStopsTheContentAndIsReadWhole @ h1-early-refusal' \
    '(h->send == SEND_HOLD || head.status >= 300)) {' \
    'h->send == SEND_HOLD) {'

plant h1-early-accept-stops src/engine/h1.c testH1 \
  'H1Early.AnAcceptanceDoesNot @ h1-early-accept' \
    'head.status >= 300)) {' \
    'head.status >= 200)) {'

plant h1-early-close-stops src/engine/h1.c testH1 \
  'H1Early.AnAcceptanceDoesNot @ h1-early-accept' \
    'head.status >= 300)) {' \
    'head.status >= 300 || !h->keep)) {'

plant h1-unsent-kept src/engine/h1.c testH1 \
  'H1Early.AnAnswerThatIsOverFirstEndsTheRequest @ h1-unsent' \
    '  if (h->keep && h->sent && !h->stopped && !rest' \
    '  if (h->keep && !h->stopped && !rest'

plant h1-window-ignored src/engine/h1.c testH1 \
  'H1Window.NoMoreIsTakenThanMayBeUnread @ h1-window' \
    '    if (h->head_done && allowance(e, h) < most) {' \
    '    if (h->interim && allowance(e, h) < most) {'

plant h1-reads-when-full src/engine/h1.c testH1 \
  'H1Window.NoMoreIsTakenThanMayBeUnread @ h1-wants-read' \
    '(!h->head_done || allowance(e, h) > 0);' \
    '(!h->head_done || h->stream != NULL);'

plant h1-window-timed src/engine/h1.c testH1 \
  'H1Window.NoMoreIsTakenThanMayBeUnread @ h1-window-clock' \
    '  if (allowance(e, h) == 0) {
    return GHCLI_NO_DEADLINE;
  }
' \
    ''

plant h1-window-old-clock src/engine/h1.c testH1 \
  'H1Window.NoMoreIsTakenThanMayBeUnread @ h1-window-restart' \
    '    of(e)->read_ms = e->now_ms;' \
    '    of(e)->cancel_ms = e->now_ms;'

plant h1-write-untimed src/engine/h1.c testH1 \
  'H1Time.EachWaitHasALimitOfItsOwn @ h1-clock' \
    '    fail(h, GHCLI_ERR_IO, GHCLI_CAUSE_TIMEOUT, setting);' \
    '    h->wrote_ms = h->sent_ms = h->read_ms = e->now_ms;'

plant h1-clock-misnamed src/engine/h1.c testH1 \
  'H1Time.EachWaitHasALimitOfItsOwn @ h1-clock-name' \
    '    *out_setting = "response_head_ms";' \
    '    *out_setting = "read_stall_ms";'

plant h1-cancel-unsent-sent src/engine/h1.c testH1 \
  'H1Cancel.BeforeAnythingWasSentNothingIs @ h1-cancel-unsent' \
    '  if (!h->touched) {
    drop_output(h);' \
    '  if (!h->touched) {'

plant h1-discard-never src/engine/h1.c testH1 \
  'H1Cancel.AShortRestIsReadAndTheConnectionKept @ h1-discard' \
    '      h->left <= GHCLI_H1_DISCARD_MAX) {' \
    '      h->left == 0) {'

plant h1-discard-any src/engine/h1.c testH1 \
  'H1Cancel.AShortRestIsReadAndTheConnectionKept @ h1-discard-most' \
    '      h->left <= GHCLI_H1_DISCARD_MAX) {' \
    '      h->left <= UINT64_MAX - 1) {'

plant h1-discard-untimed src/engine/h1.c testH1 \
  'H1Cancel.AShortRestIsReadAndTheConnectionKept @ h1-discard-time' \
    '  if (h->discarding) {
    shut(h, GHCLI_ENGINE_ABORT);' \
    '  if (h->discarding) {
    h->cancel_ms = e->now_ms;'

plant h1-memory-no-end src/engine/h1.c testH1 \
  'H1Memory.EveryAllocationMayFail @ h1-memory-end' \
    '      h->answered |= most > 0;
      fail_http(h, r);' \
    '      h->answered |= most > 0;
      shut(h, GHCLI_ENGINE_ABORT);'

plant h1-method-leaks src/engine/message.c testH1 \
  'H1Memory.EveryAllocationMayFail @ h1-memory-leak' \
    '  const GHTTP_Result r = set(q, copy);
  gcu_allocator_free(a, copy);' \
    '  const GHTTP_Result r = set(q, copy);'

# ---- The HTTP/2 engine, and which version -----------------------------------------

plant h2-end-not-with-the-head src/engine/h2.c testH2 \
  'H2Request.IsWrittenWithoutTheFieldsOfAConnection @ h2-request' \
    'x->https ? "https" : "http", all, &id)' \
    'x->https ? "https" : "http", 0, &id)'

plant h2-secret-unmarked src/engine/message.c testH2 \
  'H2Request.ASecretFieldStaysOutOfTheCompression @ h2-secret' \
    'if (r == GHTTP_OK && f->sensitive) {' \
    'if (r == GHTTP_OK && !f->sensitive) {'

plant h2-expect-not-held src/engine/h2.c testH2 \
  'H2Request.ContentWaitsForTheHundred @ h2-expect-held' \
    '  x->held = q->expect_continue;
' \
    '  x->held = 0;
'

plant h2-expect-forever src/engine/h2.c testH2 \
  'H2Request.ContentWaitsForTheHundred @ h2-expect-timed' \
    '      release(e, x); // RFC 9110 section 10.1.1: not for ever.' \
    '      x->held_ms = e->now_ms;'

plant h2-early-answer-is-a-failure src/engine/h2.c testH2 \
  'H2Request.AnAnswerThatRefusesTheContentStopsIt @ h2-early-answer' \
    '  const GHCLI_EngineEnd how = {.processed = GHCLI_PROCESSED_YES};
' \
    '  const GHCLI_EngineEnd how = {.processed = GHCLI_PROCESSED_YES,
      .result = x->over ? GHCLI_OK : GHCLI_ERR_IO,
      .cause = x->over ? GHCLI_CAUSE_NONE : GHCLI_CAUSE_CUT};
'

# The credit of a stream goes back before its content is read.
plant h2-window-not-held src/engine/h2.c testH2 \
  'H2Streams.OneThatIsNotReadHoldsUpNoOther @ h2-window-held' \
    'ghttp_h2_conn_consume_connection(h->conn, ev->stream_id, ev->data_len);' \
    'ghttp_h2_conn_consume(h->conn, ev->stream_id, ev->data_len);'

# The credit of the connection is kept for content that nobody reads.
plant h2-unread-stalls-all src/engine/h2.c testH2 \
  'H2Streams.OneThatIsNotReadHoldsUpNoOther @ h2-unread-stalls-none' \
    '  l.connection_window = window > GHCLI_H2_CONNECTION_WINDOW' \
    '  l.connection_window = window > 0' \
    '        ghttp_h2_conn_consume_connection(h->conn, ev->stream_id, ev->data_len);' \
    '        find(h, ev->stream_id) == h->first
        ? GHTTP_OK
        : ghttp_h2_conn_consume_connection(h->conn, ev->stream_id, ev->data_len);'

plant h2-no-turns src/engine/h2.c testH2 \
  'H2Streams.ContentTakesTurns @ h2-turns' \
    '      unlink_it(h, x);
      link_last(h, x);
    }
    x = h->first;' \
    '    }
    x = h->first;'

plant h2-room-unbounded src/engine/h2.c testH2 \
  'H2Streams.AsManyAsTheServerTakes @ h2-room' \
    '  const size_t most = peer.max_concurrent_streams < GHCLI_H2_STREAMS_MAX
' \
    '  const size_t most = peer.max_concurrent_streams < 1
'

plant h2-window-untimed src/engine/h2.c testH2 \
  'H2Streams.AWindowThatStaysShutEndsOnlyItsOwn @ h2-window-timed' \
    '    *out_setting = "write_stall_ms";
    return later(x->moved_ms' \
    '    return GHCLI_NO_DEADLINE;
    return later(x->moved_ms'

plant h2-goaway-is-a-failure src/engine/h2.c testH2 \
  'H2Unprocessed.AboveTheLastOfAGoaway @ h2-goaway-above' \
    '    how.processed = GHCLI_PROCESSED_NO;' \
    '    how.processed = ev->error_code == GHTTP_H2_HTTP_1_1_REQUIRED
        ? GHCLI_PROCESSED_NO
        : GHCLI_PROCESSED_MAYBE;'

plant h2-goaway-ends-all src/engine/h2.c testH2 \
  'H2Unprocessed.AboveTheLastOfAGoaway @ h2-goaway-below' \
    '  for (Exchange * x = h->first; x != NULL;) {
    if (x->ask == NULL) {' \
    '  for (Exchange * x = h->first; x != NULL;) {
    if (x->ask == NULL && x == NULL) {'

plant h2-goaway-ignored src/engine/h2.c testH2 \
  'H2Unprocessed.AboveTheLastOfAGoaway @ h2-goaway-room' \
    '  h->going_away = 1;
' \
    '  h->going_away = 0;
'

plant h2-refused-is-unclear src/engine/h2.c testH2 \
  'H2Unprocessed.WhenTheServerSaysSoInAReset @ h2-refused-stream' \
    'ev->error_code == GHTTP_H2_REFUSED_STREAM ||' \
    'ev->error_code == GHTTP_H2_NO_ERROR ||'

plant h2-reset-is-refused src/engine/h2.c testH2 \
  'H2Unprocessed.WhenTheServerSaysSoInAReset @ h2-reset-unclear' \
    'ev->error_code == GHTTP_H2_REFUSED_STREAM ||' \
    'ev->error_code != GHTTP_H2_NO_ERROR ||'

plant h2-answered-is-refused src/engine/h2.c testH2 \
  'H2Unprocessed.WhenTheServerSaysSoInAReset @ h2-refused-answered' \
    '  } else if (!x->answered && (ev->type' \
    '  } else if (x != NULL && (ev->type'

plant h2-answered-is-unprocessed src/engine/h2.c testH2 \
  'H2Unprocessed.NotWhatWasAnswered @ h2-answered-goaway' \
    '  } else if (!x->answered && (ev->type == GHTTP_H2_EVENT_STREAM_UNPROCESSED ||' \
    '  } else if ((x->answered == 0 || ev->type == GHTTP_H2_EVENT_STREAM_UNPROCESSED) &&
      (ev->type == GHTTP_H2_EVENT_STREAM_UNPROCESSED ||'

plant h2-content-on-another src/engine/h2.c testH2 \
  'H2Streams.ContentTakesTurns @ h2-content-own' \
    'ghttp_h2_conn_send_data(h->conn, x->id, from' \
    'ghttp_h2_conn_send_data(h->conn, h->last->id, from'

plant h2-interims-unlimited src/engine/h2.c testH2 \
  'H2End.AFloodIsStopped @ h2-flood' \
    '    if (++x->interims > e->limits.max_interim_responses) {' \
    '    if (++x->interims == 0) {'

plant h2-memory-untold src/engine/h2.c testH2 \
  'H2Memory.EveryAllocationMayFail @ h2-memory-end' \
    '      fail_http(e, r);
      break;' \
    '      if (r != GHTTP_ERR_OOM) {
        fail_http(e, r);
      }
      break;'

plant h2-read-untimed src/engine/h2.c testH2 \
  'H2End.TheTimesOfAResponse @ h2-read-timed' \
    '  return later(x->sent && x->sent_ms > x->read_ms ? x->sent_ms : x->read_ms,
      e->timeouts.read_stall_ms);' \
    '  return GHCLI_NO_DEADLINE;'

plant h2-unwritten-is-unclear src/engine/h2.c testH2 \
  'H2Unprocessed.WhenItWasNeverWritten @ h2-never-written' \
    'h->given <= x->begun_at ? GHCLI_PROCESSED_NO' \
    'h->given < x->begun_at ? GHCLI_PROCESSED_NO'

plant h2-quiet-unasked src/engine/h2.c testH2 \
  'H2Unprocessed.AConnectionLongQuietIsAskedFirst @ h2-asked-first' \
    'e->now_ms - h->heard_ms >= GHCLI_H2_CHECK_AFTER_MS' \
    'e->now_ms - h->heard_ms > GHCLI_H2_CHECK_AFTER_MS'

plant h2-nobody-is-a-timeout src/engine/h2.c testH2 \
  'H2Unprocessed.AConnectionLongQuietIsAskedFirst @ h2-nobody-there' \
    '    if (h->checking) {
      fail_all(' \
    '    if (!h->checking) {
      fail_all('

plant h2-cancel-untold src/engine/h2.c testH2 \
  'H2End.ACanceledRequestLeavesTheConnection @ h2-cancel-told' \
    '  if (x->ask == NULL && !e->failed) {' \
    '  if (x->ask != NULL && !e->failed) {'

plant h2-head-untimed src/engine/h2.c testH2 \
  'H2End.TheTimesOfAResponse @ h2-head-timed' \
    '  if (!x->head_done) {
    *out_setting = "response_head_ms";' \
    '  if (!x->head_done && x->answered) {
    *out_setting = "response_head_ms";'

plant h2-content-uncapped src/engine/h2.c testH2 \
  'H2End.ALimitEndsOneAndABrokenFrameAll @ h2-content-limit' \
    '  l.max_body_bytes = e->limits.max_content_bytes;
' \
    ''

plant h2-goaway-unsent src/engine/h2.c testH2 \
  'H2End.ALimitEndsOneAndABrokenFrameAll @ h2-goaway-sent' \
    '  fail_all(e, GHCLI_ENGINE_CLOSE, ghcli_engine_result(r),' \
    '  ghttp_h2_conn_output_consume(
      of(e)->conn, ghttp_h2_conn_output_size(of(e)->conn));
  fail_all(e, GHCLI_ENGINE_CLOSE, ghcli_engine_result(r),'

plant h2-content-leaks src/engine/h2.c testH2 \
  'H2Memory.EveryAllocationMayFail @ h2-memory-leak' \
    '  ghttp_buffer_destroy(x->content);
' \
    ''

# A client that can speak both offers HTTP/2 only.
plant version-first-wins src/client/tls.c testClient_h2 \
  'ClientVersion.IsTheBestThatAServerTakes @ version-chosen' \
    'n.alpn_count = protocol == GHCLI_PROTOCOL_ANY ? 2 : 1;' \
    'n.alpn_count = 1;'

plant h2-only-is-a-wish src/client/link.c testClient_h2 \
  'ClientVersion.IsNoOtherThanARequestAsksFor @ h2-or-nothing' \
    '  if (!two && l->protocol == GHCLI_PROTOCOL_HTTP2) {' \
    '  if (!two && l->protocol == GHCLI_PROTOCOL_HTTP2 && len > 0) {'

plant client-protocol-unread src/client/request.c testClient_h2 \
  'ClientVersion.IsTheClientsWhereARequestDoesNotSay @ client-protocol' \
    'options->protocol != GHCLI_PROTOCOL_ANY ? options->protocol : set->protocol;' \
    'options->protocol;'

plant key-without-the-protocol src/client/lane.c testClient_h2 \
  'ClientVersion.WithoutTlsIsHttp2OnlyWhenToldSo @ key-protocol' \
    '.protocol = (uint32_t)route->protocol,' \
    '.protocol = 0,'

plant old-version-unheard src/client/request.c testClient_h2 \
  'ClientVersion.AServerThatWantsTheOldOneIsRemembered @ old-version-asked-for' \
    '    if (old && r->protocol == GHCLI_PROTOCOL_ANY) {' \
    '    if (old && r->protocol != GHCLI_PROTOCOL_ANY) {'

# Only the next request knows of it.
plant old-version-forgotten src/client/origins.c testClient_h2 \
  'ClientVersion.AServerThatWantsTheOldOneIsRemembered @ old-remembered' \
    '  const int old = is_there(c, u);
' \
    '  const int old = is_there(c, u);
  GHCLI_OldOrigin * const first = c->old_origins;
  c->old_origins = NULL;
  c->old_origin_count = 0;
' \
    '  (void)GCU_MUTEX_UNLOCK(c->lock);
  return old;' \
    '  (void)GCU_MUTEX_UNLOCK(c->lock);
  gcu_allocator_free(c->alloc, first);
  return old;'

plant h2-required-again src/client/request.c testClient_h2 \
  'ClientVersion.AServerThatWantsTheOldOneIsRemembered @ h2-required-not-again' \
    'end->result == GHCLI_OK || (old && r->protocol != GHCLI_PROTOCOL_ANY)' \
    'end->result == GHCLI_OK'

plant old-origin-any-port src/client/origins.c testClient_h2 \
  'ClientVersion.RemembersSoManyServersAndForgetsTheOldest @ old-origin-port' \
    'o->port != u->port || ' \
    ''

plant old-origins-uncapped src/client/origins.c testClient_h2 \
  'ClientVersion.RemembersSoManyServersAndForgetsTheOldest @ old-origins-capped' \
    '> GHCLI_OLD_ORIGINS_MAX) {' \
    '> GHCLI_OLD_ORIGINS_MAX + 1) {'

plant h2-not-held-back src/client/lane.c testClient_h2 \
  'ClientH2.OneConnectionCarriesAllThatAreAskedAtOnce @ h2-shared' \
    'target.hold_back_ms = route->protocol == GHCLI_PROTOCOL_HTTP1 ? 0 : HOLD_BACK_MS;' \
    'target.hold_back_ms = 0;'

plant h2-closed-at-once src/client/link.c testClient_h2 \
  'ClientH2.OneConnectionCarriesAllThatAreAskedAtOnce @ h2-closed-in-order' \
    '    (void)ghcli_engine_drain(l->engine, ghcli_now_ms());
' \
    '    (void)ghcli_engine_drain(l->engine, ghcli_now_ms());
    close_now(l);
'

plant h2-refused-stays-refused src/client/retry.c testClient_h2 \
  'ClientH2.WhatAServerDidNotTakeIsSentAgain @ h2-refused-again' \
    '    if (f->cause == GHCLI_CAUSE_REFUSED) {' \
    '    if (f->cause == GHCLI_CAUSE_REFUSED && f->idempotent) {'

plant h2-head-limit-untold src/client/request.c testClient_h2 \
  'ClientH2.AHeadTooLargeForTheServerSaysSo @ h2-head-limit-told' \
    '            : begun == GHCLI_ERR_LIMIT       ? GHCLI_CAUSE_LIMIT
' \
    ''

plant h2-renegotiation-ignored src/client/link.c testClient_h2 \
  'ClientH2.ARenegotiationEndsTheConnection @ h2-renegotiation' \
    '  if (l->protocol == GHCLI_PROTOCOL_HTTP2 && l->opened) {
    fail(l, GHCLI_ERR_CORRUPT' \
    '  if (l->protocol == GHCLI_PROTOCOL_HTTP2 && !l->opened) {
    fail(l, GHCLI_ERR_CORRUPT'

# ---- The client -------------------------------------------------------------------

# The query is joined to the path by something else.
plant client-query-mark-dropped src/client/request.c testClient \
  'Client.AGetIsSentAndItsResponseTold @ request-as-sent' \
    "    target[url->path_len] = '?';" \
    "    target[url->path_len] = '/';"

# A request that names its own User-Agent gets the client one as well.
plant client-agent-twice src/client/request.c testClient \
  'Client.TheUserAgentIsReplacedOrLeftOut @ agent-once' \
    '    own = own && !is_named(&o->fields[i], "user-agent");' \
    '    own = own && o->fields[i].name_len > 0;'

# What was sent of the content is forgotten.
plant client-body-place-lost src/client/request.c testClient \
  'Client.ALargeBodyArrivesWhole @ body-carried' \
    '  r->body_at += taken;' \
    '  r->body_at = taken;'

# Content is given back whether the application took it or not.
plant client-content-consumed-itself src/client/request.c testClient \
  'Client.AServerIsMadeToWaitForContentNobodyConsumes @ content-bounded' \
    '    r->handler.on_content(r->user, r, data, len);
  } else if' \
    '    r->handler.on_content(r->user, r, data, len);
    (void)ghcli_engine_consume(&r->stream, ghcli_now_ms(), len);
  } else if'

# The end of the connection overtakes octets that wait for room.
plant client-eof-overtakes-held src/client/link.c testClient \
  'Client.WhatArrivedBeforeAResetIsToldFirst @ held-before-eof' \
    '    if (l->held_len == 0 && l->eof' \
    '    if (l->eof'

# A send tells of room before it says that there was none.
plant client-room-inside src/client/request.c testClient \
  'Client.RoomIsNeverToldFromInsideASend @ room-not-inside' \
    '  } else if (r->sending) {' \
    '  } else if (r->sending && r->depth == 0) {'

# localhost is looked up.
plant client-localhost-looked-up src/client/link.c testClient \
  'ClientPlaces.LocalhostIsThisMachineWithoutALookup @ localhost-not-asked' \
    '  if (ghcli_link_is_localhost(u)) {' \
    '  if (ghcli_link_is_localhost(u) && u->port == 0) {'

# A name that only ends in the letters is taken for this machine.
plant client-localhost-any-suffix src/client/link.c testClient \
  'ClientPlaces.LocalhostIsThisMachineWithoutALookup @ localhost-whole-label' \
    '      (len == n || u->host[len - n - 1] == '\''.'\'');' \
    '      len >= n;'

# The address rule never reaches the dial.
plant client-rule-not-passed src/client/link.c testClient \
  'ClientPlaces.ARuleRefusesWhateverLeadsToThisMachine @ rule-applied' \
    '  o.address_rule = l->ruled ? &l->rule : NULL;' \
    '  o.address_rule = NULL;'

# The rule of a request is not applied.
plant client-request-rule-ignored src/client/request.c testClient \
  'ClientPlaces.ARequestsRuleCanOnlyBeStricter @ request-rule-applied' \
    '    r->rule.allow &= options->address_rule->allow;' \
    '    r->rule.allow &= ~0u;'

# The rule of a request replaces that of the client.
plant client-request-rule-looser src/client/request.c testClient \
  'ClientPlaces.ARequestsRuleCanOnlyBeStricter @ request-rule-not-looser' \
    '    r->rule.allow &= options->address_rule->allow;' \
    '    r->rule.allow = options->address_rule->allow;'

# The answer of the allow callback is ignored.
plant client-allow-not-asked src/client/request.c testClient \
  'ClientPlaces.TheClientsCallbackRefusesAUrl @ allow-asked' \
    '  if (r->set->allow != NULL && !r->set->allow(r->set->allow_user, r->url)) {' \
    '  if (r->set->allow != NULL && r->set->allow(r->set->allow_user, r->url) < 0) {'

# No timer is set for the time of the whole request.
plant client-request-untimed src/client/request.c testClient \
  'ClientLimits.EachTimeLimitIsNamed @ request-ms' \
    '  uint64_t at = r->total_at < r->retry_at ?' \
    '  uint64_t at = r->total_at < r->retry_at && r->total_at == 0 ?'

# One connection more than the limit.
plant client-connections-uncapped src/client/client.c testClient \
  'ClientLimits.ConnectionsAreCounted @ connections-capped' \
    '(size_t)c->max_connections,' \
    '(size_t)c->max_connections + 1,'

# The end is told from inside the cancel.
plant client-cancel-inside src/client/request.c testClient \
  'ClientCancel.AnywhereItEndsOnceAndNeverInsideTheCall @ cancel-not-inside' \
    '  if (r->started) {
    r->canceled = 1;
    result = post(r);
  }
  (void)GCU_MUTEX_UNLOCK(r->lock);
' \
    '  if (r->started) {
    r->canceled = 1;
    result = post(r);
  }
  (void)GCU_MUTEX_UNLOCK(r->lock);
  if (r->begun && r->depth == 0) {
    enter(r);
    ghcli_request_fail(r, GHCLI_ERR_IO, GHCLI_CAUSE_CANCELED, NULL);
    leave(r);
  }
'

# A connection that is no longer wanted leaves its dial running.
plant client-dial-not-canceled src/client/link.c testClient \
  'ClientCancel.AnywhereItEndsOnceAndNeverInsideTheCall @ dial-canceled' \
    '    (void)gnio_dial_cancel(dial);
    ghcli_link_unref(l);
' \
    '    (void)dial;
'

# Callbacks go on after a release.
plant client-release-heard src/client/request.c testClient \
  'ClientCancel.FromInsideACallback @ release-silences' \
    '  return gcu_atomic_int_load(&r->silent) == 0;' \
    '  return gcu_atomic_int_load(&r->silent) >= 0;'

# A client is destroyed under a request that was not started.
plant client-destroyed-in-use src/client/client.c testClient \
  'ClientLife.AClientInUseIsNotDestroyed @ client-in-use' \
    '  if (gcu_atomic_size_load(&client->request_count) != 0) {' \
    '  if (gcu_atomic_size_load(&client->request_count) == SIZE_MAX) {'

# A User-Agent may split the head.
plant client-agent-unchecked src/client/settings.c testClient \
  'ClientRefuses.SettingsItCannotUse @ agent-checked' \
    '  if (!ghttp_field_is_sendable("User-Agent", 10, agent, strlen(agent))) {' \
    '  if (strlen(agent) > (size_t)1 << 20) {'

# A request is not judged until it is sent.
plant client-request-unchecked src/client/request.c testClient \
  'ClientRefuses.RequestsThatCannotBeSent @ request-checked' \
    '  return tunnel || !ghcli_engine_request_is_good(q) ? GHCLI_ERR_INVALID : GHCLI_OK;' \
    '  return tunnel ? GHCLI_ERR_INVALID : GHCLI_OK;'

# A fetch holds one octet more than it may.
plant client-fetch-one-over src/client/fetch.c testClient \
  'Fetch.CollectsAWholeResponse @ fetch-bounded' \
    '  if (len > f->max - f->len) {' \
    '  if (len > f->max + 1 - f->len) {'

# A fetch without a bound is taken.
plant client-fetch-zero-taken src/client/fetch.c testClient \
  'Fetch.HasNoDefaultBound @ fetch-zero-refused' \
    'options == NULL || max_bytes == 0 ||' \
    'options == NULL ||'

# A read loses an octet of what is left.
plant client-fiber-read-short src/client/fiber.c testClient_fiber \
  'ClientFiber.SendsAndReadsInOrder @ fiber-reads-all' \
    '  f->at += n;
  f->len -= n;' \
    '  f->at += n;
  f->len -= n + (f->len > n);'

# A response cut short reads as a whole one.
plant client-fiber-cut-hidden src/client/fiber.c testClient_fiber \
  'ClientFiber.WhatArrivedIsReadBeforeTheFailure @ fiber-says-cut' \
    '    return f->end.result;
  }
  const size_t n' \
    '    return GHCLI_OK;
  }
  const size_t n'

# ---- Connections kept, and requests sent again ------------------------------------

# A connection that has served a request says that it takes no more.
plant pool-never-reused src/client/link.c testClient_pool \
  'ClientPool.OneConnectionServesRequestAfterRequest @ connection-reused' \
    ' ? 0 : ghcli_engine_room(l->engine);' \
    ' ? 0 : ghcli_engine_room(l->engine) * (l->room > 0);'

# Requests for two hosts at one address share a connection.
plant pool-key-any-host src/client/lane.c testClient_pool \
  'ClientPool.OnlyWhatGoesToTheSamePlaceByTheSameRuleSharesOne @ key-host' \
    '  const char * host = ghcli_link_host(u, room, &host_len);
' \
    '  const char * host = ghcli_link_host(u, room, &host_len);
  host = "any.test";
  host_len = 8;
'

# A request under an address rule rides on a connection made without one.
plant pool-key-any-rule src/client/lane.c testClient_pool \
  'ClientPool.OnlyWhatGoesToTheSamePlaceByTheSameRuleSharesOne @ key-rule' \
    '  target.partition_len = sizeof partition;' \
    '  target.partition_len = 0;'

# One connection more to a place than the limit.
plant pool-key-uncapped src/client/lane.c testClient_pool \
  'ClientPool.RequestsWaitInTurnForTheOneConnection @ key-capped' \
    '(size_t)set->limits.max_connections_per_key;' \
    '(size_t)set->limits.max_connections_per_key + 1;'

# What a server says of how long it keeps a connection is not heard.
plant pool-keep-alive-unheard src/client/request.c testClient_pool \
  'ClientPool.AnIdleOneIsClosedInItsTimeOrTheServers @ keep-alive-heard' \
    '  ghcli_link_heard(r->link, head->fields);
' \
    ''

# The pool of a loop that is gone still counts.
plant pool-lane-counted src/client/lane.c testClient_pool \
  'ClientPool.ALoopMayGoBeforeItsConnections @ loop-first' \
    '  (void)gcu_atomic_size_fetch_sub(&c->connections, 1);' \
    '  (void)gcu_atomic_size_load(&c->connections);'

# A request that may have been acted on is sent again whatever it is.
plant retry-any-method src/client/retry.c testRetry \
  'Retry.AnUnclearFailureOnlyOnAKeptConnectionAndOnlyAnIdempotentRequest @ retry-idempotent' \
    'f->reused && f->idempotent && !s->unclear;' \
    'f->reused && !s->unclear;'
plant retry-a-post src/client/request.c testClient_pool \
  'ClientRetry.APostMayHaveBeenActedOnAndIsNot @ stale-post' \
    '  f.idempotent = r->idempotent;' \
    '  f.idempotent = 1;'

# And on a connection that was new, which no server had given up.
plant retry-on-a-new-one src/client/retry.c testRetry \
  'Retry.AnUnclearFailureOnlyOnAKeptConnectionAndOnlyAnIdempotentRequest @ retry-reused' \
    'f->reused && f->idempotent && !s->unclear;' \
    'f->idempotent && !s->unclear;'

# A retry that failed is retried.
plant retry-of-a-retry src/client/retry.c testRetry \
  'Retry.ARetryAfterAnUnclearFailureIsNotRepeated @ retry-of-a-retry' \
    'f->reused && f->idempotent && !s->unclear;' \
    'f->reused && f->idempotent;'

# One attempt more than there may be.
plant retry-too-often src/client/retry.c testRetry \
  'Retry.ThreeTimesIsTheMost @ retry-attempts' \
    '  if (s->automatic + 1 < GHCLI_ATTEMPTS_MAX) {' \
    '  if (s->automatic < GHCLI_ATTEMPTS_MAX) {'

# A policy repeats what is not idempotent.
plant retry-policy-any-method src/client/retry.c testRetry \
  'Retry.APolicyRepeatsItsStatusesAsOftenAsItSays @ policy-idempotent' \
    '  if (f->status != 0 && f->idempotent && f->policy' \
    '  if (f->status != 0 && f->policy'

# A connection that died unseen fails the request.
plant retry-never src/client/request.c testClient_pool \
  'ClientRetry.AGetWhoseKeptConnectionWasClosedIsSentOnANewOne @ stale-get' \
    '    } else if (how == GHCLI_RETRY_STOP) {
      if (' \
    '    } else if (how != GHCLI_RETRY_COUNT) {
      if ('

# The word of the application that it is to be sent once is not kept.
plant retry-once-ignored src/client/request.c testClient_pool \
  'ClientRetry.OnceIsOnce @ once' \
    '  if (r->once || r->why_cause' \
    '  if (r->why_cause'

# The retry goes to another connection that was kept as long.
plant retry-on-an-old-one src/client/request.c testClient_pool \
  'ClientRetry.TheOtherConnectionIsANewOne @ retry-on-new' \
    'how == GHCLI_RETRY_NEW ? GNIO_POOL_NEW : GNIO_POOL_ANY' \
    'how == GHCLI_RETRY_COUNT ? GNIO_POOL_NEW : GNIO_POOL_ANY'

# Content that cannot start over is sent from where it was.
plant retry-content-from-the-middle src/client/request.c testClient_pool \
  'ClientRetry.ContentIsSentAgainOnlyFromItsStart @ content-from-start' \
    '  f.repeatable = !r->sent || r->handler.on_rewind != NULL;' \
    '  f.repeatable = 1;' \
    '  if (r->sent) {
    if (!r' \
    '  if (r->sent && r->handler.on_rewind != NULL) {
    if (!r'

# A misdirected request is sent to the same connection again.
plant retry-misdirected-again src/client/retry.c testClient_pool \
  'ClientRetry.AMisdirectedRequestIsAskedOnceMoreElsewhere @ misdirected' \
    '    s->misdirected = 1;
    return GHCLI_RETRY_NEW;' \
    '    s->misdirected = 1;
    return GHCLI_RETRY_AGAIN;'

# The expectation that was refused is sent again.
plant retry-expect-kept src/client/request.c testClient_pool \
  'ClientRetry.AServerThatRefusesExpectIsAskedWithoutIt @ expect-dropped' \
    '    r->ask.expect_continue = 0;' \
    '    r->ask.expect_continue = 1;'

# The policy of the client is not used.
plant retry-policy-unused src/client/request.c testClient_pool \
  'ClientRetry.AStatusIsRepeatedByPolicyOnly @ policy-retry' \
    '  f.policy = &r->set->retry;' \
    '  f.policy = NULL;'

# What the server asks for is not waited.
plant retry-after-unheard src/client/request.c testClient_pool \
  'ClientRetry.TheServerSaysHowLongToWait @ retry-after' \
    '    ms += after;
' \
    ''

# ---- TLS ------------------------------------------------------------------------

# Every certificate is checked for one name.
plant client-tls-one-name src/client/link.c testClient_tls \
  'ClientTls.TheHostInTheUrlIsTheOneChecked @ tls-host-checked' \
    '  o->tls_host = u->host;
  o->tls_host_len = u->host_len;
' \
    '  o->tls_host = "server.test";
  o->tls_host_len = 11;
' \
    '  if (u->host_kind == GHCLI_HOST_NAME && u->host_len > 1 &&
      u->host[u->host_len - 1] == '\''.'\'') {' \
    '  if (u->host_len == 0) {'

# An expired certificate is told as a failure of TLS.
plant client-tls-expired-unnamed src/client/tls.c testClient_tls \
  'ClientTls.EachBadCertificateHasItsCauseAndNothingIsSent @ tls-cause' \
    '  case GTLS_ERR_CERT_EXPIRED:
    return GHCLI_CAUSE_CERT_EXPIRED;
' \
    ''

# A system without roots makes a client that trusts nobody.
plant client-tls-empty-system src/client/tls.c testClient_tls \
  'ClientTls.TheSystemsRootsAreTheDefault @ tls-no-roots' \
    '    if (r != GCERT_OK || gcert_trust_count(t->roots) == 0) {' \
    '    if (r != GCERT_OK && gcert_trust_count(t->roots) != 0) {'

# The application's own check is forgotten.
plant client-tls-policy-dropped src/client/tls.c testClient_tls \
  'ClientTls.TheApplicationMayRefuseAServer @ tls-policy' \
    '  c->peer_policy = s->peer_policy;
  c->peer_policy_user = s->peer_policy_user;
' \
    ''

# A connection that ends in the handshake is told as a cut response.
plant client-tls-close-is-a-cut src/client/link.c testClient_tls \
  'ClientTls.AServerThatDoesNotSpeakItIsToldApart @ tls-closed-in-handshake' \
    '  } else if (reason == GNIO_END_TLS_FAILED ||
      ((!l->opened || l->writing_early) && !l->closing)) {
    fail_tls(l);
' \
    '  } else if (reason == GNIO_END_TLS_FAILED) {
    fail_tls(l);
  } else if ((!l->opened || l->writing_early) && !l->closing) {
    fail(l, GHCLI_ERR_IO, GHCLI_CAUSE_CUT, NULL);
'

# A connection over TLS that is cut short is taken as a proper end.
plant client-tls-cut-is-whole src/client/link.c testClient_tls \
  'ClientTls.AConnectionCutShortIsNotTheEndOfTheContent @ tls-cut-short' \
    '      (void)ghcli_engine_eof(l->engine, ghcli_now_ms(), l->eof == EOF_CLEAN);' \
    '      (void)ghcli_engine_eof(l->engine, ghcli_now_ms(), l->eof != EOF_NONE);'

# The time of a handshake is not named.
plant client-tls-deadline-unnamed src/client/link.c testClient_tls \
  'ClientTls.TheHandshakeIsTimedAndCanBeCanceled @ tls-handshake-timed' \
    'GHCLI_CAUSE_TIMEOUT, "handshake_ms");' \
    'GHCLI_CAUSE_TIMEOUT, NULL);'

# The time of the whole request does not run during a handshake.
plant client-tls-handshake-untimed src/client/request.c testClient_tls \
  'ClientTls.TheHandshakeIsTimedAndCanBeCanceled @ tls-request-timed' \
    '  uint64_t at = r->total_at < r->retry_at ?' \
    '  uint64_t at = r->link != NULL && r->total_at < r->retry_at ?'

# The versions set are not used.
plant client-tls-versions-ignored src/client/tls.c testClient_tls \
  'ClientTls.TheVersionsAndSuitesAreTheApplicationsToSet @ tls-versions' \
    '  c->versions = s->versions;
' \
    '  c->versions = GTLS_VERSION_TLS13 | GTLS_VERSION_TLS12;
'

# The suites set are not used.
plant client-tls-suites-ignored src/client/tls.c testClient_tls \
  'ClientTls.TheVersionsAndSuitesAreTheApplicationsToSet @ tls-suites' \
    '  if (s->suites != NULL) {
    c->suites = s->suites;
    c->suite_count = s->suite_count;
  }
' \
    ''

# A certificate is shown to every origin.
plant client-identity-everywhere src/client/tls.c testClient_tls \
  'ClientIdentity.IsShownToItsOriginAndToNoOther @ identity-elsewhere' \
    'which = fits(&t->endpoints[i * PROTOCOLS], url) ? i : 0;' \
    'which = fits(&t->endpoints[i * PROTOCOLS], url) || url != NULL ? i : 0;'

# A failure of TLS after the handshake is told as a cut response.
plant client-tls-late-is-a-cut src/client/link.c testClient_tls \
  'ClientIdentity.OneTheServerRefusesIsToldAsSuch @ tls-fails-late' \
    '  } else if (reason == GNIO_END_TLS_FAILED ||' \
    '  } else if (0 ||'

# A server cannot ask for a certificate after the handshake.
plant client-identity-not-later src/client/tls.c testClient_tls \
  'ClientIdentity.MayBeAskedForAfterTheHandshake @ identity-later' \
    'c->post_handshake_auth = protocol != GHCLI_PROTOCOL_HTTP2 &&' \
    'c->post_handshake_auth = protocol > GHCLI_PROTOCOL_HTTP2 &&'

# An identity is for every port of its host.
plant client-identity-any-port src/client/tls.c testClient_tls \
  'ClientIdentity.IsMatchedByHostAndPort @ identity-port' \
    '  if (e->port != url->port) {
    return 0;
  }
' \
    ''

# A wildcard stands for more than one label.
plant client-identity-deep src/client/tls.c testClient_tls \
  'ClientIdentity.IsMatchedByHostAndPort @ identity-one-label' \
    '    len -= (size_t)(dot - host);
    host = dot;
' \
    '    if (len > strlen(want)) {
      host += len - strlen(want);
      len = strlen(want);
    }
'

# The application may choose an identity there is not.
plant client-identity-past-the-last src/client/tls.c testClient_tls \
  'ClientIdentity.MayBeChosenByTheApplication @ identity-out-of-range' \
    '    which = chosen < identities - 1 ? chosen + 1 : 0;' \
    '    which = chosen < identities ? chosen + 1 : 0;'

# A fetch may take as long as the handshake.
plant client-fetch-past-the-handshake src/client/tls.c testClient_tls \
  'ClientTls.SettingsItCannotUseAreExplained @ fetch-within-handshake' \
    '  if (s->revocation_fetch.fetch_ms >= with->handshake_ms) {' \
    '  if (s->revocation_fetch.fetch_ms > with->handshake_ms) {'

# Sessions are kept and not offered.
plant client-session-unused src/client/link.c testClient_tls \
  'ClientSessions.TheNextConnectionResumes @ session-resumed' \
    '  o.session = session;' \
    '  o.session = NULL;'

# A session is kept for a port, whatever the host.
plant client-session-any-host src/client/sessions.c testClient_tls \
  'ClientSessions.AreKeptByOriginAndIdentity @ session-host' \
    ' &&
      e->host_len == url->host_len && memcmp(e->host, url->host, e->host_len) == 0;' \
    ';' \
    '    h = (h ^ (unsigned char)host[i]) * 16777619u;
' \
    '    (void)host;
'

# A session is kept for a host, whatever the port.
plant client-session-any-port src/client/sessions.c testClient_tls \
  'ClientSessions.AreKeptByOriginAndIdentity @ session-port' \
    '  return e->endpoint == endpoint && e->port == url->port &&
' \
    '  return e->endpoint == endpoint &&
' \
    '  h = (h ^ port) * 16777619u;
' \
    '  (void)port;
'

# A session made with one certificate is offered with another.
plant client-session-any-identity src/client/sessions.c testClient_tls \
  'ClientSessions.AreKeptByOriginAndIdentity @ session-identity' \
    '  return e->endpoint == endpoint && e->port == url->port &&
' \
    '  (void)endpoint;
  return e->port == url->port &&
' \
    '  h = (h ^ (uint32_t)endpoint) * 16777619u;
' \
    '  (void)endpoint;
'

# A session past its time is offered.
plant client-session-stale src/client/sessions.c testClient_tls \
  'ClientSessions.AreKeptByOriginAndIdentity @ session-expired' \
    '        info.expires <= unix_s) {' \
    '        info.expires <= 0) {
      (void)unix_s;'

# One origin may fill the store.
plant client-session-many-an-origin src/client/sessions.c testClient_tls \
  'ClientSessions.AreBoundedTheOldestGoingFirst @ session-two-an-origin' \
    '++same > GHCLI_SESSIONS_PER_ORIGIN) {' \
    '++same > 1000) {'

# The store grows without end.
plant client-session-unbounded src/client/sessions.c testClient_tls \
  'ClientSessions.AreBoundedTheOldestGoingFirst @ session-bounded' \
    '  if (s->count == s->max) {' \
    '  if (s->count == SIZE_MAX) {'

# Sessions outlive a failure of their origin's TLS.
plant client-session-kept-on-failure src/client/link.c testClient_tls \
  'ClientSessions.OfAnOriginWhoseTlsFailsAreForgotten @ session-forgotten' \
    '    ghcli_sessions_forget(all, l->tls_number, l->url);' \
    '    (void)ghcli_sessions_count(all);'

# The fetcher is made and not used.
plant client-revocation-not-fetched src/client/tls.c testClient_tls \
  'ClientRevocation.ARevokedCertificateIsRefused @ revocation-fetched' \
    '    c->revocation_fetch = GTLS_REVOCATION_FETCH_ON;
' \
    ''

# The hard mode is not passed on.
plant client-revocation-always-soft src/client/tls.c testClient_tls \
  'ClientRevocation.TheHardModeRefusesWhatNothingSays @ revocation-hard' \
    '  c->revocation_mode = s->revocation;
' \
    ''

# The evidence fetched is thrown away.
plant client-revocation-forgotten src/client/tls.c testClient_tls \
  'ClientRevocation.WhatWasFetchedIsKept @ revocation-kept' \
    '  ec.revocation_store = t->evidence_ref;
' \
    ''

# Revocation is fetched from wherever the certificate says.
plant client-revocation-anywhere src/client/tls.c testClient_tls \
  'ClientRevocation.IsFetchedFromPublicAddressesOnly @ revocation-address-rule' \
    '  c.address_rule = s->revocation_address_rule;' \
    '  c.address_rule.allow = GNIO_ADDRESS_ALL;'

# Memory that ran out while an identity was checked is told as a bad setting.
plant client-identity-memory src/client/tls.c testClient_tls \
  'ClientTls.EveryAllocationMayFail @ tls-memory' \
    '    return r == GHCLI_ERR_OOM ? r : GHCLI_ERR_INVALID;' \
    '    return GHCLI_ERR_INVALID;'

# ---- Content codings -------------------------------------------------------------

plant decode-x-gzip-unknown src/decode/decode.c testDecode \
  'Decode.WhichCodingsAFieldNames @ coding-x-gzip' \
    'is(name, len, "gzip") || is(name, len, "x-gzip")' \
    'is(name, len, "gzip")'

plant decode-unknown-skipped src/decode/decode.c testDecode \
  'Decode.WhichCodingsAFieldNames @ coding-unknown' \
    '      } else {
        return 0;
' \
    '      } else {
        continue;
'

plant decode-third-left-out src/decode/decode.c testDecode \
  'Decode.WhichCodingsAFieldNames @ coding-three' \
    '      if (count == GHCLI_CODINGS_MAX) {
        return 0;' \
    '      if (count == GHCLI_CODINGS_MAX) {
        return count;'

plant decode-deflate-needs-zlib src/decode/decode.c testDecode \
  'Decode.WhatOtherToolsMade @ decode-raw-deflate' \
    '(s->in[0] & 0x0F) != 8' \
    '(s->in[0] & 0x0F) > 99'

plant decode-used-short src/decode/decode.c testDecode \
  'Decode.InPiecesOfAnySize @ decode-used' \
    '  d->untold += n;' \
    '  d->untold += n - 1;'

plant decode-first-coding-first src/decode/decode.c testDecode \
  'Decode.TwoAreUndoneFromTheLast @ decode-order' \
    'codings[codings_len - 1 - i]' \
    'codings[i]'

plant decode-one-member src/decode/decode.c testDecode \
  'Decode.SeveralInARowAreOne @ decode-members' \
    '        if (s->coding == GHCLI_CODING_GZIP &&' \
    '        if (s->coding == GHCLI_CODING_BR &&'

plant decode-one-frame src/decode/decode.c testDecode \
  'Decode.SeveralInARowAreOne @ decode-frames' \
    '"zstd.concat", 1' \
    '"zstd.concat", 0'

plant decode-cut-is-whole src/decode/decode.c testDecode \
  'Decode.WhatIsCutShortOrGoesOnIsNotWhole @ decode-cut' \
    'r = gcomp_decoder_finish(s->dec, &out);' \
    'r = GCOMP_OK;'

plant decode-trailing-dropped src/decode/decode.c testDecode \
  'Decode.WhatIsCutShortOrGoesOnIsNotWhole @ decode-trailing' \
    '        return GHCLI_DECODE_CORRUPT; // They come after its end.' \
    '        use(d, i, s->in_len);
        continue;'

plant decode-empty-refused src/decode/decode.c testDecode \
  'Decode.WhatIsCutShortOrGoesOnIsNotWhole @ decode-empty' \
    '        s->done = 1; // No octets' \
    '        return GHCLI_DECODE_CORRUPT; // No octets'

plant decode-size-off-by-one src/decode/decode.c testDecode \
  'Decode.NoMoreThanTheLimit @ decode-size' \
    's->made > d->max_bytes' \
    's->made - 1 > d->max_bytes'

plant decode-ratio-of-little src/decode/decode.c testDecode \
  'Decode.NoMoreThanTheRatioOnceItMatters @ ratio-small' \
    's->made > GHCLI_RATIO_FROM &&' \
    's->made > 0 &&'

plant decode-ratio-unkept src/decode/decode.c testDecode \
  'Decode.NoMoreThanTheRatioOnceItMatters @ ratio-kept' \
    '      ? GHCLI_DECODE_RATIO
' \
    '      ? GHCLI_DECODE_DATA
'

plant decode-middle-uncounted src/decode/decode.c testDecode \
  'Decode.WorkInTheMiddleIsCountedToo @ ratio-of-the-middle' \
    '      return count(d, s, out.used);' \
    '      return i + 1 == d->count ? count(d, s, out.used) : GHCLI_DECODE_DATA;'

plant decode-any-window src/decode/decode.c testDecode \
  'Decode.AZstdWindowIsAtMostEightMebibytes @ decode-window' \
    '"limits.max_window_bytes", GHCLI_ZSTD_WINDOW_MAX' \
    '"limits.max_window_bytes", 2 * GHCLI_ZSTD_WINDOW_MAX'

plant decode-stage-leaked src/decode/decode.c testDecode \
  'Decode.EveryAllocationMayFail @ decode-leak' \
    '    gcomp_decoder_destroy(d->stages[i].dec);' \
    '    gcomp_decoder_destroy(i > 0 ? d->stages[i].dec : NULL);'

plant decoded-not src/client/request.c testClient_decode \
  'ClientDecode.ContentComesDecoded @ decoded' \
    '  if (count > 0) {
    const GHCLI_Client' \
    '  if (count > 1) {
    const GHCLI_Client'

plant decoded-unasked src/client/request.c testClient_decode \
  'ClientDecode.ContentThatIsNotToBeDecodedComesAsItIs @ as-it-came' \
    '  r->decode = decode;' \
    '  r->decode = 1;'

plant decoded-range-asks src/client/request.c testClient_decode \
  'ClientDecode.ContentThatIsNotToBeDecodedComesAsItIs @ accept-encoding-unasked' \
    '!is_named(&o->fields[i], "range")' \
    '!is_named(&o->fields[i], "ranges")'

plant decoded-head-too src/client/request.c testClient_decode \
  'ClientDecode.AHeadHasNoContentToDecode @ decoded-head' \
    '!r->decode || is_head ||' \
    '!r->decode || (is_head && head->status == 0) ||'

plant decoded-trailers-lost src/client/request.c testClient_decode \
  'ClientDecode.TrailersComeAfterTheContent @ decoded-trailers' \
    'if (r->trailers != NULL && r->handler' \
    'if (r->trailers != NULL && r->redirects > 99 && r->handler'

plant decoded-unread-unbounded src/client/request.c testClient_decode \
  'ClientDecode.WhatIsNotReadIsNotDecoded @ decoded-held-back' \
    'r->unread < most && !r->ended' \
    'r->unread < 4 * most && !r->ended' \
    'most - r->unread, &data' \
    '4 * most - r->unread, &data'

plant decoded-consume-anything src/client/request.c testClient_decode \
  'ClientDecode.WhatIsNotReadIsNotDecoded @ decoded-consume-more' \
    '    if (len > r->unread) {' \
    '    if (len > r->unread + 1) {'

plant decoded-ratio-misnamed src/client/request.c testClient_decode \
  'ClientDecode.ContentThatIsNotWholeOrTooMuch @ decoded-failure' \
    'GHCLI_CAUSE_LIMIT, "max_decoded_ratio"' \
    'GHCLI_CAUSE_LIMIT, "max_content_bytes"'

plant decoded-cut-is-content src/client/request.c testClient_decode \
  'ClientDecode.AConnectionCutTellsWhatCame @ decoded-cut' \
    '      if (end->result == GHCLI_OK) {
        ghcli_decoder_end(r->decoder);
      }' \
    '      ghcli_decoder_end(r->decoder);'

plant decoded-memory-is-content src/client/request.c testClient_decode \
  'ClientDecode.EveryAllocationMayFail @ decoded-memory-told' \
    '    case GHCLI_DECODE_MEMORY:
      ghcli_request_fail(r, GHCLI_ERR_OOM, GHCLI_CAUSE_MEMORY, NULL);' \
    '    case GHCLI_DECODE_MEMORY:
      ghcli_request_fail(r, GHCLI_ERR_OOM, GHCLI_CAUSE_CONTENT, NULL);'

plant decoded-trailers-leaked src/client/request.c testClient_decode \
  'ClientDecode.EveryAllocationMayFail @ decoded-memory-leak' \
    '  ghttp_headers_destroy(r->trailers);
' \
    ''

# ---- Authentication ----------------------------------------------------------------

plant auth-quoted-pair src/auth/challenge.c testAuth \
  'Challenge.AFieldIsAListOfThem @ challenge-quoted' \
    '    if (*r->at == '\''\\'\'') {
      r->at++;' \
    '    if (*r->at == '\''\\'\'' && r->at[1] == '\'' '\'') {
      r->at++;'

plant auth-param-is-a-scheme src/auth/challenge.c testAuth \
  'Challenge.AFieldIsAListOfThem @ challenge-next' \
    '  while (*p == '\'' '\'' || *p == '\''\t'\'') {
    p++;
  }
  return *p == '\''='\'';' \
    '  return *p == '\''='\'';'

plant auth-token68-unread src/auth/challenge.c testAuth \
  'Challenge.AFieldIsAListOfThem @ challenge-token68' \
    '      c.token68 = token68(r);' \
    '      c.token68 = NULL;'

plant auth-broken-kept src/auth/challenge.c testAuth \
  'Challenge.WhatIsBrokenIsLeftOut @ challenge-broken' \
    '      out->count = count;
' \
    '      out->count = count + (out->count > count);
'

plant auth-param-twice src/auth/challenge.c testAuth \
  'Challenge.WhatIsBrokenIsLeftOut @ challenge-twice' \
    '    if (!twice) {' \
    '    if (!twice || c.count > 0) {'

plant auth-old-digest-untold src/auth/challenge.c testAuth \
  'Challenge.WhatAnApplicationIsTold @ challenge-told' \
    'terms.hash == GHCLI_DIGEST_MD5 || (!terms.auth && !terms.auth_int);' \
    'terms.hash == GHCLI_DIGEST_MD5;'

plant auth-session-key src/auth/digest.c testAuth \
  'Digest.KnownAnswers @ digest-response' \
    '    add_next(&h, f->nonce);
    add_next(&h, f->cnonce);
    end(&h, a1);' \
    '    add_next(&h, f->nonce);
    end(&h, a1);'

plant auth-control-in-name src/auth/credentials.c testAuth \
  'Credentials.WhatCanBeAdded @ credential-checked' \
    '(unsigned char)*p < 0x20 || *p == 0x7F' \
    '(unsigned char)*p < 0x20'

plant auth-store-unbounded src/auth/credentials.c testAuth \
  'Credentials.ThereAreOnlySoMany @ credentials-bounded' \
    's->count == GHCLI_CREDENTIALS_MAX' \
    's->count == GHCLI_CREDENTIALS_MAX + 1'

plant auth-basic-not-composed src/auth/credentials.c testAuth \
  'Credentials.Basic @ basic-composed' \
    '  const int composed = s != NULL && s->utf8;' \
    '  const int composed = s == NULL;'

plant auth-basic-with-colon src/auth/credentials.c testAuth \
  'Credentials.Basic @ basic-colon' \
    '  return e->username != NULL && strchr(e->username, '\'':'\'') == NULL;' \
    '  return e->username != NULL;'

plant auth-basic-everywhere src/auth/credentials.c testAuth \
  'Credentials.BasicIsSentUnaskedBelowWhereItWasAsked @ basic-place' \
    'ask->url->path[len - 1] != '\''/'\''' \
    'ask->url->path[len - 1] != '\''\0'\'''

plant auth-any-scheme src/auth/credentials.c testAuth \
  'Credentials.BasicIsSentUnaskedBelowWhereItWasAsked @ credential-scheme' \
    'e->scheme == u->scheme && e->port == u->port' \
    '(e->port == u->port || e->scheme != u->scheme)'

plant auth-any-port src/auth/credentials.c testAuth \
  'Credentials.BasicIsSentUnaskedBelowWhereItWasAsked @ credential-port' \
    'e->scheme == u->scheme && e->port == u->port' \
    'e->scheme == u->scheme'

plant auth-refused-kept src/auth/credentials.c testAuth \
  'Credentials.BasicIsSentUnaskedBelowWhereItWasAsked @ refused-not-again' \
    '  Space ** at = space_of(s, answer->space);
  if (at != NULL) {' \
    '  Space ** at = space_of(s, answer->space);
  if (at != NULL && answer->space == 0) {'

plant auth-md5-unasked src/auth/credentials.c testAuth \
  'Credentials.TheStrongestIsPicked @ strongest' \
    '(old && !e->allow_old_digest)' \
    '(old && !e->allow_old_digest && e->ahead)'

plant auth-basic-before-bearer src/auth/credentials.c testAuth \
  'Credentials.TheStrongestIsPicked @ strongest' \
    'e->token != NULL ? 4' \
    'e->token != NULL ? 1'

plant auth-any-realm-first src/auth/credentials.c testAuth \
  'Credentials.ForTheRealmTheyAreFor @ own-realm' \
    '        return e;
' \
    '        any = any ? any : e;
'

plant auth-unescaped src/auth/credentials.c testAuth \
  'Credentials.DigestIsWrittenAsServersReadIt @ digest-quoted' \
    'if (*text == '\''"'\'' || *text == '\''\\'\'') {' \
    'if (*text == '\''"'\'') {'

plant auth-name-raw src/auth/credentials.c testAuth \
  'Credentials.DigestIsWrittenAsServersReadIt @ digest-encoded-name' \
    'is_ascii(p->username)' \
    '(is_ascii(p->username) || s->nc > 0)'

plant auth-userhash-ignored src/auth/credentials.c testAuth \
  'Credentials.DigestIsWrittenAsServersReadIt @ digest-userhash' \
    '  if (s->terms.userhash) {
    add_quoted(' \
    '  if (s->terms.userhash && s->nc == 0) {
    add_quoted('

plant auth-count-stands src/auth/credentials.c testAuth \
  'Credentials.DigestCountsItsAnswers @ digest-count' \
    '  a->nc = ++s->nc;' \
    '  a->nc = s->nc = 1;'

plant auth-cnonce-constant src/auth/credentials.c testAuth \
  'Credentials.DigestCountsItsAnswers @ digest-cnonce' \
    '  if (s->terms.session) {
    memcpy' \
    '  if (!s->terms.session || s->nc < 9) {
    memcpy'

plant auth-space-renumbered src/auth/credentials.c testAuth \
  'Credentials.DigestCountsItsAnswers @ space-kept' \
    '      made->id = p->id;' \
    '      made->id = ++s->last_id;'

plant auth-session-cnonce src/auth/credentials.c testAuth \
  'Credentials.DigestCountsItsAnswers @ digest-session' \
    '  if (s->terms.session) {
    memcpy' \
    '  if (s->terms.session && s->nc == 0) {
    memcpy'

plant auth-domain-ignored src/auth/credentials.c testAuth \
  'Credentials.DigestGoesWhereItsDomainSays @ digest-domain' \
    'if (domain == NULL || ask->proxy || domain[' \
    'if (domain == NULL || domain[0] != 1 || domain['

plant auth-aged-anyway src/auth/credentials.c testAuth \
  'Credentials.OnlyAnAgedNonceIsAnsweredTwice @ digest-aged' \
    '(stale_only && !d.stale)' \
    '(stale_only && !d.stale && !d.auth)'

plant auth-basic-repeated src/auth/credentials.c testAuth \
  'Credentials.OnlyAnAgedNonceIsAnsweredTwice @ basic-refused-once' \
    'refused->credential == e->id && refused->scheme == *out_scheme' \
    'refused->credential == 0 && refused->scheme == *out_scheme'

plant auth-int-of-nothing src/auth/credentials.c testAuth \
  'Credentials.IntegrityNeedsTheContent @ digest-int-streamed' \
    '(!d.auth && d.auth_int && ask->streams)' \
    '(!d.auth && !d.auth_int && ask->streams)'

plant auth-proof-ignored src/auth/credentials.c testAuth \
  'Credentials.AServerProvesItselfAndGivesTheNextNonce @ digest-proof' \
    '  return gsec_equal(lower, a->rspauth, len) == GSEC_OK;' \
    '  return gsec_equal(lower, a->rspauth, len) != GSEC_ERR_INVALID;'

plant auth-proof-of-another src/auth/credentials.c testAuth \
  'Credentials.AServerProvesItselfAndGivesTheNextNonce @ digest-proof-cnonce' \
    'its_cnonce == NULL ||
        strcmp(its_cnonce, a->cnonce) != 0' \
    'its_cnonce == NULL'

plant auth-next-nonce-counted-on src/auth/credentials.c testAuth \
  'Credentials.AServerProvesItselfAndGivesTheNextNonce @ digest-nextnonce' \
    '        (*at)->nc = 0;
' \
    ''

plant auth-spaces-unbounded src/auth/credentials.c testAuth \
  'Credentials.OldPlacesAreForgotten @ spaces-bounded' \
    '++count == SPACES_MAX' \
    '++count == SPACES_MAX + 1'

plant auth-nonce-leaked src/auth/credentials.c testAuth \
  'Credentials.EveryAllocationMayFail @ auth-leak' \
    '  free_text(a, s->nonce);
' \
    ''

plant auth-never-answered src/client/request.c testClient_auth \
  'ClientAuth.AChallengeIsAnsweredOnTheSameConnection @ challenge-answered' \
    'head->status != 401 || r->own_answer' \
    'head->status != 407 || r->own_answer'

plant auth-answered-twice src/auth/credentials.c testClient_auth \
  'ClientAuth.AWrongAnswerIsNotRepeated @ refused-told' \
    '  if (!t->answered || aged) {
    result = ghcli_credentials_choose(
        store, ask, challenges, &t->answer, t->answered, &t->space);' \
    '  if (t->answered < 5 || aged) {
    static const GHCLI_AuthAnswer nothing = {0};
    result = ghcli_credentials_choose(
        store, ask, challenges, &nothing, 0, &t->space);'

plant auth-refused-sent-ahead src/auth/credentials.c testClient_auth \
  'ClientAuth.AWrongAnswerIsNotRepeated @ refused-forgotten' \
    '    ghcli_credentials_refuse(store, &t->answer);
' \
    ''

plant auth-aged-forever src/auth/credentials.c testClient_auth \
  'ClientAuth.DigestIsRenewedOnceWhenItsNonceHasAged @ aged-once' \
    't->answered && !t->renewed &&' \
    't->answered && t->renewed < 9 &&'

plant auth-proof-unread src/client/request.c testClient_auth \
  'ClientAuth.AServerThatCannotProveItselfFailsIt @ proof-looked-at' \
    'head->status != 401 && !learn(r, head->fields)' \
    'head->status == 401 && !learn(r, head->fields)'

plant auth-content-lost src/client/request.c testClient_auth \
  'ClientAuth.ContentGoesAgain @ challenge-content' \
    '      (r->sent && r->handler.on_rewind == NULL)) {
    return 0;
  }
  GHCLI_Challenges c;' \
    '      (r->sent && r->handler.on_rewind == NULL && !r->streams)) {
    return 0;
  }
  r->sent = 0;
  GHCLI_Challenges c;'

plant auth-own-field-doubled src/client/request.c testClient_auth \
  'ClientAuth.AFieldOfTheApplicationsOwnIsLeftAlone @ own-answer' \
    'r->own_answer || is_named(' \
    'r->own_answer || !is_named('

plant auth-application-unasked src/client/request.c testClient_auth \
  'ClientAuth.TheApplicationIsAskedOnce @ application-asked' \
    'r->handler.on_challenge == NULL || r->asked ||' \
    'r->handler.on_challenge == NULL || r->attempts > 0 ||'

plant auth-application-asked-again src/client/request.c testClient_auth \
  'ClientAuth.TheApplicationIsAskedOnce @ application-asked-once' \
    '  r->asked = 1;' \
    '  r->asked = r->attempts > 4;'

plant auth-request-store-ignored src/client/request.c testClient_auth \
  'ClientAuth.ARequestsStoreIsInPlaceOfTheClients @ own-store' \
    'options->credentials ? options->credentials : client->credentials' \
    'client->credentials ? client->credentials : options->credentials'

plant auth-follows-a-redirect src/client/request.c testClient_auth \
  'ClientAuth.NothingGoesToAnotherOriginNorBackFromIt @ store-stays' \
    '    ghcli_credentials_release(r->credentials);
    r->given = NULL;
    r->credentials = NULL;' \
    '    r->given = NULL;'

plant auth-in-the-open src/client/request.c testClient_auth \
  'ClientAuth.NoSecretGoesOutInTheOpen @ in-the-open' \
    '  if (!is_open(r) || !has_secret(r)) {' \
    '  if (!is_open(r) || !has_secret(r) || r->credentials != NULL) {'

plant auth-sensitive-in-the-open src/client/request.c testClient_auth \
  'ClientAuth.NoSecretGoesOutInTheOpen @ in-the-open' \
    '    if (f->sensitive || is_named(f, "authorization")' \
    '    if (is_named(f, "authorization")'

plant auth-localhost-is-open src/client/link.c testClient_auth \
  'ClientAuth.ThisMachineIsNotInTheOpen @ this-machine' \
    'ghcli_link_is_localhost(u);' \
    '0;'

plant auth-memory-told-as-policy src/client/request.c testClient_auth \
  'ClientAuth.EveryAllocationMayFail @ auth-memory-told' \
    '        result == GHCLI_ERR_OOM             ? GHCLI_CAUSE_MEMORY
' \
    '        result == GHCLI_ERR_LIMIT           ? GHCLI_CAUSE_MEMORY
'

plant auth-answer-leaked src/client/request.c testClient_auth \
  'ClientAuth.EveryAllocationMayFail @ auth-memory-leak' \
    '  ghcli_auth_answer_clear(&r->who.answer);
  ghcli_auth_answer_clear(&r->proxy_who.answer);
  ghcli_credentials_release(r->given);' \
    '  ghcli_auth_answer_clear(&r->proxy_who.answer);
  ghcli_credentials_release(r->given);'

plant fuzz-decode-ratio src/decode/decode.c fuzz-replay \
  'no more than the ratio' \
    '(s->made - 1) / d->max_ratio >= d->used' \
    '(s->made - 1) / d->max_ratio >= 20 * d->used'

plant fuzz-decode-trailing src/decode/decode.c fuzz-replay \
  'all is used of what is whole' \
    '        return GHCLI_DECODE_CORRUPT; // They come after its end.' \
    '        return GHCLI_DECODE_DONE;'

plant fuzz-challenge-injection src/auth/credentials.c fuzz-replay \
  'an answer is a field value' \
    '  add_quoted(t, "realm", s->realm);' \
    '  add_quoted(t, "realm\r\nX", s->realm);'

# ---- Proxies ---------------------------------------------------------------------

plant proxy-url-zero src/proxy/chain.c testProxy \
  'ProxyChain.WhoAsksInAUrl @ proxy-url-zero' \
    '    if (c == '\''\0'\'') {
      return NULL;
    }
' \
    ''

plant proxy-none-suffix src/proxy/rules.c testProxy \
  'ProxyRules.NamesThatAreExcepted @ proxy-none-suffix' \
    '      (len == n || host[len - n - 1] == '\''.'\'');' \
    '      len >= n;'

plant proxy-none-bits src/proxy/rules.c testProxy \
  'ProxyRules.NetworksThatAreExcepted @ proxy-none-bits' \
    '>> (8 - rest)) == 0' \
    '>> 8) == 0'

plant proxy-env-cgi src/proxy/rules.c testProxy \
  'ProxyEnvironment.TheOneThatARequestMaySetIsNotRead @ proxy-env-cgi' \
    '.http = getenv("http_proxy"),' \
    '.http = variable("http_proxy", "HTTP_PROXY"),'

plant connect-used src/proxy/connect.c testConnect \
  'Connect.ASuccessOpensAndNothingAfterItIsTouched @ connect-used' \
    '      *out_used = off;' \
    '      *out_used = len;'

plant connect-content-bound src/proxy/connect.c testConnect \
  'Connect.WhatIsKeptOfItIsBounded @ connect-content-bound' \
    '  const size_t n = len < room ? len : room;' \
    '  const size_t n = len + 0 * room;'

plant connect-interims src/proxy/connect.c testConnect \
  'Connect.InterimsAreCounted @ connect-interims' \
    '++c->interims > INTERIMS_MAX' \
    '++c->interims > 1000'

plant connect-again src/proxy/connect.c testConnect \
  'Connect.ANonceMayAgeOnce @ connect-again' \
    '  c->talk.answered = 1;
' \
    ''

plant connect-learns src/proxy/connect.c testConnect \
  'Connect.DigestIsOfTheTunnelAndItsNonceAges @ connect-learns' \
    'fields, "proxy-authentication-info");' \
    'fields, "authentication-info");'

plant proxy-forward-key src/client/lane.c testClient_proxy \
  'ClientForward.AsAServerItHasOtherConnections @ proxy-forward-key' \
    '.forward = route->forward ? 1u : 0u' \
    '.forward = 0'

plant proxy-407-told src/client/request.c testClient_proxy \
  'ClientForward.A407ThatCannotBeAnsweredIsNoResponse @ proxy-407' \
    'head->status == 407 && r->route.forward' \
    'head->status == 407 && r->route.forward > 1'

plant proxy-407-unbounded src/client/request.c testClient_proxy \
  'ClientForward.HowMuchOfARefusalIsKept @ proxy-407-bound' \
    '  const size_t n = len < room ? len : room;' \
    '  const size_t n = len + 0 * room;'

plant proxy-trace src/client/request.c testClient_proxy \
  'ClientForward.ATraceSaysNothingOfWhoAsks @ proxy-trace' \
    '  return trace ? NULL : passer(r)->store;' \
    '  return trace > 1 ? NULL : passer(r)->store;'

plant proxy-localhost-open src/client/request.c testClient_proxy \
  'ClientForward.PastAProxyThisMachineIsAnother @ proxy-localhost-open' \
    '(r->route.way == NULL && ghcli_link_is_here(u))' \
    'ghcli_link_is_here(u)'

plant proxy-secret-inside src/client/request.c testClient_proxy \
  'ClientTunnel.TlsIsWithTheServerAndTheProxySeesItsPlace @ proxy-secret-inside' \
    '  if (result == GHCLI_OK && r->route.forward) {
    const GHCLI_AuthAsk ask = proxy_ask_of(r);
    result = ghcli_auth_say(' \
    '  if (result == GHCLI_OK && r->route.way != NULL) {
    const GHCLI_AuthAsk ask = proxy_ask_of(r);
    result = ghcli_auth_say(' \
    '  if (r->route.forward && r->proxy_who.answer.value != NULL) {' \
    '  if (r->proxy_who.answer.value != NULL) {'

plant proxy-refusal-opens src/proxy/connect.c testClient_proxy \
  'ClientTunnel.WhatAProxySaysInsteadIsNeverTheServers @ proxy-refusal' \
    '  if (status < 300) {' \
    '  if (status < 500) {'

plant proxy-407-inside src/client/request.c testClient_proxy \
  'ClientTunnel.A407FromTheServerIsAResponse @ proxy-407-inside' \
    'head->status == 407 && r->route.forward' \
    'head->status == 407 && r->route.way != NULL'

plant proxy-redial-never src/client/link.c testClient_proxy \
  'ClientTunnel.WhoAsksMayNeedAnotherConnection @ proxy-redial' \
    'r->again && l->dials <= most' \
    'r->again && l->dials < most / 2'

plant proxy-redial-blame src/client/link.c testClient_proxy \
  'ClientTunnel.AProxyThatAskedIsNotToBlameForTheServer @ proxy-redial-blame' \
    '    memset(&l->proxy, 0, sizeof l->proxy);
' \
    ''

plant proxy-redial-unbounded src/client/link.c testClient_proxy \
  'ClientTunnel.AProxyThatAsksForGoodIsGivenUp @ proxy-redial-bound' \
    'l->dials <= most' \
    'l->dials <= 9 * most'

plant proxy-local-lookup src/client/link.c testClient_proxy \
  'ClientSocks.ANameIsLookedUpByTheProxy @ proxy-local-lookup' \
    '  if (o->route != NULL) {' \
    '  if (o->route != NULL && !ghcli_link_is_localhost(u)) {'

plant proxy-absolute-inside src/client/request.c testClient_proxy \
  'ClientSocks.ANameIsLookedUpByTheProxy @ proxy-absolute-inside' \
    '->kind != GHCLI_PROXY_SOCKS5;' \
    '->kind != GHCLI_PROXY_HTTPS;'

plant proxy-whose-tls src/client/link.c testClient_proxy \
  'ClientTlsProxy.IsCheckedLikeAServer @ proxy-whose-tls' \
    '    if (l->forward && l->proxy.failed == 0' \
    '    if (l->forward > 1 && l->proxy.failed == 0'

plant proxy-identity src/proxy/way.c testClient_proxy \
  'ClientTlsProxy.IsShownOnlyWhatIsForProxies @ proxy-identity' \
    'c->proxy_tls ? url : NULL, GHCLI' \
    'url, GHCLI'

plant proxy-key src/client/lane.c testClient_proxy \
  'ClientProxies.AConnectionIsForItsOwnWay @ proxy-key' \
    '  (void)ghcli_link_options(set, route, &o);
' \
    '  (void)ghcli_link_options(set, route, &o);
  o.route = NULL;
'

plant proxy-ways-unbounded src/proxy/way.c testClient_proxy \
  'ClientProxies.MoreChainsThanAreRemembered @ proxy-ways-bound' \
    '> GHCLI_WAYS_MAX' \
    '> 1000'

plant proxy-past-any-rule src/client/request.c testClient_proxy \
  'ClientProxyRule.AnAddressRuleNeedsLeaveToGoThroughOne @ proxy-rule' \
    '(!set->proxy_past_rule || !ghcli' \
    '(!ghcli'

plant proxy-rule-literal src/client/request.c testClient_proxy \
  'ClientProxyRule.AnAddressRuleNeedsLeaveToGoThroughOne @ proxy-rule-literal' \
    '(!set->proxy_past_rule || !ghcli_link_is_allowed(r->url, &r->rule))' \
    '!set->proxy_past_rule'

plant proxy-field src/client/request.c testClient_proxy \
  'ClientProxyRule.WhatIsForAProxyIsNoField @ proxy-field' \
    ' ||
        is_named(f, "proxy-authorization")) {' \
    ') {'

plant proxy-way-leaked src/client/request.c testClient_proxy \
  'ClientProxyMemory.EveryAllocationMayFail @ proxy-leak' \
    '  ghcli_way_release(r->route.way);
' \
    ''

plant fuzz-proxy-url src/proxy/chain.c fuzz-replay \
  'read again it is the same' \
    '      c = (char)(high * 16 + low);' \
    '      c = (char)(high * 16 + low + 1);'

plant fuzz-proxy-list src/proxy/rules.c fuzz-replay \
  'a list is its members' \
    'static const char between[] = ", \t\r\n";' \
    'static const char between[] = " \t\r\n";'

plant fuzz-connect-cut src/proxy/connect.c fuzz-replay \
  'an answer means the same however it is cut' \
    '    memcpy(all + r->content_len, data, n);' \
    '    memcpy(all, data, n);'

# ---- Redirects -------------------------------------------------------------------

plant redirect-head-becomes-get src/client/redirect.c testRedirect \
  'Redirect.TheMethodThatFollows @ redirect-head-kept' \
    '    return !is(f->method, f->method_len, "GET") &&
        !is(f->method, f->method_len, "HEAD");' \
    '    return !is(f->method, f->method_len, "GET");'

plant redirect-post-kept src/client/redirect.c testRedirect \
  'Redirect.TheMethodThatFollows @ redirect-post' \
    'is(f->method, f->method_len, "POST") && !f->policy->keep_post;' \
    'is(f->method, f->method_len, "POST") && f->policy->keep_post;'

plant redirect-keep-post-unread src/client/redirect.c testRedirect \
  'Redirect.TheMethodThatFollows @ redirect-keep-post' \
    'is(f->method, f->method_len, "POST") && !f->policy->keep_post;' \
    'is(f->method, f->method_len, "POST");'

plant redirect-query-becomes-get src/client/redirect.c testRedirect \
  'Redirect.TheMethodThatFollows @ redirect-others-kept' \
    'is(f->method, f->method_len, "POST") && !f->policy->keep_post;' \
    '!is(f->method, f->method_len, "GET") &&
        !is(f->method, f->method_len, "HEAD") && !f->policy->keep_post;'

plant redirect-see-other-keeps src/client/redirect.c testRedirect \
  'Redirect.TheMethodThatFollows @ redirect-see-other' \
    '    return !is(f->method, f->method_len, "GET") &&
        !is(f->method, f->method_len, "HEAD");' \
    '    return is(f->method, f->method_len, "POST");'

plant redirect-any-status src/client/redirect.c testRedirect \
  'Redirect.OtherResponsesLeadNowhere @ redirect-status' \
    '  if (f->status != 301 && f->status != 302 && f->status != 303 && f->status != 307 &&
      f->status != 308) {' \
    '  if (f->status < 300 || f->status > 399) {'

plant redirect-host-is-origin src/client/redirect.c testRedirect \
  'Redirect.WhereItLeads @ redirect-port-is-other' \
    '!ghcli_url_origin_equal(f->url, to);' \
    'f->url->host_len != to->host_len ||
        memcmp(f->url->host, to->host, to->host_len) != 0;'

plant redirect-fragment-lost src/client/redirect.c testRedirect \
  'Redirect.AFragmentStaysUnlessThereIsANewOne @ redirect-fragment' \
    '  if (to->fragment == NULL && f->url->fragment != NULL) {' \
    '  if (to->fragment != NULL && f->url->fragment == NULL && to->port == 0) {'

plant redirect-first-of-two src/client/redirect.c testRedirect \
  'Redirect.ALocationThatCannotBeAskedIsNotFollowed @ redirect-two-locations' \
    '      ghttp_headers_find(f->fields, "location", at + 1) != GHTTP_HEADERS_NPOS ||
' \
    ''

plant redirect-without-tls src/client/redirect.c testRedirect \
  'Redirect.ALocationThatCannotBeAskedIsNotFollowed @ redirect-no-tls' \
    '  if (to->scheme == GHCLI_SCHEME_HTTPS && !f->secure) {' \
    '  if (to->scheme == GHCLI_SCHEME_HTTPS && f->secure > 1) {'

plant redirect-one-too-many src/client/redirect.c testRedirect \
  'Redirect.WhatThePolicyStops @ redirect-count' \
    'f->followed >= f->policy->count' \
    'f->followed > f->policy->count'

plant redirect-to-cleartext src/client/redirect.c testRedirect \
  'Redirect.WhatThePolicyStops @ redirect-downgrade' \
    'to->scheme != GHCLI_SCHEME_HTTPS && !f->policy->allow_downgrade) {' \
    'to->scheme != GHCLI_SCHEME_HTTPS && f->policy->allow_downgrade) {'

plant redirect-content-lost src/client/redirect.c testRedirect \
  'Redirect.ContentThatCannotBeRepeatedIsNotWantedAgain @ redirect-unrepeatable' \
    'f->content && !out_how->becomes_get && !f->repeatable' \
    'f->content && out_how->becomes_get && !f->repeatable'

plant redirect-proxy-credentials-go src/client/redirect.c testRedirect \
  'Redirect.WhatIsNotForAnotherOrigin @ redirect-credentials' \
    '"proxy-authorization", "cookie"' \
    '"cookie"'

plant redirect-sensitive-goes src/client/redirect.c testRedirect \
  'Redirect.WhatIsNotForAnotherOrigin @ redirect-sensitive' \
    '(f->sensitive || is_among(f, own))' \
    'is_among(f, own)'

plant redirect-digest-goes src/client/redirect.c testRedirect \
  'Redirect.WhatIsAboutContentThatIsNotSent @ redirect-content-fields' \
    '"content-", "digest", "repr-digest"' \
    '"content-", "digest"'

plant redirect-told src/client/request.c testClient_redirect \
  'ClientRedirect.OnlyTheLastResponseIsTold @ redirect-followed' \
    '  } else if (!answer(r, head) && !redirect(r, head)) {' \
    '  } else if (!answer(r, head) && (r->redirects <= 99 || !redirect(r, head))) {'

plant redirect-fields-all-go src/client/request.c testClient_redirect \
  'ClientRedirect.ContentGoesAlongOrDoesNot @ redirect-get-content' \
    '  q->field_count = ghcli_redirect_keep_fields(
      &how, (GHCLI_EngineField *)(uintptr_t)q->fields, q->field_count);' \
    '  if (how.other_origin) {
    q->field_count = ghcli_redirect_keep_fields(
        &how, (GHCLI_EngineField *)(uintptr_t)q->fields, q->field_count);
  }'

plant redirect-secrets-everywhere src/client/request.c testClient_redirect \
  'ClientRedirect.CredentialsStayWhereTheyWereGivenAndDoNotComeBack @ redirect-secrets-sent' \
    '  q->field_count = ghcli_redirect_keep_fields(
      &how, (GHCLI_EngineField *)(uintptr_t)q->fields, q->field_count);' \
    '  if (how.becomes_get) {
    q->field_count = ghcli_redirect_keep_fields(
        &how, (GHCLI_EngineField *)(uintptr_t)q->fields, q->field_count);
  }'

plant redirect-secrets-restored src/client/request.c testClient_redirect \
  'ClientRedirect.CredentialsStayWhereTheyWereGivenAndDoNotComeBack @ redirect-secrets-back' \
    '  q->field_count = ghcli_redirect_keep_fields(' \
    '  static GHCLI_EngineField kept[8];
  static size_t kept_count;
  if (r->redirects == 0) {
    kept_count = q->field_count < 8 ? q->field_count : 8;
    memcpy(kept, q->fields, kept_count * sizeof *kept);
  } else if (r->route.anonymous) {
    memcpy((void *)(uintptr_t)q->fields, kept, kept_count * sizeof *kept);
    q->field_count = kept_count;
    r->redirects++;
    memset(&r->so_far, 0, sizeof r->so_far);
    again(r, GHCLI_RETRY_AGAIN);
    return;
  }
  q->field_count = ghcli_redirect_keep_fields('

plant redirect-with-the-certificate src/client/link.c testClient_redirect \
  'ClientRedirect.ACertificateStaysToo @ redirect-identity' \
    'route->anonymous ? NULL : u' \
    'u'

plant redirect-policy-of-the-client src/client/request.c testClient_redirect \
  'ClientRedirect.ALoopEnds @ redirect-own-policy' \
    'options->redirect ? options->redirect : &set->redirect;' \
    '&set->redirect;'

plant redirect-not-judged src/client/request.c testClient_redirect \
  'ClientRedirect.EachPlaceIsJudged @ redirect-allow' \
    '!r->set->allow(r->set->allow_user, how.to)' \
    '!r->set->allow(r->set->allow_user, r->url)'

plant redirect-no-is-yes src/client/request.c testClient_redirect \
  'ClientRedirect.TheApplicationMaySayNo @ redirect-declined' \
    '    if (!r->handler.on_redirect(r->user, r, &step)) {' \
    '    if (r->handler.on_redirect(r->user, r, &step) < 0) {'

plant redirect-rewind-unasked src/client/request.c testClient_redirect \
  'ClientRedirect.StreamedContentStartsOverOrIsNotSent @ redirect-rewind-asked' \
    '      !rewind_content(r)) {' \
    '      !rewind_content(r) && r->redirects > 99) {'

plant redirect-retries-add-up src/client/request.c testClient_redirect \
  'ClientRedirect.RetriesAreCountedAnewAtEachPlace @ redirect-retries-anew' \
    '  memset(&r->so_far, 0, sizeof r->so_far);
' \
    ''

# ---- Run what was queued above ---------------------------------------------------

# ---- WebSockets ----

plant ws-url-fragment src/url/url.c testWebsocket \
  'WsUrl.IsReadInEitherSpelling @ ws-url' \
    'parts.scheme.s == NULL ||
      (ws && parts.fragment.s != NULL))' \
    'parts.scheme.s == NULL)'

plant ws-field-not-refused src/client/websocket.c testWebsocket \
  'WsOptions.ThatCannotWorkAreRefusedAtOnce @ ws-options' \
    '"sec-websocket-")' \
    '"sec-websocket-x")'

plant ws-frame-limit-misnamed src/client/websocket.c testWebsocket \
  'WebSocket.FramesHaveLimitsOfTheirOwn @ ws-limit-named' \
    'detail == GHTTP_WS_SIZE_FRAME ' \
    'detail == GHTTP_WS_SIZE_NONE '

plant ws-fragments-not-set src/client/websocket.c testWebsocket \
  'WebSocket.FramesHaveLimitsOfTheirOwn @ ws-fragments' \
    'max_fragments = o->max_fragments;' \
    'max_fragments = 1000;'

plant ws-window-not-offered src/client/websocket.c testWebsocket \
  'WebSocket.CompressionIsOfferedOnlyWhenAsked @ ws-window' \
    'offer_client_max_window_bits = 1;' \
    'offer_client_max_window_bits = 0;'

plant ws-pending-ends-the-feed src/client/websocket.c testWebsocket \
  'WebSocket.WhoeverWaitsForRoomIsToldThatThereWillBeNone @ ws-room-never' \
    'break; // What it had in hand is done.' \
    'return;'

plant ws-upgrade-not-asked src/engine/message.c testWebsocket \
  'WebSocket.OpensTalksAndCloses @ ws-upgrade' \
    'ghttp_headers_add(fields, "Upgrade", q->upgrade)' \
    'ghttp_headers_add(fields, "Upgrade", "h2c")'

plant ws-as-a-server src/client/websocket.c testWebsocket \
  'WebSocket.OpensTalksAndCloses @ ws-masked' \
    'c->role = GHTTP_WS_CLIENT;' \
    'c->role = GHTTP_WS_SERVER;'

plant ws-closes-first src/client/websocket.c testWebsocket \
  'WebSocket.WaitsForTheServerToCloseTheConnection @ ws-waits-for-the-close' \
    'owns_transport = !ws->http2;' \
    'owns_transport = 0;'

plant ws-answer-taken-as-it-is src/client/websocket.c testWebsocket \
  'WebSocket.TheAnswerIsChecked @ ws-answer-checked' \
    'if (r == GHTTP_OK && !result.accepted) {' \
    'if (r == GHTTP_OK && !result.accepted && head->status != 101) {'

plant ws-refusal-unbounded src/client/websocket.c testWebsocket \
  'WebSocket.ARefusalIsTold @ ws-refusal-bounded' \
    '#define ANSWER_MAX ((size_t)64 << 10)' \
    '#define ANSWER_MAX ((size_t)64 << 20)'

plant ws-redirect-followed src/client/websocket.c testWebsocket \
  'WebSocket.ARefusalIsTold @ ws-redirect-not-followed' \
    'RedirectPolicy none = {0};' \
    'RedirectPolicy none = {.count = 5};'

plant ws-send-before-the-answer src/engine/h1.c testWebsocket \
  'WebSocket.NothingIsSentBeforeTheAnswer @ ws-before-the-answer' \
    '    r = ghttp_write_request_head(h->back, out);' \
    '    r = ghttp_write_request_head(h->back, out);
    if (r == GHTTP_OK && q->upgrade != NULL) {
      r = ghttp_buffer_append(h->back, "\x88\x80\x01\x02\x03\x04", 6);
    }'

plant ws-early-data-dropped src/engine/h1.c testWebsocket \
  'WebSocket.WhatComesWithTheAnswerIsRead @ ws-early-data' \
    '      take_head(e, h);' \
    '      take_head(e, h);
      if (h->tunnel) {
        off = len;
      }'

plant ws-key-kept src/client/websocket.c testWebsocket \
  'WebSocket.AChallengeIsAnswered @ ws-new-key' \
    '  forget_ask(ws);
  ws->http2 = http2;' \
    '  if (ws->ask != NULL) {
    *out_fields = ws->fields;
    *out_count = 2;
    return GHCLI_OK;
  }
  ws->http2 = http2;'

plant ws-room-inside src/client/websocket.c testWebsocket \
  'WebSocket.MuchGoesOutAsThereIsRoom @ ws-room-outside' \
    '  if (r == GHTTP_OK && left > 0) {
    ws->room_owed = 1;' \
    '  if (r == GHTTP_OK && left > 0) {
    ws->room_owed = 1;
    if (left < len && ws->handler.on_room != NULL) {
      ws->handler.on_room(ws->user, ws);
    }'

plant ws-room-not-told src/client/websocket.c testWebsocket \
  'WebSocket.MuchGoesOutAsThereIsRoom @ ws-room-told' \
    '  if (r == GHTTP_OK && left > 0) {
    ws->room_owed = 1;' \
    '  if (r == GHTTP_OK && left > 0) {
    ws->room_owed = 0;'

plant ws-output-unbounded src/client/websocket.c testWebsocket \
  'WebSocket.MuchGoesOutAsThereIsRoom @ ws-output-bounded' \
    'c->output_max_bytes = o->max_output_bytes;' \
    'c->output_max_bytes = (size_t)1 << 22;'

plant ws-pause-is-nothing src/client/websocket.c testWebsocket \
  'WebSocket.PausingHoldsMessagesAndTheEnd @ ws-paused' \
    'void ghcli_ws_pause(GHCLI_WebSocket * ws) {
  if (ws != NULL) {' \
    'void ghcli_ws_pause(GHCLI_WebSocket * ws) {
  if (ws != NULL && ws->ended) {'

plant ws-pause-ignored src/client/websocket.c testWebsocket \
  'WebSocket.ClosingWhilePausedTheEndStillWaits @ ws-paused-end' \
    'if (ws->paused || !is_heard(ws) ||' \
    'if (!is_heard(ws) ||'

plant ws-end-before-the-rest src/client/websocket.c testWebsocket \
  'WebSocket.PausingHoldsMessagesAndTheEnd @ ws-end-in-order' \
    '  ws->paused = 0;
' \
    '  ws->paused = 0;
  ghcli_request_fail(ws->request, GHCLI_ERR_IO, GHCLI_CAUSE_CUT, NULL);
'

plant ws-paused-reads-frames src/client/websocket.c testWebsocket \
  'WebSocket.AnAnswerInPartsIsWholeBeforeTheServersCloseIsRead @ ws-paused-answer-first' \
    '    // Close would end a message in the middle.
    ghttp_ws_session_hold(ws->session);' \
    '    // Close would end a message in the middle.'

plant ws-room-never-told src/client/websocket.c testWebsocket \
  'WebSocket.WhoeverWaitsForRoomIsToldThatThereWillBeNone @ ws-room-never' \
    '(ws->in_over || ghttp_ws_session_room(ws->session))) {' \
    '!ws->in_over && ghttp_ws_session_room(ws->session)) {'

plant ws-pause-reads-on src/client/websocket.c testWebsocket \
  'WebSocket.PausingMakesTheServerWait @ ws-pause-stops-reading' \
    '  if (len > 0) {
    // Bounded by' \
    '  if (len > 0) {
    (void)ghcli_request_consume(request, len);
    // Bounded by'

plant ws-no-ping src/client/websocket.c testWebsocket \
  'WebSocket.ASilentServerIsPingedAndThenGivenUp @ ws-pings' \
    'c->ping_ms = o->ping_ms;' \
    'c->ping_ms = 0;'

plant ws-idle-unnamed src/client/websocket.c testWebsocket \
  'WebSocket.ASilentServerIsPingedAndThenGivenUp @ ws-idle' \
    '"idle_ms"' \
    '"ping_ms"'

plant ws-total-kept src/client/request.c testWebsocket \
  'WebSocket.OpenLongerThanARequestMayTakeIsNoFault @ ws-no-total' \
    '      r->tunnel->open = 1;
      r->total_at = GHCLI_NO_DEADLINE;' \
    '      r->tunnel->open = 1;'

plant ws-released-is-told src/client/websocket.c testWebsocket \
  'WebSocket.ReleasingInsideAnyCallbackIsTheLast @ ws-released' \
    'if (ws->paused || !is_heard(ws) ||' \
    'if (ws->paused ||' \
    'while (ws->again && is_heard(ws));' \
    'while (ws->again);' \
    'ws->room_owed && !ws->sending && is_heard(ws) &&' \
    'ws->room_owed && !ws->sending &&'

plant ws-all-at-once src/client/turn.c testWebsocket \
  'WebSocketTurn.OneIsOpenedToAPlaceAtATime @ ws-one-at-a-time' \
    'has = first(c->turns, t->place) == t;' \
    'has = 1;'

plant ws-address-not-taken src/client/request.c testWebsocket \
  'WebSocketTurn.OneIsOpenedToAPlaceAtATime @ ws-one-at-a-time' \
    '  if (place[0] == '\''\0'\'' || strcmp(place, r->tunnel->by_name.place) == 0) {
    return 1;' \
    '  if (place[0] != '\''\1'\'') {
    return 1;'

plant ws-turn-kept src/client/request.c testWebsocket \
  'WebSocketTurn.ARefusalAndACancelGiveItUp @ ws-turn-given-back' \
    '  const GHCLI_Phase phase = phase_now(r);
  give_turns(r);' \
    '  const GHCLI_Phase phase = phase_now(r);'

plant ws-turn-not-waked src/client/turn.c testWebsocket \
  'WebSocketTurn.ARefusalAndACancelGiveItUp @ ws-turn-wakes' \
    '    if (next != NULL) {' \
    '    if (next != NULL && next == t) {'

plant ws-turns-unbounded src/client/turn.c testWebsocket \
  'WebSocketTurn.IsWaitedForOnlySoLong @ ws-turns-bounded' \
    'if (count < c->max_waiting) {' \
    'if (count < 100 * c->max_waiting) {'

plant ws-turn-for-good src/client/request.c testWebsocket \
  'WebSocketTurn.IsWaitedForOnlySoLong @ ws-turn-time' \
    '  if (now >= t->turn_until) {' \
    '  if (now >= t->turn_until + 1000000) {'

plant ws-cap-of-requests src/client/lane.c testWebsocket \
  'WebSocketTurn.SoManyToAPlaceAndRequestsBesides @ ws-own-cap' \
    'max_places = (size_t)set->limits.max_websockets_per_key;' \
    'max_places = 0;'

plant ws-among-requests src/client/lane.c testWebsocket \
  'WebSocketTurn.SoManyToAPlaceAndRequestsBesides @ ws-apart-from-requests' \
    '.tunnel = route->tunnel ? 1u : 0u' \
    '.tunnel = 0'

plant ws-forwarded src/client/request.c testWebsocket \
  'WebSocketProxy.GoesThroughATunnelEvenInTheClear @ ws-tunnels' \
    'result == GHCLI_OK && r->tunnel == NULL &&' \
    'result == GHCLI_OK &&'

plant ws-h2-not-looked-for src/client/request.c testWebsocket \
  'WebSocketH2.IsAStreamOfAConnectionThatIsThere @ ws-h2-there' \
    '&& !t->http1 && *use == GNIO_POOL_ANY' \
    '&& t->http1 && *use == GNIO_POOL_ANY'

plant ws-h2-side-not-ended src/client/websocket.c testWebsocket \
  'WebSocketH2.IsAStreamOfAConnectionThatIsThere @ ws-h2-ends-its-side' \
    'ghcli_request_send(ws->request, NULL, 0, 1, &taken)' \
    'ghcli_request_send(ws->request, NULL, 0, 0, &taken)'

plant ws-h2-opened src/client/request.c testWebsocket \
  'WebSocketH2.NoneIsOpenedForItUnlessAskedFor @ ws-h2-not-opened' \
    '    *use = GNIO_POOL_OPEN;' \
    '    *use = GNIO_POOL_ANY;'

plant ws-h2-setting-ignored src/client/request.c testWebsocket \
  'WebSocketH2.AServerThatDoesNotSayItTakesThemIsNotAsked @ ws-h2-setting' \
    'ghcli_engine_tunnels(l->engine) == 1' \
    'ghcli_engine_tunnels(l->engine) <= 1'

plant ws-unsupported-untold src/engine/h2.c testWebsocket \
  'WebSocketH2.AServerThatDoesNotSayItTakesThemIsNotAsked @ ws-unsupported-told' \
    'q->upgrade != NULL && h2_tunnels(e) == 0) {' \
    'q->upgrade != NULL && h2_tunnels(e) == 2) {'

plant ws-h2-waits-for-good src/client/websocket.c testWebsocket \
  'WebSocketH2.AServerThatDoesNotEndItsSideIsNotWaitedForForever @ ws-h2-end-time' \
    'ws->out_ended && !ws->in_over ? ws->cut_at : UINT64_MAX' \
    'UINT64_MAX'

plant ws-session-leaked src/client/websocket.c testWebsocket \
  'WebSocketMemory.EveryAllocationMayFail @ ws-leak' \
    '  ghttp_ws_session_destroy(ws->session);
  for' \
    '  for'

plant h1-tunnel-before-the-answer src/engine/h1.c testH1 \
  'H1Tunnel.OctetsGoBothWaysAsTheyAre @ h1-tunnel-early' \
    '  h->upgrade = q->upgrade != NULL;' \
    '  h->upgrade = q->upgrade != NULL;
  if (h->upgrade) {
    ghcli_engine_open_tunnel(s);
  }'

plant h1-tunnel-parsed src/engine/h1.c testH1 \
  'H1Tunnel.OctetsGoBothWaysAsTheyAre @ h1-tunnel-raw' \
    '      h->head_done = h->tunnel = 1;' \
    '      h->head_done = 1;'

plant h1-tunnel-timed src/engine/h1.c testH1 \
  'H1Tunnel.OctetsGoBothWaysAsTheyAre @ h1-tunnel-untimed' \
    '  if (h->tunnel) {
    return GHCLI_NO_DEADLINE;' \
    '  if (h->tunnel) {
    return e->now_ms + 1;'

plant h1-tunnel-end-is-a-cut src/engine/h1.c testH1 \
  'H1Tunnel.OctetsGoBothWaysAsTheyAre @ h1-tunnel-end' \
    '  if (h->tunnel && clean) {' \
    '  if (h->tunnel && !clean) {'

plant h1-tunnel-not-drained src/engine/h1.c testH1 \
  'H1Tunnel.WhatWasSentStillGoesWhenBothAreDone @ h1-tunnel-drained' \
    '    h->cut_short = 1;
    if (h->send != SEND_DONE) {' \
    '    h->cut_short = 1;
    if (h->send <= SEND_DONE) {'

plant h1-tunnel-cut-is-whole src/engine/h1.c testH1 \
  'H1Tunnel.ACutIsNoEnd @ h1-tunnel-cut' \
    '  if (h->tunnel && clean) {' \
    '  if (h->tunnel) {'

plant h2-tunnel-unannounced-asked src/engine/h2.c testH2 \
  'H2Tunnel.IsNotAskedOfAServerThatDoesNotSaySo @ h2-tunnel-unsaid' \
    'h->settled && h2_tunnels(e) == 0) {' \
    'h->settled && h2_tunnels(e) == 2) {'

plant h2-tunnel-end-lost src/engine/h2.c testH2 \
  'H2Tunnel.WaitsForTheServersWord @ h2-tunnel-drained' \
    '  if (x->tunnel && x->end_wanted && !x->over) {' \
    '  if (x->tunnel && x->end_wanted && x->over) {'

plant h2-tunnel-untimed src/engine/h2.c testH2 \
  'H2Tunnel.AServerThatNeverSaysAnythingIsNotWaitedForForever @ h2-tunnel-timed' \
    '    if (x->upgrade && !of(e)->settled) {' \
    '    if (x->upgrade && of(e)->settled) {'

plant fiber-ws-overwritten src/client/fiber.c testClient_fiber \
  'ClientFiberWs.TheServersEndComesAfterWhatItSaid @ fiber-ws-order' \
    '  f->held = 1;
  ghcli_ws_pause(ws);' \
    '  f->held = 1;'

plant fiber-ws-end-first src/client/fiber.c testClient_fiber \
  'ClientFiberWs.TheServersEndComesAfterWhatItSaid @ fiber-ws-reads-all' \
    '  if (!f->held) {
    return f->end->result;' \
    '  if (!f->held || f->message.len == 4) {
    f->held = 0;
    return GHCLI_OK;'

plant h2-tunnel-asked-at-once src/engine/h2.c testH2 \
  'H2Tunnel.WaitsForTheServersWord @ h2-tunnel-waits' \
    '(x->upgrade ? ghttp_h2_conn_can_send_extended_connect(h->conn)' \
    '(x->upgrade ? 1'

plant ws-half-sent-goes-on src/client/websocket.c testWebsocket \
  'WebSocketMemory.EveryAllocationMayFail @ ws-send-ends' \
    '  *out_taken = len - left;
  end_if_broken(ws, r);' \
    '  *out_taken = len - left;'

plant psl-shortest src/state/suffixes.c testSuffixes \
  'Suffixes.FindsWhatIsRegistered @ psl-longest' \
    '(n->flags & RULE) != 0 && from < q->suffix' \
    '(n->flags & RULE) != 0 && from > q->suffix'

plant psl-star-is-a-letter src/state/suffixes.c testSuffixes \
  'Suffixes.AStarIsAnyOneLabelAndAnExceptionGoesBeforeIt @ psl-star' \
    'child(q->list, node, "*", 1)' \
    'child(q->list, node, "+", 1)'

plant psl-exception-ignored src/state/suffixes.c testSuffixes \
  'Suffixes.AStarIsAnyOneLabelAndAnExceptionGoesBeforeIt @ psl-exception' \
    'return q.exception != GHCLI_SUFFIXES_NONE ? q.exception : q.suffix;' \
    'return q.suffix;'

plant psl-no-default src/state/suffixes.c testSuffixes \
  'Suffixes.ANameWithoutARuleHasOneOfOneLabel @ psl-default' \
    '{s, host, last, GHCLI_SUFFIXES_NONE}' \
    '{s, host, GHCLI_SUFFIXES_NONE, GHCLI_SUFFIXES_NONE}'

plant psl-lone-exception src/state/suffixes.c testSuffixes \
  'Suffixes.ALineThatIsNoRuleIsNamed @ psl-bad-line' \
    'exception && labels < 2' \
    'exception && labels < 1'

plant psl-nothing-is-a-list src/state/suffixes.c testSuffixes \
  'Suffixes.ALineThatIsNoRuleIsNamed @ psl-empty' \
    'r == GHCLI_OK && s->node_count == 0' \
    'r == GHCLI_OK && s->node_count == 1'

plant same-site-any-scheme src/state/suffixes.c testSuffixes \
  'Suffixes.ASiteIsASchemeAndWhatIsRegistered @ same-site' \
    '|| a->scheme != b->scheme' \
    '|| 0'

plant cookie-pair-untrimmed src/state/cookies.c testCookies \
  'Cookies.ReadsNamesAndValues @ cookie-pair' \
    'r->value = trim(pair);' \
    'r->value = pair;'

plant cookie-controls-allowed src/state/cookies.c testCookies \
  'Cookies.AControlAnywhereRefusesAllOfIt @ cookie-controls' \
    '(c < 0x20 && c != '\''\t'\'') || c == 0x7F' \
    'c < 0x09'

plant cookie-too-large src/state/cookies.c testCookies \
  'Cookies.NameAndValueHaveALimitTogether @ cookie-size' \
    'name.len + value.len > GHCLI_COOKIE_SIZE_MAX ||' \
    'name.len + value.len > GHCLI_COOKIE_SIZE_MAX + 1 ||'

plant cookie-long-attribute-read src/state/cookies.c testCookies \
  'Cookies.AnAttributeThatIsTooLongIsNotThere @ cookie-attribute-size' \
    'pair.len <= ATTRIBUTE_MAX' \
    'pair.len <= 2 * ATTRIBUTE_MAX'

plant cookie-first-path-counts src/state/cookies.c testCookies \
  'Cookies.TheLastAttributeOfANameCounts @ cookie-last' \
    'r->path = value.len > 0 &&' \
    'r->path = r->path.len > 0 ? r->path : value.len > 0 &&'

plant cookie-day-unchecked src/state/cookies.c testCookies \
  'Cookies.ReadsDatesLikeEveryoneElse @ cookie-date' \
    'day > days[month - 1] + leap' \
    'day > days[month - 1] + leap + 31'

plant cookie-century-moved src/state/cookies.c testCookies \
  'Cookies.ReadsDatesLikeEveryoneElse @ cookie-century' \
    'year >= 70 ?' \
    'year >= 69 ?'

plant cookie-expires-first src/state/cookies.c testCookies \
  'Cookies.MaxAgeGoesBeforeExpires @ cookie-age-first' \
    '!r->has_age && read_date' \
    'read_date'

plant cookie-never-over src/state/cookies.c testCookies \
  'Cookies.MaxAgeGoesBeforeExpires @ cookie-expires' \
    'if (now_s < jar->soonest) {' \
    'if (now_s < jar->soonest || jar->count > 0) {'

plant cookie-over-changes-nothing src/state/cookies.c testCookies \
  'Cookies.OneThatIsOverTakesTheOldOneAway @ cookie-removed' \
    '    if (old != NULL) {
      drop(jar, old);' \
    '    if (old != NULL && k != NULL) {
      drop(jar, old);'

plant cookie-over-400-days src/state/cookies.c testCookies \
  'Cookies.NoneIsKeptForLongerThan400Days @ cookie-400' \
    'r->expires = at > last ? last : at;' \
    'r->expires = at > last ? at : at;'

plant cookie-host-only-below src/state/cookies.c testCookies \
  'Cookies.GoesToItsHostOrToTheNamesBelowItsDomain @ cookie-host-only' \
    '(!below || !k->host_only)' \
    '(!below || k->name_len > 0)'

plant cookie-part-of-a-label src/state/cookies.c testCookies \
  'Cookies.OnlyAHostsOwnNamesCanBeItsDomain @ cookie-foreign-domain' \
    'name.at[name.len - domain.len - 1] == '\''.'\''' \
    'name.at[name.len - domain.len - 1] != 0'

plant cookie-address-has-names src/state/cookies.c testCookies \
  'Cookies.OnlyAHostsOwnNamesCanBeItsDomain @ cookie-address' \
    '(domain.len < host.len && u->host_kind != GHCLI_HOST_NAME)' \
    '0'

plant cookie-public-suffix src/state/cookies.c testCookies \
  'Cookies.NoPublicSuffixIsADomain @ cookie-public' \
    '        return GHCLI_ERR_REFUSED; // Step 9.' \
    '        ;'

plant cookie-public-host-below src/state/cookies.c testCookies \
  'Cookies.NoPublicSuffixIsADomain @ cookie-public-host' \
    '      domain.len = 0;
' \
    '      ;
'

plant cookie-no-list-any-domain src/state/cookies.c testCookies \
  'Cookies.WithoutAListItGoesToTheHostAlone @ cookie-no-list' \
    'const int only_here = host_only || jar->config.suffixes == NULL;' \
    'const int only_here = host_only;'

plant cookie-no-list-host-prefix src/state/cookies.c testCookies \
  'Cookies.WithoutAListItGoesToTheHostAlone @ cookie-no-list-prefix' \
    'const int host_only = domain.len == 0;' \
    'const int host_only = domain.len == 0 || jar->config.suffixes == NULL;'

plant cookie-default-path-whole src/state/cookies.c testCookies \
  'Cookies.GoesToItsPathAndBelow @ cookie-default-path' \
    'n > 1 ? n - 1 : 1' \
    'n'

plant cookie-path-part-matches src/state/cookies.c testCookies \
  'Cookies.GoesToItsPathAndBelow @ cookie-path-part' \
    'request.at[cookie.len] == '\''/'\''' \
    'request.at[cookie.len] != 0'

plant cookie-secure-from-cleartext src/state/cookies.c testCookies \
  'Cookies.SecureOnesNeedTls @ cookie-secure-set' \
    '(c.secure && !secure_way) ||' \
    '(c.secure && 0) ||'

plant cookie-secure-to-cleartext src/state/cookies.c testCookies \
  'Cookies.SecureOnesNeedTls @ cookie-secure-sent' \
    '(q->secure || !k->secure)' \
    '(q->secure || k->size > 0)'

plant cookie-local-unasked src/state/cookies.c testCookies \
  'Cookies.ThisMachineIsSecureOnlyIfThatIsSaid @ cookie-local' \
    '(jar->config.local_is_secure && ghcli_link_is_here(u))' \
    '(jar != NULL && ghcli_link_is_here(u))'

plant cookie-hides-a-secure-one src/state/cookies.c testCookies \
  'Cookies.WhatComesInTheClearHidesNothingThatIsSecure @ cookie-hides-secure' \
    '(is_below_or_same(its, domain) || is_below_or_same(domain, its))' \
    'same(its, domain)'

plant cookie-prefix-by-case src/state/cookies.c testCookies \
  'Cookies.APrefixPromisesWhatItSays @ cookie-prefix' \
    'return s.len >= n && ghcli_state_is_word(s.at, n, prefix);' \
    'return s.len >= n && strncmp(s.at, prefix, n) == 0;'

plant cookie-http-prefix-open src/state/cookies.c testCookies \
  'Cookies.APrefixPromisesWhatItSays @ cookie-prefix' \
    '(has_prefix(name, from_http) && (!secure || !http_only)) ||' \
    '(has_prefix(name, from_http) && !secure) ||'

plant cookie-host-http-prefix-open src/state/cookies.c testCookies \
  'Cookies.APrefixPromisesWhatItSays @ cookie-prefix' \
    '(has_prefix(name, for_host_from_http) && !http_only) ||' \
    '(has_prefix(name, for_host_from_http) && !http_only && !secure) ||'

plant cookie-host-path-unsaid src/state/cookies.c testCookies \
  'Cookies.AHostsOwnSaysItsPath @ cookie-host-path' \
    '(has_prefix(c.name, for_host) && c.path.len == 0) ||' \
    ''

plant cookie-domain-dot-is-none src/state/cookies.c testCookies \
  'Cookies.ADotAloneIsNoDomain @ cookie-domain-dot' \
    ' || c.is_nowhere' \
    ''

plant cookie-script-reads-http-only src/state/cookies.c testCookies \
  'Cookies.AScriptHasNothingToDoWithHttpOnly @ cookie-http-only-read' \
    '(!q->script || !k->http_only)' \
    '(!q->script || k->size > 0)'

plant cookie-script-replaces-http-only src/state/cookies.c testCookies \
  'Cookies.AScriptHasNothingToDoWithHttpOnly @ cookie-http-only-replaced' \
    '(old != NULL && use->script && old->http_only)' \
    '0'

plant cookie-script-sets-http-only src/state/cookies.c testCookies \
  'Cookies.AScriptHasNothingToDoWithHttpOnly @ cookie-http-only-set' \
    '(use->script && c.http_only) ||' \
    '0 ||'

plant cookie-lax-anywhere src/state/cookies.c testCookies \
  'Cookies.SameSiteSaysWhichRequestsOfOthersItGoesWith @ same-site-lax' \
    '.lax = use->navigation && !use->script' \
    '.lax = !use->script'

plant cookie-strict-on-navigation src/state/cookies.c testCookies \
  'Cookies.SameSiteSaysWhichRequestsOfOthersItGoesWith @ same-site-strict' \
    '(q->lax && k->same_site != GHCLI_SAME_SITE_STRICT)' \
    'q->lax'

plant cookie-lax-any-method src/state/cookies.c testCookies \
  'Cookies.SameSiteSaysWhichRequestsOfOthersItGoesWith @ same-site-method' \
    '!use->script && is_safe(use->method)' \
    '!use->script'

plant cookie-set-across-sites src/state/cookies.c testCookies \
  'Cookies.OnesOfAnotherSitesRequestsAreKeptOnlyAsNoneOrOfAPage @ same-site-set' \
    '(use->script || !use->navigation))' \
    '0)'

plant cookie-none-in-the-clear src/state/cookies.c testCookies \
  'Cookies.OnesOfAnotherSitesRequestsAreKeptOnlyAsNoneOrOfAPage @ same-site-none' \
    '(same_site == GHCLI_SAME_SITE_NONE && !secure) ||' \
    '(same_site == GHCLI_SAME_SITE_NONE && !secure && name.len == 0) ||'

plant cookie-made-anew src/state/cookies.c testCookies \
  'Cookies.LongerPathsGoFirstThenOlderOnes @ cookie-order' \
    'old != NULL ? old->made : ++jar->turn' \
    '++jar->turn'

plant cookie-domain-is-no-difference src/state/cookies.c testCookies \
  'Cookies.LongerPathsGoFirstThenOlderOnes @ cookie-identity' \
    '(k->host_only != host_only || !same((Span){name_of(k)' \
    '((k->host_only != host_only && k->size == 0) || !same((Span){name_of(k)'

plant cookie-secure-evicted-first src/state/cookies.c testCookies \
  'Cookies.ADomainWithTooManyLosesTheLongestUnusedAndNotSecureFirst @ cookie-evicted-domain' \
    '? !k->secure :' \
    '? k->secure :'

plant cookie-newest-evicted src/state/cookies.c testCookies \
  'Cookies.WhenThereAreTooManyInAllTheLongestUnusedGoes @ cookie-evicted-all' \
    'drop(jar, jar->oldest);
  }
}

static Kept * find' \
    'drop(jar, jar->oldest->after);
  }
}

static Kept * find'

plant cookie-session-stays src/state/cookies.c testCookies \
  'Cookies.ASessionEndsWhenTheProgramSaysSo @ cookie-session' \
    'cookie->session ? GHCLI_COOKIE_DROP' \
    'cookie->session > 1 ? GHCLI_COOKIE_DROP'

plant cookie-write-one-over src/state/cookies.c testCookies \
  'Cookies.WritesWhatFits @ cookie-write-room' \
    'if (len >= size) {' \
    'if (len > size) {'

plant cookie-list-not-asked-for src/state/cookies.c testCookies \
  'Cookies.SettingsThatCannotWorkAreRefused @ cookie-list-needed' \
    '(config->suffixes == NULL) == (config->without_suffixes == 0) ||' \
    '(config->suffixes != NULL && config->without_suffixes) ||'

plant cookie-tab-not-escaped src/state/text.c testCookies \
  'Cookies.WhatIsSavedIsLoadedAsItWas @ cookie-round-trip' \
    'data[i] == '\''%'\'' ? "%25" : "%09"' \
    'data[i] == '\''%'\'' ? "%25" : "%25"'

plant cookie-loaded-anew src/state/cookies.c testCookies \
  'Cookies.WhatIsSavedIsLoadedAsItWas @ cookie-loaded-order' \
    '  k->made = made;
' \
    '  k->made = 0;
'

plant cookie-session-saved-unasked src/state/cookies.c testCookies \
  'Cookies.WhatIsSavedIsLoadedAsItWas @ cookie-session-saved' \
    'k->expires == ALWAYS && !with_session' \
    'k->expires == ALWAYS && with_session > 1'

plant cookie-load-number-grows src/state/cookies.c testCookies \
  'Cookies.SavedAndLoadedForeverAJarCanStillBeRead @ cookie-load-number' \
    '    list[i]->made = ++jar->turn;' \
    '    jar->turn += list[i]->made;
    list[i]->made = jar->turn;'

plant cookie-load-replaces src/state/cookies.c testCookies \
  'Cookies.LoadingAddsAndReplacesNothing @ cookie-load-keeps' \
    '            k->host_only) == NULL) {
      add(' \
    '            k->host_only) != k) {
      add('

plant cookie-load-any-domain src/state/cookies.c testCookies \
  'Cookies.WhatTheListRefusesNowIsNotLoaded @ cookie-load-public' \
    '(jar->config.suffixes == NULL ||
              ghcli_suffixes_is_public(' \
    '(jar->config.suffixes == NULL ||
              !ghcli_suffixes_is_public('

plant cookie-load-line-off src/state/cookies.c testCookies \
  'Cookies.TextThatIsNotWhatWasWrittenChangesNothing @ cookie-load-line' \
    '*out_line = r.line;' \
    '*out_line = r.line + 1;'

plant cookie-load-in-part src/state/cookies.c testCookies \
  'Cookies.TextThatIsNotWhatWasWrittenChangesNothing @ cookie-load-whole' \
    '    if (result == GHCLI_OK &&
        find(d' \
    '    if (
        find(d'

plant cookie-load-any-version src/state/text.c testCookies \
  'Cookies.TextThatIsNotWhatWasWrittenChangesNothing @ cookie-load-version' \
    'GHCLI_OK : GHCLI_ERR_UNSUPPORTED;' \
    'GHCLI_OK : GHCLI_ERR_INVALID;'

plant cookie-save-failure-untold src/state/text.c testCookies \
  'Cookies.TextThatIsNotWhatWasWrittenChangesNothing @ cookie-save-failed' \
    ': GHCLI_ERR_IO;' \
    ': GHCLI_OK;'

plant cookie-load-over-the-limits src/state/cookies.c testCookies \
  'Cookies.LoadingKeepsToTheLimits @ cookie-load-limits' \
    '      add(jar, d, k);
      drop_excess(jar, d);' \
    '      add(jar, d, k);'

plant cookie-load-as-long src/state/cookies.c testCookies \
  'Cookies.LoadingKeepsToTheLimits @ cookie-load-age' \
    '(int64_t)expires > last ? last' \
    '(int64_t)expires > last ? (int64_t)expires'

plant cookie-load-memory-in-part src/state/cookies.c testCookies \
  'Cookies.FailsWholeWithoutMemory @ cookie-load-oom' \
    '    if (result == GHCLI_OK &&
        find(d' \
    '    if (result != GHCLI_ERR_INVALID &&
        find(d'

plant hsts-unknown-twice src/state/hsts.c testHsts \
  'Hsts.ReadsTheFieldAsItIsWritten @ hsts-grammar' \
    '      if (same_name(&all[i], &d)) {' \
    '      if (0 && same_name(&all[i], &d)) {'

plant hsts-below-ignored src/state/hsts.c testHsts \
  'Hsts.ReadsTheFieldAsItIsWritten @ hsts-below' \
    '      *out_below = 1;' \
    '      *out_below = 0;'

plant hsts-over-cleartext src/state/hsts.c testHsts \
  'Hsts.IsTakenOverTlsOnlyAndOfNames @ hsts-cleartext' \
    'u->scheme != GHCLI_SCHEME_HTTPS || u->host_kind' \
    'u->host_kind'

plant hsts-of-an-address src/state/hsts.c testHsts \
  'Hsts.IsTakenOverTlsOnlyAndOfNames @ hsts-address' \
    'GHCLI_SCHEME_HTTPS || u->host_kind != GHCLI_HOST_NAME ||' \
    'GHCLI_SCHEME_HTTPS ||'

plant hsts-root-is-another src/state/hsts.c testHsts \
  'Hsts.CoversAHostAndWhatIsBelowOneThatSaysSo @ hsts-root' \
    'host[len - 1] == '\''.'\'' ? len - 1 : len' \
    'host[len - 1] == '\''.'\'' ? len : len'

plant hsts-nearest-only src/state/hsts.c testHsts \
  'Hsts.CoversAHostAndWhatIsBelowOneThatSaysSo @ hsts-nearest' \
    '      covers = at == 0 || h->subdomains;
' \
    '      covers = at == 0 || h->subdomains;
      break;
'

plant hsts-below-stays src/state/hsts.c testHsts \
  'Hsts.LastsAsLongAsWasSaidLast @ hsts-replaced' \
    'h->subdomains = subdomains;' \
    'h->subdomains |= subdomains;'

plant hsts-never-ends src/state/hsts.c testHsts \
  'Hsts.LastsAsLongAsWasSaidLast @ hsts-expired' \
    'if (h != NULL && h->expires <= now_s) {' \
    'if (h != NULL && h->expires < now_s) {'

plant hsts-zero-says-nothing src/state/hsts.c testHsts \
  'Hsts.LastsAsLongAsWasSaidLast @ hsts-zero' \
    '      drop(s, h); // Section 6.1.1: `max-age=0`.' \
    '      ;'

plant hsts-newest-goes src/state/hsts.c testHsts \
  'Hsts.WhenItIsFullTheOldestWordGoes @ hsts-oldest' \
    'drop(s, s->oldest); // It' \
    'drop(s, s->newest); // It'

plant hsts-port-443 src/state/hsts.c testHsts \
  'Hsts.AUrlIsUpgradedWithItsPort @ hsts-port' \
    '(void)ghcli_url_write(url, GHCLI_URL_WHOLE, text + 1, len + 1, NULL);' \
    '(void)ghcli_url_write(url, GHCLI_URL_WHOLE, text + 1, len + 1, NULL);
  if (url->port == 8080) { text[len - 1] = 0x31; }'

plant hsts-load-replaces src/state/hsts.c testHsts \
  'Hsts.WhatIsSavedIsLoadedAsItWas @ hsts-load-keeps' \
    'h != NULL && keep && h->expires > now_s' \
    'h != NULL && keep > 1 && h->expires > now_s'

plant hsts-load-in-part src/state/hsts.c testHsts \
  'Hsts.TextThatIsNotWhatWasWrittenChangesNothing @ hsts-load-whole' \
    'r = read_all(NULL, text, len, &line, now_s, 0);' \
    'r = GHCLI_OK;'

plant request-cookies-not-sent src/client/request.c testClient_state \
  'ClientCookies.GoBackToWhereTheyCameFrom @ request-cookies' \
    'if (cookies != NULL) {
    fields[' \
    'if (0) {
    fields['

plant request-cookie-of-the-last-place src/client/request.c testClient_state \
  'ClientCookies.ComeWithRedirectsAndFailuresAndGoWithWhatFollows @ request-cookie-redirect' \
    'if (!remember(r, head->fields) ||' \
    'if ((head->status < 300 && !remember(r, head->fields)) ||'

plant request-cookie-not-of-failures src/client/request.c testClient_state \
  'ClientCookies.ComeWithRedirectsAndFailuresAndGoWithWhatFollows @ request-cookie-retry' \
    'if (!remember(r, head->fields) ||' \
    'if ((head->status < 400 && !remember(r, head->fields)) ||'

plant request-cookie-with-its-own src/client/request.c testClient_state \
  'ClientCookies.ARequestsOwnFieldIsTheOnlyOneUntilItIsLeftBehind @ request-cookie-own' \
    'ghcli_state_is_word(f->name, f->name_len, "cookie")' \
    'ghcli_state_is_word(f->name, f->name_len, "kookie")'

plant request-cookie-any-site src/client/request.c testClient_state \
  'ClientCookies.WhoCausedARequestMatters @ request-cookie-site' \
    '(GHCLI_CookieUse){.site = r->site,' \
    '(GHCLI_CookieUse){.site = NULL,'

plant request-cookie-any-method src/client/request.c testClient_state \
  'ClientCookies.WhoCausedARequestMatters @ request-cookie-method' \
    '.method = r->tunnel != NULL ? "GET" : r->ask.method' \
    '.method = "GET"'

plant request-cookie-no-navigation src/client/request.c testClient_state \
  'ClientCookies.WhoCausedARequestMatters @ request-cookie-navigation' \
    '.navigation = r->navigation,' \
    '.navigation = 0,'

plant request-cookie-memory-untold src/client/request.c testClient_state \
  'ClientCookies.WithoutMemoryForOneTheRequestFails @ request-cookie-memory' \
    '  if (result == GHCLI_ERR_OOM) {
    ghcli_request_fail(r, result, GHCLI_CAUSE_MEMORY, NULL);
    return 0;
  }
  return 1; // What' \
    '  return 1; // What'

plant request-not-upgraded src/client/request.c testClient_state \
  'ClientHsts.AHostThatWantsTlsGetsItFromThenOn @ request-hsts' \
    'if (!ghcli_hsts_applies(c->hsts, r->url)) {' \
    'if (1 || !ghcli_hsts_applies(c->hsts, r->url)) {'

plant request-upgraded-after-allow src/client/request.c testClient_state \
  'ClientHsts.AHostThatWantsTlsGetsItFromThenOn @ hsts-before-allow' \
    '  if (!upgrade(r)) {
    return;
  }
  if (r->set->allow != NULL && !r->set->allow(r->set->allow_user, r->url)) {
    ghcli_request_fail(r, GHCLI_ERR_REFUSED, GHCLI_CAUSE_POLICY, NULL);
    return;
  }
' \
    '  if (r->set->allow != NULL && !r->set->allow(r->set->allow_user, r->url)) {
    ghcli_request_fail(r, GHCLI_ERR_REFUSED, GHCLI_CAUSE_POLICY, NULL);
    return;
  }
  if (!upgrade(r)) {
    return;
  }
'

plant redirect-not-upgraded src/client/redirect.c testClient_state \
  'ClientHsts.ARedirectIsUpgradedBeforeItIsJudged @ redirect-hsts' \
    'r == GHCLI_OK && ghcli_hsts_applies(f->hsts, to)' \
    'r == GHCLI_OK && 0 && ghcli_hsts_applies(f->hsts, to)'

plant hsts-without-tls-in-the-clear src/client/request.c testClient_state \
  'ClientHsts.WithoutTlsSuchARequestFailsBeforeAnythingIsSent @ hsts-no-tls' \
    '  if (r->set->tls == NULL) {
    ghcli_request_fail(r, GHCLI_ERR_UNSUPPORTED, GHCLI_CAUSE_INSECURE, NULL);
    return 0;' \
    '  if (r->set->tls == NULL) {
    return 1;'

# The cache.
plant cache-control-lines src/cache/rules.c testCache_rules \
  'CacheRules.DirectivesAreReadInAnyCaseAndOverAllLines @ cache-control-lines' \
    'm->at = at + 1;' \
    'm->at = at + 100;'

plant cache-control-quoted src/cache/rules.c testCache_rules \
  'CacheRules.WhatIsInQuotesIsNoDirective @ cache-control-quoted' \
    '(quoted || rest->at[i] != '\'','\'')' \
    '(rest->at[i] != '\'','\'')'

plant cache-control-escaped src/cache/rules.c testCache_rules \
  'CacheRules.WhatIsInQuotesIsNoDirective @ cache-control-escaped' \
    'i + 1 < rest->len) {
      i++;' \
    'i + 1 < rest->len) {
      i += 0;'

plant cache-seconds-max src/cache/rules.c testCache_rules \
  'CacheRules.AnAgeIsANumberOfSecondsOrNothing @ cache-seconds-max' \
    '? GHCLI_CACHE_SECONDS_MAX : n;' \
    '? GHCLI_CACHE_SECONDS_MAX + 1 : n;'

plant cache-age-bad src/cache/rules.c testCache_rules \
  'CacheRules.AnAgeIsANumberOfSecondsOrNothing @ cache-age-bad' \
    'out->max_age = number ? n : 0;' \
    'out->max_age = number ? n : 1;'

plant cache-control-first src/cache/rules.c testCache_rules \
  'CacheRules.AnAgeIsANumberOfSecondsOrNothing @ cache-control-first' \
    'if (bit == 0 || (out->has & bit) != 0) {' \
    'if (bit == 0) {'

plant cache-max-stale-bad src/cache/rules.c testCache_rules \
  'CacheRules.MaxStaleWithoutANumberIsAnyAge @ cache-max-stale-bad' \
    'good && argument.at == NULL ?' \
    'good ?'

plant cache-pragma src/cache/rules.c testCache_rules \
  'CacheRules.PragmaCountsInARequestWithoutCacheControl @ cache-pragma' \
    '? GHCLI_CACHE_NO_CACHE : 0u;' \
    '? 0u : 0u;'

plant cache-max-age-first src/cache/rules.c testCache_rules \
  'CacheRules.MaxAgeComesBeforeExpires @ cache-max-age-first' \
    'if ((says->has & GHCLI_CACHE_MAX_AGE) != 0) {
    out->lifetime' \
    'if ((says->has & GHCLI_CACHE_MAX_AGE) != 0 && !first_of(fields, "Expires", &t)) {
    out->lifetime'

plant cache-expires-date src/cache/rules.c testCache_rules \
  'CacheRules.ExpiresCountsFromTheServersDate @ cache-expires-date' \
    'within(at - date, GHCLI_CACHE_SECONDS_MAX) : 0;' \
    'within(at - got_at, GHCLI_CACHE_SECONDS_MAX) : 0;'

plant cache-expires-bad src/cache/rules.c testCache_rules \
  'CacheRules.ExpiresCountsFromTheServersDate @ cache-expires-bad' \
    '} else if (first_of(fields, "Expires", &t)) {' \
    '} else if (first_of(fields, "Expires", &t) && read_date(t, got_at, &at)) {'

plant cache-guess src/cache/rules.c testCache_rules \
  'CacheRules.AGuessIsATenthOfTheTimeSinceItChangedAndADayAtMost @ cache-guess' \
    '(date - at) / 10' \
    '(date - at) / 9'

plant cache-guess-max src/cache/rules.c testCache_rules \
  'CacheRules.AGuessIsATenthOfTheTimeSinceItChangedAndADayAtMost @ cache-guess-max' \
    '#define GUESS_MAX_S INT64_C(86400)' \
    '#define GUESS_MAX_S INT64_C(864000)'

plant cache-guess-status src/cache/rules.c testCache_rules \
  'CacheRules.AGuessIsATenthOfTheTimeSinceItChangedAndADayAtMost @ cache-guess-status' \
    '} else if (is_heuristic(status) ||' \
    '} else if (status > 0 ||'

plant cache-age-delay src/cache/rules.c testCache_rules \
  'CacheRules.AnAgeCountsTheWayHereAndTheServersClock @ cache-age-delay' \
    'age += within(got_at - asked_at,' \
    'age += within(asked_at - asked_at,'

plant cache-age-apparent src/cache/rules.c testCache_rules \
  'CacheRules.AnAgeCountsTheWayHereAndTheServersClock @ cache-age-apparent' \
    'age > apparent ? age : apparent,' \
    'age > apparent ? age : age,'

plant cache-age-ignored src/cache/rules.c testCache_rules \
  'CacheRules.AnAgeCountsTheWayHereAndTheServersClock @ cache-age-ignored' \
    'if (!next_of(&m, &t) || !read_seconds(t, &age)) {
    age = 0;
  }' \
    'while (next_of(&m, &t) && !read_seconds(t, &age)) {
  }'

plant cache-clock-back src/cache/rules.c testCache_rules \
  'CacheRules.AClockThatWasSetBackMakesItOld @ cache-clock-back' \
    'return now_s < life->at ?' \
    'return now_s < 0 ?'

plant cache-no-store src/cache/rules.c testCache_rules \
  'CacheRules.NoStoreOfEitherSideKeepsItOut @ cache-no-store' \
    '} else if ((says->has & GHCLI_CACHE_NO_STORE) != 0) {' \
    '} else if ((says->has & GHCLI_CACHE_NO_STORE) != 0 && status < 0) {'

plant cache-asked-no-store src/cache/rules.c testCache_rules \
  'CacheRules.NoStoreOfEitherSideKeepsItOut @ cache-asked-no-store' \
    '(asked->has & GHCLI_CACHE_NO_STORE) != 0) {' \
    '((asked->has & GHCLI_CACHE_NO_STORE) != 0 && status < 0)) {'

plant cache-must-understand src/cache/rules.c testCache_rules \
  'CacheRules.MustUnderstandCountsBeforeNoStore @ cache-must-understand' \
    'if ((says->has & GHCLI_CACHE_MUST_UNDERSTAND) != 0) {' \
    'if ((says->has & GHCLI_CACHE_MUST_UNDERSTAND) != 0 && status < 0) {'

plant cache-not-understood src/cache/rules.c testCache_rules \
  'CacheRules.MustUnderstandCountsBeforeNoStore @ cache-not-understood' \
    'if (!is_understood(status)) {' \
    'if (!is_understood(status) && (says->has & GHCLI_CACHE_NO_STORE) != 0) {'

plant cache-store-status src/cache/rules.c testCache_rules \
  'CacheRules.WhatSaysNothingIsKeptOnlyWithACodeThatAllowsIt @ cache-store-status' \
    'allows) == 0 && !is_heuristic(status) &&' \
    'allows) == 0 && status == 0 &&'

plant cache-part src/cache/rules.c testCache_rules \
  'CacheRules.PartsAndWhatIsOfNoUseAreNotKept @ cache-part' \
    'status == 206 ||' \
    'status == 207 ||'

plant cache-no-use src/cache/rules.c testCache_rules \
  'CacheRules.PartsAndWhatIsOfNoUseAreNotKept @ cache-no-use' \
    '(life->lifetime > life->age ||' \
    '(life->lifetime >= 0 ||'

plant cache-vary-star src/cache/rules.c testCache_rules \
  'CacheRules.PartsAndWhatIsOfNoUseAreNotKept @ cache-vary-star' \
    'return !ghcli_cache_varies_always(fields) &&' \
    'return (!ghcli_cache_varies_always(fields) || status > 0) &&'

plant cache-fresh-end src/cache/rules.c testCache_rules \
  'CacheRules.ItIsFreshUntilItsAgeIsItsLifetime @ cache-fresh-end' \
    'if (left > 0 && left >= asked->min_fresh) {' \
    'if (left >= 0 && left >= asked->min_fresh) {'

plant cache-no-cache src/cache/rules.c testCache_rules \
  'CacheRules.NoCacheOfEitherSideAsksTheServer @ cache-no-cache' \
    '((asked->has | says->has) & GHCLI_CACHE_NO_CACHE)' \
    '(asked->has & GHCLI_CACHE_NO_CACHE)'

plant cache-asked-max-age src/cache/rules.c testCache_rules \
  'CacheRules.ARequestCanWantAYoungerOne @ cache-asked-max-age' \
    'age <= asked->max_age ||' \
    'age <= asked->max_age + 1 ||'

plant cache-min-fresh src/cache/rules.c testCache_rules \
  'CacheRules.ARequestCanWantAYoungerOne @ cache-min-fresh' \
    'left >= asked->min_fresh) {' \
    'left >= asked->min_fresh - 1) {'

plant cache-max-stale src/cache/rules.c testCache_rules \
  'CacheRules.ARequestCanTakeAStaleOne @ cache-max-stale' \
    '-left <= asked->max_stale)' \
    '-left <= asked->max_stale + 1)'

plant cache-must-revalidate src/cache/rules.c testCache_rules \
  'CacheRules.ARequestCanTakeAStaleOne @ cache-must-revalidate' \
    'if (left > 0 || (says->has & GHCLI_CACHE_MUST_REVALIDATE) != 0 ||' \
    'if (left > 0 ||'

plant cache-immutable src/cache/rules.c testCache_rules \
  'CacheRules.AnImmutableOneIsNotAskedAboutWhileItIsFresh @ cache-immutable' \
    '(says->has & GHCLI_CACHE_IMMUTABLE) != 0' \
    '((says->has & GHCLI_CACHE_IMMUTABLE) != 0 && age < 0)'

plant cache-behind-end src/cache/rules.c testCache_rules \
  'CacheRules.OneCanBeUsedWhileTheServerIsAsked @ cache-behind-end' \
    '-left <= says->while_revalidate' \
    '-left <= says->while_revalidate + 1'

plant cache-behind-asked src/cache/rules.c testCache_rules \
  'CacheRules.OneCanBeUsedWhileTheServerIsAsked @ cache-behind-asked' \
    '(asked->has & GHCLI_CACHE_MAX_AGE) == 0 && -left <= says->while_revalidate' \
    '-left <= says->while_revalidate'

plant cache-error-unsaid src/cache/rules.c testCache_rules \
  'CacheRules.AnErrorIsCoveredWhereEitherSideSaysSo @ cache-error-unsaid' \
    '(stale <= 0 ||' \
    '(stale <= 10 ||'

plant cache-error-end src/cache/rules.c testCache_rules \
  'CacheRules.AnErrorIsCoveredWhereEitherSideSaysSo @ cache-error-end' \
    'stale <= says->if_error));' \
    'stale <= says->if_error + 1));'

plant cache-error-must src/cache/rules.c testCache_rules \
  'CacheRules.AnErrorIsCoveredWhereEitherSideSaysSo @ cache-error-must' \
    '(GHCLI_CACHE_NO_CACHE | GHCLI_CACHE_MUST_REVALIDATE)' \
    '(GHCLI_CACHE_NO_CACHE)'

plant cache-error-forced src/cache/rules.c testCache_rules \
  'CacheRules.AnErrorIsCoveredWhereEitherSideSaysSo @ cache-error-forced' \
    'return (asked->has & GHCLI_CACHE_NO_CACHE) == 0 &&' \
    'return (asked->has & GHCLI_CACHE_NO_STORE) == 0 &&'

plant cache-304-tag src/cache/rules.c testCache_rules \
  'CacheRules.A304IsAboutTheOneWithItsTag @ cache-304-tag' \
    '&& is_same(tag_of(now), tag_of(then));' \
    '&& tag_of(now).len > 0;'

plant cache-304-date src/cache/rules.c testCache_rules \
  'CacheRules.A304IsAboutTheOneWithItsTag @ cache-304-date' \
    'return is_same(now, then);' \
    'return is_same(now, now);'

plant cache-head-length src/cache/rules.c testCache_rules \
  'CacheRules.AHeadIsAboutTheOneThatIsTheSame @ cache-head-length' \
    '"Last-Modified", "Content-Length"}' \
    '"Last-Modified", "Content-Type"}'

plant cache-hop-fields src/cache/rules.c testCache_rules \
  'CacheRules.TheConnectionsFieldsAreNotKept @ cache-hop-fields' \
    'return !is_one_of(name, never) && !is_named_in(fields, "Connection", name);' \
    'return !is_one_of(name, never) && (fields != NULL || name.len > 0);'

plant cache-freshen src/cache/rules.c testCache_rules \
  'CacheRules.NewerFieldsTakeThePlaceOfAllOfTheirName @ cache-freshen' \
    'if (!is_updated(name) || !is_kept(fields, name) ||' \
    'if (!is_kept(fields, name) ||'

plant cache-vary-spread src/cache/rules.c testCache_rules \
  'CacheRules.RequestsMatchInWhatVaryNames @ cache-vary-spread' \
    'while (next_of(&in_b, &u) && u.len == 0) {' \
    'while (next_of(&in_b, &u) && u.len == 100) {'

plant cache-vary-empty src/cache/rules.c testCache_rules \
  'CacheRules.RequestsMatchInWhatVaryNames @ cache-vary-empty' \
    '(ghttp_headers_find(b, name, 0) == GHTTP_HEADERS_NPOS)) {' \
    '(ghttp_headers_find(a, name, 0) == GHTTP_HEADERS_NPOS)) {'

plant cache-hit src/client/cached.c testClient_cache \
  'ClientCache.AFreshResponseIsNotAskedForAgain @ cache-hit' \
    'replay(r, use == GHCLI_CACHE_USE_FRESH ? GHCLI_CACHE_HIT : GHCLI_CACHE_STALE);' \
    'replay(r, GHCLI_CACHE_STALE);'

plant cache-head src/client/cached.c testClient_cache \
  'ClientCache.AFreshResponseIsNotAskedForAgain @ cache-head' \
    'return c->content_len > 0 && !is_method(c->r, "HEAD");' \
    'return c->content_len > 0;'

plant cache-key src/cache/object.c testClient_cache \
  'ClientCache.AFreshResponseIsNotAskedForAgain @ cache-key' \
    'gsec_sha256_update(&hash, target, target_len);' \
    'gsec_sha256_update(&hash, target, target_len > 2 ? 2 : target_len);'

plant cache-validated src/client/cached.c testClient_cache \
  'ClientCache.WhatIsStaleIsAskedAbout @ cache-validated' \
    'replay(r, GHCLI_CACHE_VALIDATED);' \
    'replay(r, GHCLI_CACHE_HIT);'

plant cache-other-304 src/client/cached.c testClient_cache \
  'ClientCache.AnUnchangedTagWithoutAValueStoredIsAskedForWhole @ cache-other-304' \
    'if (!ghcli_cache_confirms(c->old.fields, head->fields)) {' \
    'if (!ghcli_cache_confirms(c->old.fields, head->fields) && head->status == 200) {'

plant cache-vary src/client/cached.c testClient_cache \
  'ClientCache.VaryAndAuthorizationKeepThemApart @ cache-vary' \
    'ghcli_cache_matches(record.fields, record.asked, c->sent)) {' \
    'record.status > 0) {'

plant cache-authorization src/client/cached.c testClient_cache \
  'ClientCache.VaryAndAuthorizationKeepThemApart @ cache-authorization' \
    'is_same(record.asked, c->sent, AUTHORIZATION) &&
        ' \
    ''

plant cache-nobody src/client/cached.c testClient_cache \
  'ClientCache.VaryAndAuthorizationKeepThemApart @ cache-nobody' \
    'return a == NULL || b == NULL ? a == b : strcmp(a, b) == 0;' \
    'return a == NULL || b == NULL ? 1 : strcmp(a, b) == 0;'

plant cache-invalidate src/client/cached.c testClient_cache \
  'ClientCache.AChangeForgetsWhatWasKept @ cache-invalidate' \
    '    invalidate(r, head);' \
    '    (void)invalidate;'

plant cache-only-if-cached src/client/cached.c testClient_cache \
  'ClientCache.OnlyIfCachedDoesNotAsk @ cache-only-if-cached' \
    'const int only = (c->asked.has & GHCLI_CACHE_ONLY_IF_CACHED) != 0;' \
    'const int only = 0;'

plant cache-if-error src/client/cached.c testClient_cache \
  'ClientCache.AStaleOneStandsInForAnError @ cache-if-error' \
    'ghcli_cache_is_error(head->status) && !r->check_only &&' \
    'ghcli_cache_is_error(head->status) && r->check_only &&'

plant cache-behind src/client/cached.c testClient_cache \
  'ClientCache.AStaleOneIsUsedWhileTheServerIsAsked @ cache-behind' \
    '        start_check(r);' \
    '        (void)start_check;'

plant cache-redirect src/client/request.c testClient_cache \
  'ClientCache.ARedirectThatIsKeptIsFollowedWithoutAsking @ cache-redirect' \
    '  if (!ghcli_cached_writing(r)) {
    (void)ghcli_engine_cancel(&r->stream, ghcli_now_ms());
  }' \
    '  (void)ghcli_engine_cancel(&r->stream, ghcli_now_ms());'

plant cache-large src/client/cached.c testClient_cache \
  'ClientCache.ALargeOneComesBackInPiecesAsItIsTaken @ cache-large' \
    'c->at += len;' \
    'c->at = c->content_len;'

plant cache-window src/client/cached.c testClient_cache \
  'ClientCache.ALargeOneComesBackInPiecesAsItIsTaken @ cache-window' \
    'if (c->unread >= most) {' \
    'if (c->unread >= most * 100) {'

plant cache-resume src/client/request.c testClient_cache \
  'ClientCache.ALargeOneComesBackInPiecesAsItIsTaken @ cache-resume' \
    'const int taken = ghcli_cached_consume(r, len);
    ghcli_cached_step(r);' \
    'const int taken = ghcli_cached_consume(r, len);'

plant cache-cut src/client/request.c testClient_cache \
  'ClientCache.ADownloadThatIsNotFinishedIsNotKept @ cache-cut' \
    '  if (end->result == GHCLI_OK && r->why_cause == GHCLI_CAUSE_NONE &&
      r->plan == GHCLI_RETRY_STOP) {' \
    '  if (r->plan == GHCLI_RETRY_STOP) {'

plant cache-store-whole src/cache/store.c testCache_store \
  'CacheStore.WhatIsCommittedIsFoundNewestFirstAndReadInPieces @ cache-store-whole' \
    'Entry * const first = m->buckets[hash & (BUCKETS - 1)];' \
    'Entry * const first = m->buckets[hash & (BUCKETS - 1)] != NULL
      ? m->buckets[hash & (BUCKETS - 1)] : m->writing;'

plant cache-store-order src/cache/store.c testCache_store \
  'CacheStore.WhatIsCommittedIsFoundNewestFirstAndReadInPieces @ cache-store-order' \
    '    e->next = *bucket;
    *bucket = e;
' \
    '    e->next = NULL;
    while (*bucket != NULL) {
      bucket = &(*bucket)->next;
    }
    *bucket = e;
'

plant cache-store-most src/cache/store.c testCache_store \
  'CacheStore.WhatIsCommittedIsFoundNewestFirstAndReadInPieces @ cache-store-most' \
    'e != NULL && count < most;' \
    'e != NULL && count < most + 1;'

plant cache-store-read src/cache/store.c testCache_store \
  'CacheStore.WhatIsCommittedIsFoundNewestFirstAndReadInPieces @ cache-store-read' \
    'if (p != NULL && most > 0) {' \
    'if (p == e->first && p != NULL && most > 0) {'

plant cache-store-used src/cache/store.c testCache_store \
  'CacheStore.TheLeastRecentlyUsedGoesWhenThereIsNoRoom @ cache-store-used' \
    '    take_from_all(m, e);
    push_newest(m, e);
    const Piece' \
    '    const Piece'

plant cache-store-bound src/cache/store.c testCache_store \
  'CacheStore.TheLeastRecentlyUsedGoesWhenThereIsNoRoom @ cache-store-bound' \
    '  while (m->max_bytes - m->bytes < more && m->oldest != NULL) {
    take_out(m, m->oldest, gone);
  }
  return m->max_bytes - m->bytes >= more;' \
    '  while (m->max_bytes - m->bytes < more / 4 && m->oldest != NULL) {
    take_out(m, m->oldest, gone);
  }
  return 1;'

plant cache-store-entry src/cache/store.c testCache_store \
  'CacheStore.ALargerOneThanMayBeIsNotKept @ cache-store-entry' \
    'more <= m->max_entry - e->bytes &&' \
    'more <= m->max_entry * 2 &&'

plant cache-store-dropped src/cache/store.c testCache_store \
  'CacheStore.ALargerOneThanMayBeIsNotKept @ cache-store-dropped' \
    '  end_write(m, e);
  m->bytes -= e->bytes;
  (void)GCU_MUTEX_UNLOCK' \
    '  end_write(m, e);
  (void)GCU_MUTEX_UNLOCK'

plant cache-store-late src/cache/store.c testCache_store \
  'CacheStore.WhatIsRemovedOrClearedIsNotFoundEvenIfItWasBeingWritten @ cache-store-late' \
    'e->dead = e->dead || is_key(e, hash, key, key_len);' \
    'e->dead = e->dead || 0;'

plant cache-store-cleared src/cache/store.c testCache_store \
  'CacheStore.WhatIsRemovedOrClearedIsNotFoundEvenIfItWasBeingWritten @ cache-store-cleared' \
    'e->dead = 1;' \
    'e->dead = 0;'

plant cache-store-instead src/cache/store.c testCache_store \
  'CacheStore.ANewerOneTakesTheOldOnesPlaceAndWhatIsSaidCanChange @ cache-store-instead' \
    'instead_of == 0 ? NULL :' \
    'instead_of != 0 ? NULL :'

plant cache-store-update src/cache/store.c testCache_store \
  'CacheStore.ANewerOneTakesTheOldOnesPlaceAndWhatIsSaidCanChange @ cache-store-update' \
    '        old = e->about;
        old_len = e->about_len;
        e->about = copy;
        e->about_len = about_len;
' \
    ''

plant cache-store-update-large src/cache/store.c testCache_store \
  'CacheStore.ANewerOneTakesTheOldOnesPlaceAndWhatIsSaidCanChange @ cache-store-update-large' \
    'if (copy == NULL || about_len > m->max_entry - rest) {' \
    'if (copy == NULL) {'

plant cache-record-sensitive src/cache/object.c testCache_store \
  'CacheRecord.ComesBackAsItWasWritten @ cache-record-sensitive' \
    'added == GHTTP_OK && sensitive &&' \
    'added == GHTTP_OK && sensitive > 1 &&'

plant cache-record-asked src/cache/object.c testCache_store \
  'CacheRecord.ComesBackAsItWasWritten @ cache-record-asked' \
    'put_fields(o, r->asked);' \
    'put_fields(o, NULL);'

plant cache-record-short src/cache/object.c testCache_store \
  'CacheRecord.WhatIsNotAsItWasWrittenIsRefused @ cache-record-short' \
    'if (result == GHCLI_OK && (in.bad || in.left != 0)) {' \
    'if (result == GHCLI_OK && in.left != 0) {'

plant cache-record-more src/cache/object.c testCache_store \
  'CacheRecord.WhatIsNotAsItWasWrittenIsRefused @ cache-record-more' \
    'if (result == GHCLI_OK && (in.bad || in.left != 0)) {' \
    'if (result == GHCLI_OK && in.bad) {'

plant cache-record-version src/cache/object.c testCache_store \
  'CacheRecord.WhatIsNotAsItWasWrittenIsRefused @ cache-record-version' \
    'if (take_number(&in, 1) != VERSION) {' \
    'if (take_number(&in, 1) > VERSION + 1) {'

plant cache-record-status src/cache/object.c testCache_store \
  'CacheRecord.WhatIsNotAsItWasWrittenIsRefused @ cache-record-status' \
    'out->status < 200 ||' \
    'out->status < 100 ||'

plant cache-coded src/cache/rules.c testClient_cache \
  'ClientCache.AStoredResponseIsDecodedEachTime @ cache-coded' \
    '"proxy-authentication-info", "proxy-authorization", NULL}' \
    '"proxy-authentication-info", "proxy-authorization", "content-encoding", NULL}'

plant cache-head-freshens src/client/cached.c testClient_cache \
  'ClientCache.AHeadFreshensOrRemovesWhatIsStored @ cache-head-freshens' \
    '        (void)freshen(c, head);
' \
    '        (void)c;
'

plant cache-head-removes src/client/cached.c testClient_cache \
  'ClientCache.AHeadFreshensOrRemovesWhatIsStored @ cache-head-removes' \
    '      } else {
        store_of(c)->remove(store_of(c)->user, c->key.data, sizeof c->key.data);
      }' \
    '      }'

plant cache-behind-freed src/client/cached.c testClient_cache \
  'ClientCache.AClientIsDestroyedWhileTheServerIsAskedBehind @ cache-behind-freed' \
    '    (void)ghcli_request_cancel(r);
  }
  (void)GCU_MUTEX_UNLOCK(client->lock);' \
    '    (void)r;
  }
  (void)GCU_MUTEX_UNLOCK(client->lock);'

plant cache-take-back src/client/cached.c testClient_cache \
  'ClientCache.AStoreMayAnswerLaterAndIsTakenBackFrom @ cache-take-back' \
    '    store_of(c)->take_back(store_of(c)->user, &c->ask);
' \
    ''

plant drain-queued src/client/request.c testClient_observe \
  'Drain.WhatWaitsEndsAndWhatWasSentGoesOn @ drain-queued' \
    'r->stream.engine == NULL && !r->over_there &&' \
    'r->stream.engine == NULL && r->over_there &&'

plant drain-takes-nothing src/client/request.c testClient_observe \
  'Drain.WhatWaitsEndsAndWhatWasSentGoesOn @ drain-takes-nothing' \
    '  if (draining) {' \
    '  if (draining && r->check_only) {'

plant drain-deadline src/client/request.c testClient_observe \
  'Drain.WhatWasSentIsCanceledAtTheDeadline @ drain-deadline' \
    '} else if (now >= r->drain_at) {' \
    '} else if (now >= r->drain_at && r->drain_at == 0) {'

plant drain-websocket src/client/websocket.c testWebsocket \
  'WebSocket.ADrainedClientSaysThatItIsGoingAway @ drain-websocket' \
    '(void)ghcli_ws_close(user, 1001, NULL, 0);' \
    '(void)user;'

plant reload-closes-old src/client/link.c testClient_observe \
  'Configure.ARequestKeepsWhatItWasCreatedWith @ reload-closes-old' \
    'if (served && retired && !is_dead(l)' \
    'if (served && retired && l->conn == NULL && !is_dead(l)'

plant reload-fixed src/client/settings.c testClient_observe \
  'Configure.AllOfItOrNone @ reload-fixed' \
    'config->limits.max_connections != c->max_connections' \
    'config->limits.max_connections < c->max_connections'

plant reload-lanes src/client/lane.c testClient_observe \
  'Configure.ConnectionsAreMadeAnew @ reload-lanes' \
    '(lane->loop != loop || lane->set != set)' \
    'lane->loop != loop'

plant count-retries src/client/request.c testClient_observe \
  'Observe.ARetryAndARedirect @ count-retries' \
    'count(r, &r->client->stats.retries);' \
    'count(r, &r->client->stats.redirects);'

plant count-check-unheard src/client/request.c testClient_observe \
  'Observe.ACacheAskingBehindAResponse @ count-check-unheard' \
    'r->check_only ? 0 : r->content_told;' \
    'r->content_told;'

plant attempt-moved-on src/client/request.c testClient_observe \
  'Observe.ARetryAndARedirect @ attempt-moved-on' \
    ': moved_on                     ? GHCLI_CAUSE_NONE' \
    ': moved_on                     ? end->cause'

plant trace-own-field src/client/request.c testClient_observe \
  'Observe.TheTraceGoesWithEachSending @ trace-own-field' \
    'has_field(q, names[i])' \
    'has_field(q, "x")'

plant trace-unsendable src/client/request.c testClient_observe \
  'Observe.ATraceThatIsNoFieldValueIsNotSent @ trace-unsendable' \
    '!ghttp_field_is_sendable(names[i], name_len, values[i], len)' \
    'name_len + len == 0'

plant early-sent src/client/link.c testClient_early \
  'ClientEarly.ARequestGoesBeforeTheHandshakeIsOver @ early-sent' \
    'gnio_conn_write_early(l->conn, out, len, &taken)' \
    'gnio_conn_write_early(l->conn, out, 0, &taken)'

plant early-told src/client/request.c testClient_early \
  'ClientEarly.ARequestGoesBeforeTheHandshakeIsOver @ early-told' \
    '.early = sent && r->early_went};' \
    '.early = 0};'

plant early-resent src/client/link.c testClient_early \
  'ClientEarly.OneThatIsRefusedIsSentAgainOnTheSameConnection @ early-resent' \
    'status != GTLS_EARLY_ACCEPTED && l->early_len > 0' \
    'status == GTLS_EARLY_PENDING && l->early_len > 0'

plant early-eligible src/client/request.c testClient_early \
  'ClientEarly.IsOnlyForWhatAsksAndMayBeSaidTwice @ early-eligible' \
    'r->ask.content != GHCLI_ENGINE_CONTENT_NONE ||' \
    'r->ask.content == GHCLI_ENGINE_CONTENT_STREAMED ||'

plant early-h2 src/client/link.c testClient_h2 \
  'ClientEarlyH2.ItGoesBeforeTheHandshakeAndAgainWhenRefused @ early-h2' \
    'const int two = info.alpn_len == 2 && memcmp(info.alpn, "h2", 2) == 0;' \
    'const int two = 0;'

plant early-other-protocol src/client/link.c testClient_h2 \
  'ClientEarlyH2.AServerThatSpeaksSomethingElseNowIsAskedAgain @ early-other-protocol' \
    '!settle_protocol(l, conn) || l->protocol != spoke' \
    '!settle_protocol(l, conn)'

plant early-offer src/client/link.c testClient_early \
  'ClientEarly.IsOnlyForWhatAsksAndMayBeSaidTwice @ early-offer' \
    'o.offer_early_data = session != NULL && l->early;' \
    'o.offer_early_data = session != NULL;'

plant early-425 src/client/request.c testClient_early \
  'ClientEarly.TooEarlyIsAnsweredByAskingAgainAfterTheHandshake @ early-425' \
    'head->status == 425 && r->sent_early' \
    'head->status == 424 && r->sent_early'

plant early-425-once src/client/request.c testClient_early \
  'ClientEarly.TooEarlyIsAnsweredByAskingAgainAfterTheHandshake @ early-425-once' \
    '    r->no_early = 1;
    r->plan = GHCLI_RETRY_AGAIN;
    (void)ghcli_engine_cancel' \
    '    r->plan = GHCLI_RETRY_AGAIN;
    (void)ghcli_engine_cancel'

plant crl-issuers src/client/tls.c testClient_tls \
  'ClientRevocation.CrlIssuersAreHandedOn @ crl-issuers' \
    '  c->revocation_crl_issuers = s->revocation_crl_issuers;
  c->revocation_crl_issuer_lens = s->revocation_crl_issuer_lens;
  c->revocation_crl_issuer_count = s->revocation_crl_issuer_count;
' \
    ''

run_queued

# ---- The verdict: the last thing in this file ------------------------------------
#
# EVERY `plant` LINE BELONGS ABOVE THIS BLOCK. This is the only place `fail`
# is read, and it ends the script with `exit`: a plant written below it never
# runs, and the count below, which is of the `plant` lines in this file against
# the plants that ran, turns the gate red for it. "No red line in the log" and "the exit status" are two different
# readings, and this block exists so that the second is the gate.
# A tag in the tests must have a plant: a tag is a promise that the test is
# seen to fail, and one nobody planted is a test never seen to.
untagged=''
for f in tests/unit/test_*.cpp tests/*.h; do
  [ -f "$f" ] || continue
  for tag in $(grep -o '\[check: [A-Za-z0-9_-]*\]' "$f" | sed 's/^\[check: //; s/\]$//' | sort -u); do
    grep -q " @ $tag'" "$0" || untagged="$untagged $f:$tag"
  done
done
if [ -n "$untagged" ]; then
  printf 'check-defects: tags with no plant:%s\n' "$untagged" >&2
  fail=1
fi
n_only=0
for only in ${GHOTI_PLANT_ONLY:-}; do
  n_only=$((n_only + 1))
  if [ ! -e "$QUEUE/only.$n_only" ]; then
    printf 'check-defects: GHOTI_PLANT_ONLY: %s matches no plant\n' "$only" >&2
    fail=1
  fi
done
expected=$(grep -c '^plant ' "$0")
if [ "$total" -ne "$expected" ]; then
  printf 'check-defects: %s plant lines in %s, %s of them run: a plant below the verdict, or one that did not run\n' \
    "$expected" "$0" "$total" >&2
  fail=1
fi
if [ $((caught + skipped + failed_plants)) -ne "$total" ]; then
  printf 'check-defects: %s plants run, %s caught, %s skipped, %s failed: the counts do not add up\n' \
    "$total" "$caught" "$skipped" "$failed_plants" >&2
  fail=1
fi
if [ $fail -ne 0 ]; then
  printf '\033[0;31mcheck-defects: FAILED (%s plants, %s caught, %s failed)\033[0m\n' \
    "$total" "$caught" "$failed_plants" >&2
  exit 1
fi
printf 'check-defects: %s plants run, %s caught by their named test\n' \
  "$((total - skipped))" "$caught"
if [ $skipped -gt 0 ]; then
  printf 'check-defects: a partial run, not the gate: %d plants skipped by GHOTI_PLANT_ONLY\n' \
    "$skipped"
  exit 0
fi
printf '\033[0;32mEvery planted defect turns the tests red.\033[0m\n'
exit 0

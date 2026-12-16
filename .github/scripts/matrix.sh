#!/usr/bin/env bash
# What each push runs on one Postgres major: the extension built with warnings as errors, pg_regress, the driver's whole suite with the oracle, the slot and catalog tests with every transaction streamed, and the tests that need a build with faults planted.
#
#   .github/scripts/matrix.sh <major> <part> [oracle rounds]
#
# KYBER_CI_BIN names another Postgres to test, an assertion build (build-postgres.sh), and KYBER_CI_RING=1 says it is built from the core patch, so the worker reads the commit ring. KYBER_CI_PRELOAD=0 starts the shared server without kyber in shared_preload_libraries, as a server set up with CREATE EXTENSION alone runs: a tree that has no such mode says so and runs nothing. The tests that start servers of their own preload them whichever it is.
#
# <part> is `shared`, the tests that use the one server, after pg_regress; or `own`, the tests that start servers of their own, then the streaming pass and the faults build's tests. Each takes about six minutes, and run on one machine they slow each other down: a delta test's choice of a probe or a run follows what each costs, so they run on two machines.
#
# Expects Postgres under /usr/lib/postgresql/<major>/bin (install-postgres.sh) and kybersql/node_modules. For a throwaway machine: it installs into that Postgres with sudo and leaves its cluster behind. It runs every stage it can and exits nonzero if any failed; a failed build ends it, since nothing after one would test this code.
set -uo pipefail
major="${1:?a Postgres major version}"
part="${2:?shared, own or build}"
rounds="${3:-3}"
cd "$(dirname "$0")/../.." || exit 2
root="$PWD"
bin="${KYBER_CI_BIN:-/usr/lib/postgresql/$major/bin}"
preload="${KYBER_CI_PRELOAD:-1}"
# Below Linux's ephemeral range (32768 on), which a client's own end of a connection can take: a server binding a port there can find it in use. The tests' own servers take this port + 40 and on.
port=$((15300 + major))
url="postgres://postgres@127.0.0.1:$port/postgres"
server_log="/tmp/kyber-cluster-$port.log"
logs="${RUNNER_TEMP:-/tmp}/kyber-matrix"
mkdir -p "$logs"
failures=()
summary="${GITHUB_STEP_SUMMARY:-/dev/null}"
echo "| Postgres $major, $part$([ "$preload" = 1 ] || echo ", not preloaded")$([ -n "${KYBER_CI_BIN:-}" ] && echo ", assertions")$([ "${KYBER_CI_RING:-0}" = 1 ] && echo ", commit ring") | Result | Seconds |" >> "$summary"
echo "| --- | --- | --- |" >> "$summary"

stage_began=0
begin() { echo "::group::$1"; stage_began=$SECONDS; }
# Ends a stage: its name, what it found ("" for nothing wrong).
finish() {
  echo "::endgroup::"
  if [ -n "$2" ]; then
    failures+=("$1: $2")
    echo "::error title=$1::$2"
    echo "| $1 | FAILED: $2 | $((SECONDS - stage_began)) |" >> "$summary"
  else
    echo "$1: passed in $((SECONDS - stage_began)) s"
    echo "| $1 | passed | $((SECONDS - stage_began)) |" >> "$summary"
  fi
}
give_up() { # When there is nothing more this code can be tested with.
  printf '%s\n' "${failures[@]}" >&2
  exit 1
}

# The warnings every build is held to, beyond the -Wall and -O2 Postgres builds with (gcc's analysis of what is used uninitialized needs the optimizer): -Wextra, but for what Postgres's own headers raise under it, and -Wclobbered, which flags every local live across a PG_TRY, set before it or never read after an error, as Postgres's own build does not ask it to.
warnings="-Werror -Wextra -Wno-unused-parameter -Wno-sign-compare -Wno-missing-field-initializers -Wno-cast-function-type -Wno-clobbered"

# The same code through clang, which warns of other things over time: compiled only, with Postgres's warnings and -Wextra, but for the gnu_printf the headers name for gcc.
clang_check() {
  local output="$logs/clang.log"
  make -C extension clean PG_CONFIG="$bin/pg_config" with_llvm=no > /dev/null 2>&1
  if ! make -k -C extension -j"$(nproc)" PG_CONFIG="$bin/pg_config" with_llvm=no CC=clang \
    CFLAGS="-O2 -g -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare -Wno-missing-field-initializers -Wmissing-prototypes -Wpointer-arith -Wdeclaration-after-statement -Werror=vla -Wendif-labels -Wmissing-format-attribute -Wformat-security -Wno-unused-command-line-argument -Wno-compound-token-split-by-macro -Wno-cast-function-type-strict -Wno-ignored-attributes -fno-strict-aliasing -fwrapv -Werror" \
    > "$output" 2>&1; then
    grep -E "(warning|error):" "$output" | head -40
    tail -5 "$output"
    return 1
  fi
  make -C extension clean PG_CONFIG="$bin/pg_config" with_llvm=no > /dev/null 2>&1
}

# Builds and installs the extension. A failed build leaves no library installed, so that nothing tests an old one, and the library installed has to be this build's.
build() { # <extra compiler flags>
  local lib output="$logs/build.log"
  lib="$("$bin/pg_config" --pkglibdir)"
  sudo rm -f "$lib/kyber.so"
  make -C extension clean PG_CONFIG="$bin/pg_config" with_llvm=no > /dev/null 2>&1
  echo "$("$bin/pg_config" --cc) $("$bin/pg_config" --cflags) $warnings $1"
  if ! make -k -C extension -j"$(nproc)" PG_CONFIG="$bin/pg_config" with_llvm=no COPT="$warnings $1" > "$output" 2>&1; then
    grep -E "(warning|error):" "$output" | head -40
    tail -5 "$output"
    return 1
  fi
  sudo make -C extension install PG_CONFIG="$bin/pg_config" with_llvm=no COPT="$warnings $1" > /dev/null 2>&1 || { echo "the install failed"; return 1; }
  cmp -s extension/kyber.so "$lib/kyber.so" || { echo "the library installed is not this build's"; return 1; }
}

# A process that dies leaves a core, and the job prints where.
ulimit -c unlimited
sudo sysctl -q -w kernel.core_pattern=/tmp/core.%p
backtraces() {
  for core in /tmp/core.*; do
    gdb -batch -ex 'bt 40' "$bin/postgres" "$core" 2>&1 | grep -vE '^\[New LWP|^warning' | cut -c1-200 | head -60
  done
}

# That the server on the port is this cluster, started after the build.
restart() {
  local stamp row
  stamp=$(date +%s)
  if [ -d "/tmp/kyber-cluster-$port" ]; then
    LANG=C.UTF-8 "$bin/pg_ctl" -D "/tmp/kyber-cluster-$port" -o "-p $port -k /tmp" -l "$server_log" -w restart > /dev/null
  else
    if [ "$preload" = 1 ]; then KYBER_PRELOAD=1 scripts/cluster.sh start "$bin" "$port" > /dev/null; else scripts/cluster.sh start "$bin" "$port" > /dev/null; fi
  fi
  row="$("$bin/psql" -h /tmp -p "$port" -U postgres -d postgres -AtXc "select extract(epoch from pg_postmaster_start_time())::bigint, current_setting('data_directory')" 2> /dev/null)"
  [ -n "$row" ] && [ "${row%%|*}" -ge "$stamp" ] && [ "${row#*|}" = "/tmp/kyber-cluster-$port" ]
}

psql_() { "$bin/psql" -h /tmp -p "$port" -U postgres -d postgres -qX "$@"; }

# Why a test may skip: a build without planted faults, for a test written with faultsTest (kybersql/test/helpers.ts), whose name says so, a Postgres older than the feature, an openssl command older than ML-DSA (3.5) for a certificate of it, a server without the preload for what only the preload does, or, before Postgres 16, for a timing a commit must wake the worker for, or Gear 2 / Rust proxy tests when their patched server or binary is absent. Any other reason is a test that silently stopped testing. Postgres's test module xid_wraparound came in 17, and from 17 the job installs it.
allowed_skip='\(KYBER_FAULTS\) \([0-9.]+m?s\) # kyber was built without -DKYBER_FAULTS|needs server_version_num|need Postgres 1[0-9]|before Postgres 1[0-9]|from Postgres 1[0-9]|KYBER_CORE_PG is not set|KYBER_CORE_BIN and KYBER_CORE_PORT are not set|kyber-proxy binary is not built|the openssl command makes no ML-DSA keys before 3.5'
[ "$major" -lt 17 ] && allowed_skip="$allowed_skip|test module xid_wraparound is not installed"
[ "$preload" = 1 ] || allowed_skip="$allowed_skip|only through the preload's shared memory"
[ "$preload" = 1 ] || [ "$major" -ge 16 ] || allowed_skip="$allowed_skip|not preloaded, the worker finds a commit by looking every 10 ms"
# A bound on the keys logical decoding's read sets learn from inserts, which the commit ring learns none of, the runs in helper processes, which its worker hands to none, and the groups an aggregate over joins keeps on logical decoding alone, whose moves and reads only there are counted.
[ "${KYBER_CI_RING:-0}" = 1 ] && allowed_skip="$allowed_skip|the commit ring matches no read set by key|counted on logical decoding|the commit ring's worker makes every run itself"
# The build with faults planted runs every test written with faultsTest, which names it and skips it on a release build. A test that asked for the build itself ran nowhere unless its name happened to say so, as a test of a planted decoding error ran nowhere, broken, until 2026-12-13: a release build's skip of any other kind fails the run.

# Runs test files one at a time, into <logs>/<name>.log; prints what failed; says what is wrong with the run, if anything, in <logs>/<name>.verdict, a line each.
#
# A file with a failure runs once more, alone, to say which kind of failure it is: one that comes back, or one that fails some of the time. Either fails the job. A test that passes on its second try has a race, in itself or in what it tests, and a job that went green on it said nothing of which: from 2026-11-13 to 2026-11-20, four of seven green runs had passed that way.
run_tests() { # <output file> <node --test options and files>
  local out="$1"
  shift
  # KYBER_TEST_PG_LOG is the server's log, which a test can read for what a process said. A test that hangs ends the run with what it had printed, in time to keep the logs: --test-timeout fails the test, and timeout is for a process that will not end even so. The suite took 14 minutes in December 2026, and over 17 on a build with assertions.
  (cd kybersql && KYBER_TEST_BIN="$bin" KYBER_TEST_PORT=$((port + 40)) KYBER_TEST_PG="$url" KYBER_TEST_PG_LOG="$server_log" KYBER_ORACLE="$rounds" timeout --kill-after=20 1800 node --test --test-reporter=spec --test-concurrency=1 --test-timeout=840000 "$@" > "$out" 2>&1)
  local status=$?
  if [ "$status" = 124 ] || [ "$status" = 137 ]; then
    echo "did not end in 30 minutes; it last printed:"
    tail -5 "$out" | cut -c1-200
  fi
  return "$status"
}
tests() { # <name> <node --test options and files>
  local name="$1" status bad options=() failed_files failed_tests
  shift
  for arg in "$@"; do case "$arg" in --*) options+=("$arg") ;; esac; done
  run_tests "$logs/$name.log" "$@"
  status=$?
  grep -E '^ℹ (tests|pass|fail|cancelled|skipped) ' "$logs/$name.log" | tr '\n' ' '
  echo
  sed -n '/^✖ failing tests/,$p' "$logs/$name.log" | cut -c1-300 | head -80
  bad="$(grep -E '^ *﹣ ' "$logs/$name.log" | grep -vE "$allowed_skip" | cut -c1-200)"
  [ -z "$bad" ] || { echo "skipped for a reason no build or version explains:"; echo "$bad"; }
  : > "$logs/$name.verdict"
  if ! grep -qE '^ℹ tests [1-9]' "$logs/$name.log"; then echo "$name: no test ran" > "$logs/$name.verdict"; return; fi
  # A skip that fails the run still lets what failed run again, so that the run says which failures come back.
  [ -z "$bad" ] || echo "$name: a test skipped for no good reason" >> "$logs/$name.verdict"
  [ "$status" = 0 ] && return
  failed_files="$(sed -n '/^✖ failing tests/,$p' "$logs/$name.log" | grep -oE '^test at test/[a-z-]+\.test\.ts' | sed 's/^test at //' | sort -u)"
  failed_tests="$(sed -n '/^✖ failing tests/,$p' "$logs/$name.log" | grep -E '^✖ ' | grep -v '^✖ failing tests:' | sed -E 's/^✖ //; s/ \([0-9.]+ms\)$//')"
  if [ -z "$failed_files" ]; then echo "$name: the tests failed" >> "$logs/$name.verdict"; return; fi
  # Only the tests that failed run again: another test of a file that races a timer could fail in their place. A file that failed as a whole, which a crash of its process does, runs whole.
  local again=()
  if echo "$failed_tests" | grep -qE '^test/[a-z-]+\.test\.ts$'; then
    again=("${options[@]}")
  else
    while read -r t; do
      [ -n "$t" ] && again+=("--test-name-pattern=$(printf '%s' "$t" | sed -E 's/[][\\.^$*+?(){}|/]/\\&/g')")
    done <<< "$failed_tests"
  fi
  echo "--- running again, alone: $(echo "$failed_tests" | head -5 | cut -c1-120 | paste -sd ';' -)"
  # shellcheck disable=SC2086
  if run_tests "$logs/$name-again.log" "${again[@]}" $failed_files && grep -qE '^ℹ pass [1-9]' "$logs/$name-again.log"; then
    grep -E '^ℹ (tests|pass|fail) ' "$logs/$name-again.log" | tr '\n' ' '
    echo
    while read -r t; do
      [ -n "$t" ] || continue
      echo "::error title=Fails some of the time on Postgres $major::${t:0:200} failed, then passed when it ran again alone"
      echo "| failed, then passed alone | ${t:0:200} |  |" >> "$summary"
    done <<< "$failed_tests"
    echo "$name: $(echo "$failed_tests" | grep -c .) failed, then passed when run again alone" >> "$logs/$name.verdict"
  else
    sed -n '/^✖ failing tests/,$p' "$logs/$name-again.log" | grep -E '^✖ ' | cut -c1-200 | head -20
    echo "$name: the tests failed, and again when their files ran alone" >> "$logs/$name.verdict"
  fi
}

# The mode came with the delivery header bound to the segment of a server that does not preload kyber.
if [ "$preload" != 1 ] && ! grep -q 'kyber_delivery_bind' extension/src/delivery.c; then
  echo "=== this tree has no mode without the preload: nothing to run"
  echo "| no mode without the preload in this tree | skipped |  |" >> "$summary"
  exit 0
fi

begin "Build with warnings as errors"
if build ""; then finish build ""; else finish build "the extension does not build cleanly"; give_up; fi

if [ "$part" = build ] || { [ "$part" = shared ] && [ "$preload" = 1 ] && [ -z "${KYBER_CI_BIN:-}" ]; }; then
  begin "Compile with clang too"
  if clang_check; then finish clang ""; else finish clang "clang -Wall -Wextra -Werror fails"; fi
  build "" > /dev/null || { echo "the gcc build again failed"; give_up; }
fi
# `build` is the compilers alone, for a quick look at a change's warnings.
if [ "$part" = build ]; then
  [ "${#failures[@]}" = 0 ] || give_up
  echo "=== Postgres $major built cleanly"
  exit 0
fi

begin "Start a cluster"
if restart; then finish start ""; else tail -20 "$server_log"; finish start "the server did not start"; give_up; fi
psql_ -c "drop extension if exists kyber cascade" -c "create extension kyber" 2>&1 | grep -v NOTICE

if [ "$part" = shared ]; then
  begin "pg_regress"
  if make -C extension installcheck PG_CONFIG="$bin/pg_config" PGPORT="$port" PGHOST=/tmp PGUSER=postgres with_llvm=no > "$logs/regress.log" 2>&1; then
    tail -2 "$logs/regress.log"
    finish regress ""
  else
    tail -20 "$logs/regress.log"
    cat extension/test/regression.diffs 2> /dev/null | head -150
    finish regress "make installcheck failed"
  fi
fi

own=(test/replica.test.ts test/slot-server.test.ts test/server.test.ts test/wraparound.test.ts test/loss-window.test.ts test/expiry.test.ts test/coalesce.test.ts)
files=()
for file in kybersql/test/*.test.ts; do
  file="${file#kybersql/}"
  case " ${own[*]} " in *" $file "*) [ "$part" = own ] && files+=("$file") ;; *) [ "$part" = shared ] && files+=("$file") ;; esac
done
if [ "$part" = own ] && [ "$major" -ge 17 ]; then
  begin "Postgres's test module xid_wraparound"
  if .github/scripts/xid-wraparound.sh "$bin" > "$logs/xid-wraparound.log" 2>&1; then finish xid_wraparound ""; else tail -20 "$logs/xid-wraparound.log"; finish xid_wraparound "the test module does not build or install"; fi
fi

# What a run found, on one line.
verdict() { paste -sd '|' "$logs/$1.verdict" | sed 's/|/; /g'; }

begin "The driver's tests: $part ($rounds rounds of the oracle)"
tests "$part" "${files[@]}"
finish suite "$(verdict "$part")"

if [ "$part" = own ] && [ "$major" -ge 16 ]; then
  # The catalog tests too: DDL inside a transaction is read a block at a time there, each block under a snapshot that shows the transaction's earlier commands. And the tracked tables', whose message a streamed transaction hands to a callback of its own.
  begin "The slot, catalog and tracked-table tests, every transaction streamed as it is written"
  psql_ -c "alter system set debug_logical_replication_streaming = immediate" -c "select pg_reload_conf()" > /dev/null
  sleep 1
  tests streaming test/slot.test.ts test/catalog.test.ts test/unlogged.test.ts
  psql_ -c "alter system reset debug_logical_replication_streaming" -c "select pg_reload_conf()" > /dev/null
  finish streaming "$(verdict streaming)"
fi

[ "$part" = own ] && begin "A build with faults planted, and the tests that need one"
if [ "$part" != own ]; then
  :
elif build "-DKYBER_FAULTS" && restart; then
  allowed_skip='KYBER_FAULTS has no skip here'
  mapfile -t faulted < <(cd kybersql && grep -l 'faultsTest(' test/*.test.ts)
  tests faults --test-name-pattern='\(KYBER_FAULTS\)' "${faulted[@]}"
  finish faults "$(verdict faults)"
else
  finish faults "the build with faults planted does not build or start"
fi

# A process that died of a signal (but SIGKILL, which tests send), or an assertion that failed (an assertion build's TRAP, which ends its process with SIGABRT).
crashes="$( { grep 'TRAP:' "$server_log"; grep 'terminated by signal' "$server_log" | grep -v 'signal 9'; } | sed -E 's/^.* (background worker|server process|client backend|TRAP:)/\1/' | sort | uniq -c | head -5)"
if [ -n "$crashes" ]; then
  stage_began=$SECONDS
  echo "$crashes"
  backtraces
  finish crashes "a process of the shared server died of a signal, or an assertion failed: $(echo "$crashes" | head -1 | cut -c1-160)"
fi

if [ "${#failures[@]}" -gt 0 ]; then
  echo "=== Postgres $major, $part, failed:"
  printf '%s\n' "${failures[@]}"
  exit 1
fi
echo "=== Postgres $major, $part, passed"

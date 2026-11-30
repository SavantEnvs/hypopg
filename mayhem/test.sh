#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# hypopg's own regression suite (the Makefile's REGRESS list, run by pg_regress against expected/),
# on a throwaway server started from the test install mayhem/build.sh made in mayhem/out/pg.
PG="$SRC/mayhem/out/pg"
PG_REGRESS="$PG/lib/pgxs/src/test/regress/pg_regress"
# The REGRESS list upstream's Makefile builds for PostgreSQL 17, in its order.
TESTS=(hypopg hypopg_extra hypo_inval hypo_inval_am hypo_brin hypo_index_part hypo_include hypo_hash hypo_hide_index)
for f in "$PG/bin/initdb" "$PG/bin/pg_ctl" "$PG_REGRESS" "$PG/lib/hypopg.so"; do
  [ -x "$f" ] || [ -f "$f" ] || { echo "missing $f — run mayhem/build.sh" >&2; emit_ctrf pg_regress 0 "${#TESTS[@]}"; exit 1; }
done
WORK="$(mktemp -d "${TMPDIR:-/tmp}/hypopg-test.XXXXXX")"
trap '"$PG/bin/pg_ctl" -D "$WORK/data" -m immediate stop >/dev/null 2>&1; rm -rf "$WORK"' EXIT
PORT=54329
"$PG/bin/initdb" -D "$WORK/data" -A trust -E UTF8 --locale=C -N >"$WORK/initdb.log" 2>&1 || cat "$WORK/initdb.log"
"$PG/bin/pg_ctl" -D "$WORK/data" -l "$WORK/server.log" -w \
  -o "-k $WORK -c listen_addresses= -p $PORT -c fsync=off" start >/dev/null 2>&1 || cat "$WORK/server.log"
"$PG_REGRESS" --inputdir="$SRC/test" --outputdir="$WORK/out" --bindir="$PG/bin" \
  --host="$WORK" --port="$PORT" --dbname=contrib_regression "${TESTS[@]}" > "$WORK/regress.log" 2>&1
cat "$WORK/regress.log"
passed=$(grep -cE '^ok [0-9]+ +- ' "$WORK/regress.log" || true)
failed=$(( ${#TESTS[@]} - passed ))
[ "$failed" -eq 0 ] || cat "$WORK/out/regression.diffs" 2>/dev/null | head -50
emit_ctrf pg_regress "$passed" "$failed"

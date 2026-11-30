#!/usr/bin/env bash
#
# mayhem/build.sh — build hypopg's fuzz target and its regression-test setup.
#
# hypopg is a PostgreSQL extension (PGXS). The Dockerfile builds PostgreSQL 17 once, uninstrumented (with --enable-cassert),
# under $PG_HOME (/opt/toolchains/deps/postgresql-<v>: install + out-of-tree build objects). This
# script, re-runnable and offline:
#   1. copies that install to mayhem/out/pg (writable, so `make install` can add hypopg) and builds
#      hypopg there with PostgreSQL's NORMAL flags — the build mayhem/test.sh runs the upstream
#      regression suite against;
#   2. builds the template data directory the fuzz target copies at startup (initdb + schema.sql);
#   3. rebuilds hypopg with $SANITIZER_FLAGS + SanCov into mayhem/out/fuzz/lib/hypopg.so, and links
#      mayhem/fuzz_hypopg.c with every backend object (except main.o) into the libFuzzer executable
#      mayhem/out/fuzz/bin/fuzz_hypopg_{create_index,session} (+ their -standalone reproducers).
#      The backend finds $libdir and share/ relative to its own executable, so out/fuzz/{lib,share}
#      sit next to out/fuzz/bin.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${PG_HOME:=/opt/toolchains/deps/postgresql-17.9}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
OUT="$SRC/mayhem/out"
PGB="$PG_HOME/build"
mkdir -p "$OUT"

# 1) Writable PostgreSQL install + hypopg built with normal flags (the test build).
rm -rf "$OUT/pg"
mkdir -p "$OUT/pg"
cp -R "$PG_HOME/bin" "$PG_HOME/lib" "$PG_HOME/share" "$PG_HOME/include" "$OUT/pg/"
chmod -R u+w "$OUT/pg"
PGC="$OUT/pg/bin/pg_config"
make -s clean PG_CONFIG="$PGC"
make -s -j"$MAYHEM_JOBS" PG_CONFIG="$PGC" COPT="$COVERAGE_FLAGS" all
make -s PG_CONFIG="$PGC" install

# 2) Template data directory for the fuzz target (role "fuzz", database "postgres").
rm -rf "$OUT/pgdata-template"
"$OUT/pg/bin/initdb" -D "$OUT/pgdata-template" -U fuzz -E UTF8 --locale=C -A trust -N >/dev/null
"$OUT/pg/bin/postgres" --single -j -F -D "$OUT/pgdata-template" postgres \
  < "$SRC/mayhem/schema.sql" > "$OUT/schema.log" 2>&1 || { cat "$OUT/schema.log"; exit 1; }
if grep -q ERROR "$OUT/schema.log"; then cat "$OUT/schema.log"; exit 1; fi
rm -f "$OUT/pgdata-template/postmaster.pid"
# Readable by whichever uid runs the target; each run copies it and chmods its copy 0700.
chmod -R a+rX "$OUT/pgdata-template"

# 3) Sanitized + SanCov hypopg, and the fuzz executable.
make -s clean PG_CONFIG="$PGC"
make -s -j"$MAYHEM_JOBS" PG_CONFIG="$PGC" \
  COPT="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS" all
rm -rf "$OUT/fuzz"
mkdir -p "$OUT/fuzz/bin" "$OUT/fuzz/lib"
cp hypopg.so "$OUT/fuzz/lib/hypopg.so"
# The same instrumented objects are also linked INTO the fuzz executables (one instrumented module,
# no runtime dlopen of instrumented code): the dlopen wrapper (-Wl,--wrap) in fuzz_hypopg.c hands
# PostgreSQL's dlopen("$libdir/hypopg.so") the main program, whose exported symbols are hypopg's.
mkdir -p "$OUT/fuzz/obj"
hypo_objs=()
for o in hypopg.o hypopg_index.o import/hypopg_import.o import/hypopg_import_index.o; do
  cp "$o" "$OUT/fuzz/obj/$(basename "$o")"
  hypo_objs+=("$OUT/fuzz/obj/$(basename "$o")")
done
# bloom (uninstrumented, from the PostgreSQL install) backs the schema's bloom access method.
cp "$OUT/pg/lib/bloom.so" "$OUT/fuzz/lib/bloom.so"
ln -s ../pg/share "$OUT/fuzz/share"
make -s clean PG_CONFIG="$PGC"

objs=()
for f in "$PGB"/src/backend/*/objfiles.txt "$PGB"/src/timezone/objfiles.txt; do
  for o in $(cat "$f"); do
    [ "$o" = src/backend/main/main.o ] && continue
    objs+=("$PGB/$o")
  done
done
objs+=("$PGB/src/common/libpgcommon_srv.a" "$PGB/src/port/libpgport_srv.a")

INC=(-I"$PG_HOME/include/server")
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
$CC $SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.c" -o "$OUT/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"
# Two targets from one harness source: fuzz_hypopg_create_index (the input is the text given to
# hypopg_create_index) and fuzz_hypopg_session (-DHARNESS_SESSION: an allow-listed script of hypopg
# operations, mayhem/fuzz_hypopg_session.inc). Each is linked as the libFuzzer executable
# ($LIB_FUZZING_ENGINE, libFuzzer's own main) and as a -standalone reproducer ($STANDALONE_FUZZ_MAIN,
# runs each file argument once). LLVMFuzzerInitialize brings the backend up in both.
# FUZZ_OUT_DIR is where the harness looks for pgdata-template when /proc/self/exe does not lead there.
for t in create_index session; do
  def=(-DFUZZ_OUT_DIR="\"$OUT\"" -DFUZZ_EXE_NAME="\"fuzz_hypopg_$t\"")
  [ "$t" = session ] && def+=(-DHARNESS_SESSION)
  $CC $SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS "${INC[@]}" "${def[@]}" \
    -c "$SRC/mayhem/fuzz_hypopg.c" -o "$OUT/fuzz_hypopg_$t.o"
  $CC $SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS "${INC[@]}" "${def[@]}" -DMAYHEM_STANDALONE -UFUZZ_EXE_NAME -DFUZZ_EXE_NAME="\"fuzz_hypopg_$t-standalone\"" \
    -c "$SRC/mayhem/fuzz_hypopg.c" -o "$OUT/fuzz_hypopg_${t}_standalone.o"
  $CXX $SANITIZER_FLAGS $LIB_FUZZING_ENGINE $DEBUG_FLAGS "$OUT/fuzz_hypopg_$t.o" "$OUT/lsan_off.o" \
    "${hypo_objs[@]}" "${objs[@]}" -Wl,--wrap=dlopen -Wl,--wrap=shmget -Wl,--wrap=shmat -Wl,--wrap=shmdt -Wl,--wrap=shmctl \
    -Wl,--export-dynamic -lm -lpthread -ldl \
    -o "$OUT/fuzz/bin/fuzz_hypopg_$t"
  $CXX $SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS "$OUT/fuzz_hypopg_${t}_standalone.o" \
    "$OUT/standalone_main.o" "$OUT/lsan_off.o" "${hypo_objs[@]}" "${objs[@]}" \
    -Wl,--wrap=dlopen -Wl,--wrap=shmget -Wl,--wrap=shmat -Wl,--wrap=shmdt -Wl,--wrap=shmctl \
    -Wl,--export-dynamic -lm -lpthread -ldl \
    -o "$OUT/fuzz/bin/fuzz_hypopg_$t-standalone"
done
ls -l "$OUT/fuzz/bin"

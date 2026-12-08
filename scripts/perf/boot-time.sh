#!/usr/bin/env bash
# Process start → /api/ready, against an already-running Postgres.
#
# Usage: scripts/perf/boot-time.sh <binary> <db-name> <label> [runs]
#
# Creates a fresh data dir per run (JWT key creation included) so runs do not
# share caches. Migrations still run every start because db.Open Exec's
# schema.sql unconditionally — that is the cost being measured. Pair with
# `go test ./db -bench BenchmarkBoot -cpu 1 -benchmem -count 5` for the phase
# split (ensureDatabase / schema / seeds / NewManager / server.New).
set -u
BIN=${1:?binary}; DB=${2:?db name}; LABEL=${3:-boot}; RUNS=${4:-5}
PORT=${PORT:-18787}
export ARTEX_PG_DSN="postgres://artex:testpass@127.0.0.1:55432/${DB}?sslmode=disable"
export ARTEX_SECRET_KEY="MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
export ARTEX_ALLOW_UNISOLATED=1

for i in $(seq 1 "$RUNS"); do
  DD=$(mktemp -d "/tmp/${LABEL}-data-XXXXXX")
  LOG="/tmp/${LABEL}-${i}.log"
  start=$(date +%s%N)
  "$BIN" -addr "127.0.0.1:${PORT}" -data "$DD" -proxy "" -exec-uid -1 -exec-gid -1 >"$LOG" 2>&1 &
  pid=$!
  ready_ms=""
  for _ in $(seq 1 6000); do
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 1 "http://127.0.0.1:${PORT}/api/ready" 2>/dev/null)
    if [ "$code" = "200" ]; then
      ready_ms=$(( ($(date +%s%N) - start) / 1000000 ))
      break
    fi
    kill -0 "$pid" 2>/dev/null || { echo "run $i: process exited early"; tail -5 "$LOG"; exit 1; }
    sleep 0.01
  done
  echo "run $i: ready_ms=$ready_ms log=$LOG"
  kill -TERM "$pid" 2>/dev/null
  wait "$pid" 2>/dev/null
  rm -rf "$DD"
done

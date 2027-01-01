#!/usr/bin/env bash
# Run on disposable data only. Set AUTHXLY_PG=1 for the local primary/standby.
set -euo pipefail
cd "$(dirname "$0")/.."
export GOWORK="$PWD/go.work"
args=(-run '^$' -bench '^BenchmarkStore$' -benchmem -benchtime="${OPS:-1000}x" -count="${COUNT:-3}" -cpu="${CPU:-1,4}" -ldflags=-s -p=1)
go version
# A failed Go sub-benchmark can coexist with a zero process exit status.
checked_bench() {
  "$@" | awk '{ print; fflush() } /--- FAIL:|^FAIL/ { failed=1 } END { exit failed }'
}
bench=
case "${1:-}" in
  --protocol) bench=BenchmarkProtocol; ops=200; cpu=1,4 ;;
  --contention) bench=BenchmarkContention; ops=10000; cpu=4,16,64 ;;
  --cleanup) bench=BenchmarkCleanup; ops=1; cpu=4 ;;
esac
if [[ -n "${bench:-}" ]]; then
  # BENCH_FILTER='sqlite/approve/B1$' selects a single contention scenario.
  timeout=10m
  if [[ "$bench" == BenchmarkContention ]]; then timeout=24h; fi
  args=(-run '^$' -bench "^${bench}$/${BENCH_FILTER:-.}" -benchmem -benchtime="${OPS:-$ops}x" -count="${COUNT:-3}" -cpu="${CPU:-$cpu}" -ldflags=-s -p=2 -timeout="${TIMEOUT:-$timeout}")
  checked_bench go test -mod=readonly "${args[@]}" ./scripts/testdata/{protocol,cleanup}_bench_test.go
  if [[ "${AUTHXLY_PG:-0}" == 1 ]]; then
    export GOROOT="$(go env GOROOT)"
    export PATH="$GOROOT/bin:$PATH"
    checked_bench bash contrib/fosite/run.sh --protocol "${args[@]}"
  fi
  exit
fi
checked_bench go test -mod=readonly "${args[@]}" ./storage/{memory,db,rdb}
if [[ "${AUTHXLY_PG:-0}" == 1 ]]; then
  export GOROOT="$(go env GOROOT)"
  export PATH="$GOROOT/bin:$PATH"
  checked_bench bash contrib/fosite/run.sh "${args[@]}"
fi

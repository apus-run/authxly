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
if [[ "${1:-}" == "--protocol" ]]; then
  args=(-run '^$' -bench '^BenchmarkProtocol$' -benchmem -benchtime="${OPS:-200}x" -count="${COUNT:-3}" -cpu="${CPU:-1,4}" -ldflags=-s -p=2)
  checked_bench go test -mod=readonly -timeout=10m "${args[@]}" ./scripts/testdata/protocol_bench_test.go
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

#!/usr/bin/env bash
# Run on disposable data only. Set AUTHXLY_PG=1 for the local primary/standby.
set -euo pipefail
cd "$(dirname "$0")/.."
export GOWORK="$PWD/go.work"
args=(-run '^$' -bench '^BenchmarkStore$' -benchmem -benchtime="${OPS:-1000}x" -count="${COUNT:-3}" -cpu="${CPU:-1,4}" -ldflags=-s -p=1)
go version
go test -mod=readonly "${args[@]}" ./storage/{memory,db,rdb}
if [[ "${AUTHXLY_PG:-0}" == 1 ]]; then
  export GOROOT="$(go env GOROOT)"
  export PATH="$GOROOT/bin:$PATH"
  bash contrib/fosite/run.sh "${args[@]}"
fi

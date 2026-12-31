#!/usr/bin/env bash
# Use disposable databases only. Opt in to each external store by name.
set -euo pipefail
cd "$(dirname "$0")/.."
export GOWORK="$PWD/go.work"
export SOAK_STORES="${SOAK_STORES:-memory,sqlite}"
seconds="${SOAK_SECONDS:-600}"
if [[ ! "$seconds" =~ ^[1-9][0-9]{0,5}$ ]]; then
  echo "SOAK_SECONDS must be 1..999999" >&2
  exit 2
fi
export SOAK_DURATION="${seconds}s"
args=(-mod=readonly -count=1 -v -parallel=6 -run '^TestSoak(FailureAccounting)?$' -timeout "$((seconds + 180))s")
if [[ "${RACE:-0}" == 1 ]]; then args+=(-race); fi
if [[ ",$SOAK_STORES," == *,postgres,* ]]; then
  export GOROOT="$(go env GOROOT)"
  export PATH="$GOROOT/bin:$PATH"
  exec bash contrib/fosite/run.sh --soak "${args[@]}"
fi
exec go test "${args[@]}" ./scripts/testdata/{protocol_bench,soak}_test.go

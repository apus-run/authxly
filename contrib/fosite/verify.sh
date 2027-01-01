#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export GOWORK=off
GOROOT="$(go env GOROOT)"
export GOROOT PATH="$GOROOT/bin:$PATH" GOTOOLCHAIN=local
go version
go mod verify
(cd ../../examples;go build -mod=readonly ./...;echo "external import PASS")
if grep -Eq '^[[:space:]]+github.com/apus-run/authxly v1\.[01]\.' go.mod; then
  python3 ../../scripts/preview.py
  export GOWORK="$(cd ../.. && pwd)/go.work"
fi
go test -mod=readonly ./...
go vet ./...
go vet -tags standalone ./...
echo 'vet PASS'
go list -buildvcs=false -deps -tags standalone . > /dev/null
if go list -buildvcs=false -deps -tags standalone . | grep -E '^github.com/apus-run/(gala|authnly|authzly)(/|$)';then exit 1;fi
echo 'standalone import graph PASS'
./run.sh
./run.sh -race
./run.sh -race -tags standalone

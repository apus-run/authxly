#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export GOTOOLCHAIN=local GOWORK=off
go version
go mod verify
(cd ../../examples;go build -mod=readonly ./...;echo "external import PASS")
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

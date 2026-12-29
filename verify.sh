#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GO_BIN="${GO_BIN:-go}"
ROOT_ONLY=0
export GOWORK=off

for arg in "$@"; do
  case "$arg" in
    --root-only) ROOT_ONLY=1 ;;
    -h|--help)
      echo "Usage: ./verify.sh [--root-only]"
      echo "  --root-only   Only verify root module (zero external deps, Go 1.25+)."
      echo "  AUTHXLY_PG=1  Include PostgreSQL-dependent tests in contrib/fosite."
      exit 0
      ;;
    *)
      echo "Unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

run_mod() {
  local dir="$1"
  echo "==> [$dir] go vet & go test ./..."
  (cd "$ROOT_DIR/$dir" && "$GO_BIN" vet -mod=readonly ./... && "$GO_BIN" test -mod=readonly -race -count=1 ./...)
}

echo "==> [root] checking zero external dependencies"
MOD_LIST="$(cd "$ROOT_DIR" && "$GO_BIN" list -m all)"
if [ "$MOD_LIST" != "github.com/apus-run/authxly" ]; then
  echo "FAIL: root module has unexpected external dependencies:" >&2
  echo "$MOD_LIST" >&2
  exit 1
fi
run_mod "."

if [ "$ROOT_ONLY" -eq 1 ]; then
  echo "OK: root-only verification passed."
  exit 0
fi

for dir in storage/db storage/rdb contrib/{authnly,authzly,oidcclient,zitadel} examples; do
  run_mod "$dir"
done

if [ "${AUTHXLY_PG:-0}" = "1" ]; then
  echo "==> [contrib/fosite] isolated PostgreSQL primary and replica"
  (
    cd "$ROOT_DIR/contrib/fosite"
    # run.sh uses the local toolchain, so select the module's Go version first.
    GOROOT="$("$GO_BIN" env GOROOT)"
    export GOROOT PATH="$GOROOT/bin:$PATH"
    go vet -mod=readonly ./...
    bash run.sh -race
  )
else
  # PostgreSQL fixtures call t.Skip outside the isolated cluster.
  run_mod "contrib/fosite"
fi

run_mod "internal/providercheck"

echo "OK: all module verifications passed."

#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GO_BIN="${GO_BIN:-go}"
ROOT_ONLY=0
WORKSPACE=off
export GOWORK=off

for arg in "$@"; do
  case "$arg" in
    --root-only) ROOT_ONLY=1 ;;
    --workspace) WORKSPACE="$ROOT_DIR/go.work" ;;
    -h|--help)
      echo "Usage: ./verify.sh [--root-only] [--workspace]"
      echo "  --root-only   Only verify root module (zero external deps, Go 1.25+)."
      echo "  --workspace   Link the repository modules through the local go.work after checking core."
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
deps="$(cd "$ROOT_DIR" && "$GO_BIN" list -deps ./model ./store ./internal/ledger ./internal/interaction)"
if grep -qx 'net/http' <<<"$deps"; then
  echo "FAIL: protocol core depends on net/http" >&2
  exit 1
fi
run_mod "."

if [ "$ROOT_ONLY" -eq 1 ]; then
  echo "OK: root-only verification passed."
  exit 0
fi

export GOWORK="$WORKSPACE"
for dir in storage/db storage/rdb contrib/{authnly,authzly,oidcclient,zitadel} examples; do
  run_mod "$dir"
done

# The adapter uses the new protocol.Host fields before the coordinated
# release pins are available. Keep the independent check outside go.work.
if [ "${AUTHXLY_PG:-0}" = "1" ]; then
  echo "==> [contrib/fosite] isolated PostgreSQL primary and replica"
  (
    cd "$ROOT_DIR/contrib/fosite"
    if grep -Eq '^[[:space:]]+github.com/apus-run/authxly v1\.[01]\.' go.mod; then
      export GOWORK="$ROOT_DIR/go.work"
    fi
    # run.sh uses the local toolchain, so select the module's Go version first.
    GOROOT="$("$GO_BIN" env GOROOT)"
    export GOROOT PATH="$GOROOT/bin:$PATH"
    go vet -mod=readonly ./...
    bash run.sh -race
  )
elif [ "$WORKSPACE" = off ] && grep -Eq '^[[:space:]]+github.com/apus-run/authxly v1\.[01]\.' "$ROOT_DIR/contrib/fosite/go.mod"; then
  echo "==> [contrib/fosite] independent candidate modules"
  python3 "$ROOT_DIR/scripts/preview.py"
else
  # PostgreSQL fixtures call t.Skip outside the isolated cluster.
  run_mod "contrib/fosite"
fi

run_mod "internal/providercheck"

if [ "$WORKSPACE" != off ]; then
  (
    cd "$ROOT_DIR"
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    cp scripts/testdata/logout_test.go "$tmp/"
    for engine in fosite zitadel; do
      echo "==> [$engine] consumer logout"
      cp "scripts/testdata/$engine/provider_test.go" "$tmp/"
      "$GO_BIN" test -mod=readonly -race -count=1 "$tmp/"*.go
    done
  )
fi

echo "OK: all module verifications passed."

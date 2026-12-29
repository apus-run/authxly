#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GO_BIN="${GO_BIN:-go}"
ROOT_ONLY=0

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
  shift
  echo "==> [$dir] go vet & go test $*"
  (cd "$ROOT_DIR/$dir" && GOWORK=off "$GO_BIN" vet ./... && GOWORK=off "$GO_BIN" test -race -count=1 "$@")
}

echo "==> [root] checking zero external dependencies"
MOD_LIST="$(cd "$ROOT_DIR" && GOWORK=off "$GO_BIN" list -m all)"
if [ "$MOD_LIST" != "github.com/apus-run/authxly" ]; then
  echo "FAIL: root module has unexpected external dependencies:" >&2
  echo "$MOD_LIST" >&2
  exit 1
fi
run_mod "." "./..."

if [ "$ROOT_ONLY" -eq 1 ]; then
  echo "OK: root-only verification passed."
  exit 0
fi

run_mod "storage/db" "./..."
run_mod "storage/rdb" "./..."
run_mod "contrib/authnly" "./..."
run_mod "contrib/authzly" "./..."
run_mod "contrib/oidcclient" "./..."
run_mod "contrib/zitadel" "./..."
run_mod "examples" "./..."

if [ "${AUTHXLY_PG:-0}" = "1" ]; then
  run_mod "contrib/fosite" "./..."
else
  echo "==> [contrib/fosite] skipping PG-only tests (set AUTHXLY_PG=1 to run)"
  run_mod "contrib/fosite" -run 'TestClientBoundary|TestIssuerBoundary|TestHost|TestPolicyChange|TestRotation|TestGala|TestMemoryFlow|TestApprovalContract' "./..."
fi

run_mod "internal/providercheck" "./..."

echo "OK: all v0.1.0 release candidate module verifications passed."

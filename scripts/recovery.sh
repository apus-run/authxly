#!/usr/bin/env bash
# Optional destructive fault injections use only the instances created below.
set -euo pipefail
cd "$(dirname "$0")/.."
export GOWORK="$PWD/go.work"
export GOROOT="$(go env GOROOT)"
export PATH="$GOROOT/bin:$PATH"
go test -mod=readonly -count=1 -v -run '^(TestOutboxRestart|TestDeadLetterRestart|TestLostCommitReply)$' ./storage/db ./storage/rdb
if [[ "${AUTHXLY_PG:-0}" == 1 ]]; then
  bash contrib/fosite/run.sh --recovery
fi
if [[ "${AUTHXLY_REDIS_RESTART:-0}" == 1 ]]; then
  tmp="$(mktemp -d)"
  instance=""
  finish() {
    if [[ -n "$instance" ]]; then
      docker stop -t 3 "$instance" >/dev/null || :
      docker rm -v "$instance" >/dev/null
    fi
    if [[ -f "$tmp/probe" ]]; then unlink "$tmp/probe"; fi
    rmdir "$tmp"
  }
  trap finish EXIT
  go test -c -mod=readonly -o "$tmp/probe" ./scripts/testdata/recovery_test.go
  instance="$(docker create -p 127.0.0.1::6379 redis:8-alpine redis-server --save '' --appendonly yes --appendfsync always)"
  export AX_TEST=temporary AX_RECOVERY_STORE=redis
  start_redis() {
    docker start "$instance" >/dev/null
    for _ in {1..60}; do
      if [[ "$(docker exec "$instance" redis-cli ping 2>/dev/null)" == PONG ]]; then
        AX_RECOVERY_ADDR="$(docker port "$instance" 6379/tcp)"
        export AX_RECOVERY_ADDR
        return 0
      fi
      sleep .2
    done
    echo "Test Redis did not become ready" >&2
    return 1
  }
  start_redis
  rc=0
  AX_RECOVERY_PHASE=seed "$tmp/probe" -test.timeout=45s -test.v || rc=$?
  if [[ "$rc" != 42 ]]; then
    echo "expected child exit 42, got $rc" >&2
    exit 1
  fi
  docker kill --signal KILL "$instance" >/dev/null
  start_redis
  AX_RECOVERY_PHASE=recover "$tmp/probe" -test.timeout=45s -test.v
fi

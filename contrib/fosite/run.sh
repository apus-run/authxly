#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077
export GOTOOLCHAIN=local GOWORK="${GOWORK:-off}"
go version
# Keep the database under the caller's chosen temporary directory on macOS too.
tmp=$(mktemp -d "${TMPDIR:-/tmp}/authxly-pg.XXXXXXXX")
finish(){
  pg_ctl -D "$tmp/replica" -m immediate stop >/dev/null 2>&1 || :
  pg_ctl -D "$tmp/data" -m fast stop >/dev/null 2>&1 || :
  rm -rf "$tmp"
}
trap finish EXIT
unset PGSERVICE PGSERVICEFILE PGHOSTADDR PGOPTIONS PGSSLMODE
export AX_TEST=temporary PGHOST=127.0.0.1 PGPORT=55439 PGUSER=$(id -un) PGDATABASE=postgres
export PGPASSWORD="$(openssl rand -hex 24)"
echo "$PGPASSWORD" >"$tmp/pw"
initdb -D "$tmp/data" --no-locale -E UTF8 -A scram-sha-256 --pwfile="$tmp/pw" >/dev/null
pg_ctl -D "$tmp/data" -l "$tmp/pg.log" -o "-p 55439 -c listen_addresses=127.0.0.1 -c unix_socket_directories='' -c synchronous_commit=remote_apply" start
psql -XAtc 'select version()'
pg_basebackup -D "$tmp/replica" -X stream -c fast
touch "$tmp/replica/standby.signal"
echo "primary_conninfo = 'host=127.0.0.1 port=55439 user=$PGUSER password=$PGPASSWORD application_name=axrep'" >> "$tmp/replica/postgresql.auto.conf"
pg_ctl -D "$tmp/replica" -l "$tmp/repl.log" -o "-p 55440 -c listen_addresses=127.0.0.1 -c unix_socket_directories=''" start
psql -XAt -v ON_ERROR_STOP=1 -c "alter system set synchronous_standby_names='axrep'" -c 'select pg_reload_conf()'
for i in {1..60}; do
  syncstate=$(psql -XAtc "select state||':'||sync_state from pg_stat_replication where application_name='axrep'")
  [[ "$syncstate" == streaming:sync ]] && break
  sleep .2
done
[[ "$syncstate" == streaming:sync ]]
echo "standby $syncstate"
psql -XAtc 'show synchronous_commit'
psql -XAt -p 55440 -c 'select pg_is_in_recovery()'
if [[ "${1:-}" == "--recovery" ]]; then
  export AX_RECOVERY_STORE=postgres
  go test -c -mod=readonly -o "$tmp/probe" ../../scripts/testdata/recovery_test.go
  rc=0
  AX_RECOVERY_PHASE=seed "$tmp/probe" -test.timeout=45s -test.v || rc=$?
  if [[ "$rc" != 42 ]]; then
    echo "expected child exit 42, got $rc" >&2
    exit 1
  fi
  [[ "$(psql -XAt -p 55440 -c 'select pg_is_in_recovery()')" == t ]]
  pg_ctl -D "$tmp/data" -m immediate -w stop
  pg_ctl -D "$tmp/replica" -w promote
  [[ "$(psql -XAt -p 55440 -c 'select pg_is_in_recovery()')" == f ]]
  PGPORT=55440 AX_RECOVERY_PHASE=recover "$tmp/probe" -test.timeout=45s -test.v
  exit
fi
if [[ "${1:-}" == "--soak" ]]; then
  shift
  go test "$@" ../../scripts/testdata/{protocol_bench,soak}_test.go
  exit
fi
if [[ "${1:-}" == "--protocol" ]]; then
  shift
  go test -mod=readonly -timeout=10m "$@" ../../scripts/testdata/protocol_bench_test.go
  exit
fi
go test -mod=readonly -timeout=120s -count=1 -v "$@" ./...
if [[ "$*" == "-race" && -d ../../internal/providercheck ]]; then
  (cd ../../internal/providercheck; go test -mod=readonly -count=1 -race -v -run '^TestShared$/^postgres$' ./...)
fi

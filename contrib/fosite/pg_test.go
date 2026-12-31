package fosite

import (
	"context"
	"crypto/rand"
	"database/sql"
	"os"
	"testing"

	galadb "github.com/apus-run/gala/components/db"
	_ "github.com/lib/pq"
	gormpg "gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/internal/storebench"
	dbstore "github.com/apus-run/authxly/storage/db"
	"github.com/apus-run/authxly/storage/kv"
	"github.com/apus-run/authxly/storetest"
)

func dbopen() *sql.DB {
	if os.Getenv("PGHOST") != "127.0.0.1" || os.Getenv("AX_TEST") != "temporary" {
		panic("use pgtest")
	}
	db, err := sql.Open("postgres", "sslmode=disable")
	must(err)
	return db
}
func pgStore(db *sql.DB) *dbstore.Store {
	// The exchange subprocess reserves stdout for its JSON result.
	p, e := galadb.NewDB(gormpg.New(gormpg.Config{Conn: db}), &gorm.Config{Logger: logger.Discard})
	must(e)
	s, err := dbstore.New(p)
	must(err)
	return s
}
func setup(t testing.TB) *sql.DB {
	if os.Getenv("AX_TEST") != "temporary" {
		t.Skip("run ./run.sh for isolated PostgreSQL tests")
	}
	db := dbopen()
	t.Cleanup(func() { db.Close() })
	must(pgStore(db).Migrate(t.Context()))
	_, e := db.Exec(`
create or replace view ax_grant as
 select j->>'ID' k,j->>'SessionRef' ref,
        (j->>'ActivatedAt')::timestamptz > '0001-01-01 00:00:00+00' used,
        (j->>'RevokedAt')::timestamptz > '0001-01-01 00:00:00+00' revoked
 from (select convert_from(v,'UTF8')::jsonb j from authxly_kv where k like 'grant/%') a;
create or replace view ax_token as
 select j->>'Digest' hash,j->>'GrantID' k,(j->>'ExpiresAt')::timestamptz expires
 from (select convert_from(v,'UTF8')::jsonb j from authxly_kv where k like 'token/%') a where j->>'Kind'='2';
create or replace view ax_event as
 select coalesce(t.k,evt->>'Reference') k,
        case evt->>'Kind' when 'grant.approved' then 'approved' when 'code.exchanged' then 'issued' when 'code.reused' then 'reuse' end kind
 from (select convert_from(v,'UTF8')::jsonb->'Event' evt from authxly_kv_jobs where q='events' and ns='') a
 left join ax_token t on evt->>'Kind'='code.exchanged' and t.hash=evt->>'Reference'
 where evt->>'Kind' in ('grant.approved','code.exchanged','code.reused');
create or replace view ax_fence as select substr(k,3) ref,true blocked from authxly_kv where k like 'f/%';
create or replace function ax_fault() returns trigger language plpgsql as $$
begin
 if current_setting('ax.fail',true)=TG_ARGV[0] then raise exception 'fixture'; end if;
 return new;
end $$;
create or replace trigger inject_code after update on authxly_kv for each row when(new.k like 'token/%' and convert_from(new.v,'UTF8')::jsonb->>'Kind'='1') execute function ax_fault('code');
create or replace trigger inject_token after insert on authxly_kv for each row when(new.k like 'token/%' and convert_from(new.v,'UTF8')::jsonb->>'Kind'='2') execute function ax_fault('token');
create or replace trigger inject_event after insert on authxly_kv_jobs for each row when(new.q='events') execute function ax_fault('event');
drop trigger if exists inject_commit on authxly_kv;
create constraint trigger inject_commit after insert on authxly_kv deferrable initially deferred for each row execute function ax_fault('commit');
`)
	must(e)
	return db
}
func save(db *sql.DB, k, ref string, b []byte, id string) bool {
	ok, e := ledger.Ledger{Store: pgStore(db)}.Approve(context.Background(), k, ref, b, id)
	must(e)
	return ok
}
func stop(db *sql.DB, ref string) {
	must(ledger.Ledger{Store: pgStore(db)}.RevokeSession(context.Background(), ref))
}
func active(db *sql.DB, token string) bool {
	var b bool
	must(db.QueryRow("select exists(select 1 from ax_token join ax_grant using(k) left join ax_fence using(ref) where hash=$1 and not revoked and blocked is null and ax_token.expires>clock_timestamp())", digest(token)).Scan(&b))
	return b
}

// Only called after successful Fosite validation against an immutable snapshot.
func verifyReplica(t *testing.T, primary *sql.DB, token string, expected bool) {
	t.Helper()
	db, e := sql.Open("postgres", "port=55440 sslmode=disable")
	must(e)
	defer db.Close()
	var recovery bool
	must(db.QueryRow("select pg_is_in_recovery()").Scan(&recovery))
	if !recovery {
		t.Fatal("not standby")
	}
	var mode string
	must(primary.QueryRow("show synchronous_commit").Scan(&mode))
	if mode != "remote_apply" {
		t.Fatal(mode)
	}
	if active(db, token) != expected {
		t.Fatal("standby disagrees")
	}
	for _, q := range []string{"select k,used,revoked from ax_grant", "select k,kind from ax_event", "select k,hash from ax_token", "select ref,blocked from ax_fence"} {
		query := "select coalesce(jsonb_agg(to_jsonb(x) order by to_jsonb(x))::text,'[]') from (" + q + ") x"
		var a, b string
		must(primary.QueryRow(query).Scan(&a))
		must(db.QueryRow(query).Scan(&b))
		if a != b {
			t.Fatal("standby result mismatch")
		}
	}
}
func TestPostgresStore(t *testing.T) {
	s := pgStore(setup(t))
	storetest.Run(t, func() ax.Store { return kv.Namespace(s, rand.Text()) })
}

func BenchmarkStore(b *testing.B) {
	s := pgStore(setup(b))
	storebench.Run(b, s)
}

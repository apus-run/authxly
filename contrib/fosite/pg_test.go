package fosite

import (
	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/internal/storebench"
	"github.com/apus-run/authxly/storetest"

	"context"
	"database/sql"
	dbstore "github.com/apus-run/authxly/storage/db"
	galadb "github.com/apus-run/gala/components/db"
	gormpg "gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	_ "github.com/lib/pq"
	"os"
	"testing"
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
	return dbstore.New(p)
}
func setup(t testing.TB) *sql.DB {
	if os.Getenv("AX_TEST") != "temporary" {
		t.Skip("run ./run.sh for isolated PostgreSQL tests")
	}
	db := dbopen()
	t.Cleanup(func() { db.Close() })
	must(pgStore(db).Migrate(t.Context()))
	_, e := db.Exec(`
create or replace view ax_grant as select substr(k,3) k,j->>'Ref' ref,(j->>'Used')::boolean used,(j->>'Revoked')::boolean revoked from (select k,convert_from(v,'UTF8')::jsonb j from authxly_kv where k like 'g/%') a;
create or replace view ax_token as select substr(k,3) hash,convert_from(v,'UTF8')::jsonb->>'Code' k,(convert_from(v,'UTF8')::jsonb->>'Expires')::timestamptz expires from authxly_kv where k like 't/%';
create or replace view ax_event as select split_part(k,'/',2) k,split_part(k,'/',3) kind from authxly_kv where k like 'e/%';
create or replace view ax_fence as select substr(k,3) ref,true blocked from authxly_kv where k like 'f/%';
create or replace function ax_fault() returns trigger language plpgsql as $$
begin
 if current_setting('ax.fail',true)=TG_ARGV[0] then raise exception 'fixture'; end if;
 return new;
end $$;
create or replace trigger inject_code after update on authxly_kv for each row when(new.k like 'g/%') execute function ax_fault('code');
create or replace trigger inject_token after insert on authxly_kv for each row when(new.k like 't/%') execute function ax_fault('token');
create or replace trigger inject_event after insert on authxly_kv for each row when(new.k like 'e/%') execute function ax_fault('event');
drop trigger if exists inject_commit on authxly_kv;
create constraint trigger inject_commit after insert on authxly_kv deferrable initially deferred for each row execute function ax_fault('commit');
`)
	must(e)
	return db
}
func save(db *sql.DB, k, ref string, b []byte, id string) bool {
	ok, e := ax.Ledger{Store: pgStore(db)}.Approve(context.Background(), k, ref, b, id)
	must(e)
	return ok
}
func stop(db *sql.DB, ref string) {
	must(ax.Ledger{Store: pgStore(db)}.RevokeSession(context.Background(), ref))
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
	storetest.Run(t, pgStore(setup(t)))
}

func BenchmarkStore(b *testing.B) {
	s := pgStore(setup(b))
	storebench.Run(b, s)
}

package rdb

import (
	"context"
	"errors"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/kv"
	port "github.com/apus-run/authxly/store"
)

func TestQueueRevisions(t *testing.T) {
	s, _ := openMiniRedisStore(t)
	checkQueueRevisions(t, s)
}

func checkQueueRevisions(t *testing.T, s *Store) {
	c := t.Context()
	now := time.Now()
	key := s.space("") + "q:1:q"
	var rev, claim string
	apply := func(change bool, fn func(ax.Tx) error) {
		t.Helper()
		if err := s.Update(c, fn); err != nil {
			t.Fatal(err)
		}
		fields, err := s.provider.DB(c).HGetAll(c, key).Result()
		if err != nil {
			t.Fatal(err)
		}
		next, other := fields["rev"], fields["claimRev"]
		if next == "" || next == rev || change && other != next || !change && other != claim {
			t.Fatalf("change=%t versions (%q,%q) -> (%q,%q)", change, rev, claim, next, other)
		}
		rev, claim = next, other
	}
	push := func(tx ax.Tx) error { return tx.Enqueue(c, "q", time.Time{}, []byte("work")) }
	var j port.Job
	take := func(tx ax.Tx) error {
		jobs, err := tx.Claim(c, port.Claim{Queue: "q", Now: now, Limit: 1, Lease: time.Minute})
		if err != nil {
			return err
		}
		if len(jobs) != 1 {
			return errors.New("missing job")
		}
		j = jobs[0]
		return nil
	}
	apply(false, push)
	apply(true, take)
	apply(false, push)
	apply(true, func(tx ax.Tx) error { return tx.Release(c, j, now) })
	apply(true, take)
	apply(true, func(tx ax.Tx) error {
		if err := tx.Ack(c, j, now); err != nil {
			return err
		}
		return push(tx)
	})
	apply(true, take)
	apply(true, func(tx ax.Tx) error { return tx.Ack(c, j, now) })
	checkAppendIsolation(t, s)
	t.Run("batchCleanup", func(t *testing.T) { checkBatchCleanup(t, s) })
}

// A filtered full page can change on append. A plain full page cannot.
func TestAppendInvalidatesOnlyReadyPage(t *testing.T) {
	for _, deferred := range []bool{false, true} {
		s, _ := openMiniRedisStore(t)
		c := t.Context()
		now := time.Now()
		push := func(item string, at time.Time) error {
			return s.Update(c, func(tx ax.Tx) error { return tx.Enqueue(c, "q", at, []byte(item)) })
		}
		concurrentPush := func(item string, at time.Time) error {
			done := make(chan error, 1)
			go func() { done <- push(item, at) }()
			return <-done
		}
		if err := push("A", now); err != nil {
			t.Fatal(err)
		}
		attempts := 0
		err := s.Update(c, func(tx ax.Tx) error {
			attempts++
			var jobs []port.Job
			var err error
			if deferred {
				jobs, err = tx.Claim(c, port.Claim{Queue: "q", Now: now, Lease: time.Minute, Limit: 1})
			} else {
				jobs, err = tx.Jobs(c, port.QueueQuery{Queue: "q", Limit: 1})
			}
			if err != nil {
				return err
			}
			if len(jobs) != 1 {
				return errors.New("missing job")
			}
			if attempts == 1 {
				if err := concurrentPush("B", now.Add(-time.Second)); err != nil {
					return err
				}
			}
			return tx.StateTx().Set(c, "picked", jobs[0].Item)
		})
		wantAttempts := 1
		if deferred {
			wantAttempts = 2
		}
		if err != nil || attempts != wantAttempts {
			t.Fatal(err, attempts)
		}
		err = s.View(c, func(r ax.Reader) error {
			picked, err := r.State().Get(c, "picked")
			if err != nil {
				return err
			}
			want := "A"
			if deferred {
				want = "B"
			}
			if string(picked) != want {
				t.Fatalf("picked %s want %s", picked, want)
			}
			if _, err := r.Jobs(c, port.QueueQuery{Queue: "q", Limit: 1}); err != nil {
				return err
			}
			if err := concurrentPush("C", time.Time{}); err != nil {
				return err
			}
			n, err := r.QueueSize(c, "q")
			if err != nil {
				return err
			}
			if n != 3 {
				return errors.New("weak to strong missed append")
			}
			if _, err := r.Jobs(c, port.QueueQuery{Queue: "q", Limit: 1}); err != nil {
				return err
			}
			if err := concurrentPush("D", time.Time{}); err != nil {
				return err
			}
			_, err = r.QueueSize(c, "q")
			return err
		})
		if !errors.Is(err, ax.ErrConflict) {
			t.Fatal("mixed view", err)
		}
	}
}

// Interleave independent publications between the snapshot and the CAS.
// A retry here would also replay the enclosing business operation.
func checkAppendIsolation(t *testing.T, s *Store) {
	c := t.Context()
	d := driver{s}
	for _, kind := range []string{"ack", "index", "page", "miss", "short", "empty", "staged", "staged-hit", "count", "lease", "release", "remove"} {
		t.Run(kind, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			q := "queue-" + kind
			if kind == "index" {
				q = "index/client/v1/" + strings.Repeat("c", 64)
			}
			push := func(id string) {
				must(d.Update(c, "", func(tx kv.Tx) error { return tx.Push(c, port.Job{Queue: q, ID: id, Item: []byte(id)}) }))
			}
			if kind != "empty" {
				push("first")
			}
			filter := kv.Filter{QueueQuery: port.QueueQuery{Queue: q, Limit: 1}}
			if kind == "ack" || kind == "release" {
				must(d.Update(c, "", func(tx kv.Tx) error {
					if _, err := tx.Select(c, filter); err != nil {
						return err
					}
					return tx.Lease(c, q, "first", "owner", time.Now().Add(time.Hour))
				}))
			}
			tx := d.begin(c, "")
			switch kind {
			case "ack", "index":
				filter.ID = "first"
			case "miss":
				filter.ID = "absent"
			case "short":
				filter.Limit = 2
			case "count":
				_, err := tx.Count(c, q)
				must(err)
			case "staged-hit":
				filter.ID = "first"
				if _, err := tx.Select(c, filter); err != nil {
					t.Fatal(err)
				}
				must(tx.Lease(c, q, "first", "mine", time.Now().Add(time.Minute)))
			case "staged":
				must(tx.Push(c, port.Job{Queue: q, ID: "own", Item: []byte("own")}))
				filter.After = 1
			}
			rows, err := tx.Select(c, filter)
			must(err)
			if kind == "staged-hit" && (len(rows) != 1 || rows[0].Lease != "mine") {
				t.Fatal(rows)
			}
			if kind == "staged" && (len(rows) != 1 || rows[0].ID != "own" || rows[0].Position != 2) {
				t.Fatal(rows)
			}
			if kind == "ack" || kind == "index" {
				if len(rows) != 1 || rows[0].ID != "first" {
					t.Fatal(rows)
				}
				must(tx.Remove(c, q, "first"))
			}
			must(tx.Set(c, "result-"+kind, []byte("ok")))
			switch kind {
			case "lease", "release", "remove":
				must(d.Update(c, "", func(other kv.Tx) error {
					if _, err := other.Select(c, filter); err != nil {
						return err
					}
					if kind == "remove" {
						return other.Remove(c, q, "first")
					}
					if kind == "release" {
						return other.Lease(c, q, "first", "", time.Time{})
					}
					return other.Lease(c, q, "first", "new", time.Now().Add(time.Minute))
				}))
			default:
				for i := range 12 {
					push(strconv.Itoa(i))
				}
			}
			retry, err := tx.commit()
			must(err)
			weak := kind == "page" || kind == "ack" || kind == "index"
			if retry == weak {
				t.Fatalf("retry=%v, append insensitive=%v", retry, weak)
			}
			if kind == "ack" || kind == "index" {
				must(d.View(c, "", func(r kv.Reader) error {
					n, err := r.Count(c, q)
					if err == nil && n != 12 {
						return errors.New("append or removal lost")
					}
					return err
				}))
			}
		})
	}
}

// Publish independent grants after all candidate deletions have been
// staged, before Redis validates the batch. Count actual transaction tries.
type interleavedCleanup struct {
	kv.Backend
	appendGrants func()
	attempts     int
}

func (s *interleavedCleanup) Update(c context.Context, ns string, fn func(kv.Tx) error) error {
	return s.Backend.Update(c, ns, func(tx kv.Tx) error {
		s.attempts++
		if err := fn(tx); err != nil {
			return err
		}
		if s.attempts == 1 {
			s.appendGrants()
		}
		return nil
	})
}

func checkBatchCleanup(t *testing.T, s *Store) {
	// Standalone builds still exercise the adapter with the published
	// list-only core. It must retry when a writer changes the list head.
	wantAttempts := 1
	if build, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range build.Deps {
			if dep.Path == "github.com/apus-run/authxly" && dep.Replace == nil && strings.HasPrefix(dep.Version, "v1.0.") {
				wantAttempts = 2
			}
		}
	}
	c := t.Context()
	now := time.Now().UTC()
	add := func(id string, expiry time.Time) {
		g := ax.Grant{ID: ax.GrantID(id), ClientID: "batch", Subject: ax.SubjectID(id), SessionRef: ax.SessionRef(id), Issuer: "https://op.example", Audience: "api", Scopes: []string{"read"}, GrantType: ax.GrantTypeDeviceCode, CreatedAt: now.Add(-time.Hour), ActivatedAt: now.Add(-time.Hour), ExpiresAt: expiry}
		if err := s.Update(c, func(tx ax.Tx) error { return tx.CreateGrant(c, g) }); err != nil {
			t.Fatal(err)
		}
	}
	add("old1", now)
	add("old2", now)
	b := &interleavedCleanup{Backend: driver{s}, appendGrants: func() {
		for i := range 12 {
			add("fresh"+strconv.Itoa(i), now.Add(time.Hour))
		}
	}}
	cleaner, err := kv.New(b)
	if err != nil {
		t.Fatal(err)
	}
	n, err := cleaner.DeleteExpired(c, now, 20)
	if err != nil || n != 2 || b.attempts != wantAttempts {
		t.Fatalf("removed=%d attempts=%d err=%v", n, b.attempts, err)
	}
	if err := s.View(c, func(r ax.Reader) error {
		page, err := r.Grants(c, ax.GrantQuery{ClientID: "batch"})
		if err == nil && (len(page.Grants) != 12 || page.Next != "") {
			t.Fatal(page)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

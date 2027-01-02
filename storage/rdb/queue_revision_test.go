package rdb

import (
	"errors"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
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
}

// Even full pages use rev until every writer maintains claimRev. Force
// an append between observation and either the next read or publication.
func TestAppendStillInvalidatesQueueRead(t *testing.T) {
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
		if err != nil || attempts != 2 {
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
			_, err = r.QueueSize(c, "q")
			return err
		})
		if !errors.Is(err, ax.ErrConflict) {
			t.Fatal("mixed view", err)
		}
	}
}

package storetest

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	port "github.com/apus-run/authxly/store"
)

func queue(t *testing.T, s ax.Store) {
	c := t.Context()
	now := time.Unix(1800000000, 0)
	run := func(fn func(ax.Tx) error) {
		t.Helper()
		if err := s.Update(c, fn); err != nil {
			t.Fatal(err)
		}
	}
	seed := func(tx ax.Tx) error {
		for _, v := range []string{"one", "two", "three"} {
			data := []byte(v)
			if err := tx.Enqueue(c, "q", time.Time{}, data); err != nil {
				return err
			}
			data[0] = 'X'
		}
		n, err := tx.QueueSize(c, "q")
		if err == nil && n != 3 {
			return errors.New("queue read own writes")
		}
		return err
	}
	if err := s.Update(c, func(tx ax.Tx) error {
		if err := seed(tx); err != nil {
			return err
		}
		return ax.ErrDenied
	}); !errors.Is(err, ax.ErrDenied) {
		t.Fatal(err)
	}
	run(seed)
	claim := func(ordered bool, limit int) []port.Job {
		var jobs []port.Job
		run(func(tx ax.Tx) error {
			var err error
			jobs, err = tx.Claim(c, port.Claim{Queue: "q", Now: now, Limit: limit, Lease: time.Minute, Ordered: ordered})
			return err
		})
		return jobs
	}
	first := claim(true, 1)
	if len(first) != 1 || string(first[0].Item) != "one" || first[0].Lease == "" {
		t.Fatal(first)
	}
	first[0].Item[0] = 'X'
	if len(claim(true, 1)) != 0 {
		t.Fatal("ordered delivery overtook leased head")
	}
	rest := claim(false, 2)
	if len(rest) != 2 || string(rest[0].Item) != "two" || string(rest[1].Item) != "three" {
		t.Fatal(rest)
	}
	if err := s.View(c, func(r ax.Reader) error {
		page, err := r.Jobs(c, port.QueueQuery{Queue: "q", After: first[0].Position, Limit: 1})
		if err == nil && (len(page) != 1 || page[0].Lease != "" || page[0].ID != rest[0].ID) {
			return errors.New("queue cursor or lease disclosure")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	run(func(tx ax.Tx) error {
		for _, j := range rest {
			if err := tx.Ack(c, j, now); err != nil {
				return err
			}
		}
		return nil
	})
	now = now.Add(time.Minute)
	if err := s.Update(c, func(tx ax.Tx) error { return tx.Ack(c, first[0], now) }); !errors.Is(err, ax.ErrConflict) {
		t.Fatal("expired lease", err)
	}
	next := claim(true, 1)
	if len(next) != 1 || next[0].ID != first[0].ID || next[0].Lease == first[0].Lease || string(next[0].Item) != "one" {
		t.Fatal(next)
	}
	if err := s.Update(c, func(tx ax.Tx) error { return tx.Ack(c, first[0], now) }); !errors.Is(err, ax.ErrConflict) {
		t.Fatal("replaced lease", err)
	}
	run(func(tx ax.Tx) error { return tx.Release(c, next[0], now) })
	last := claim(true, 1)
	if len(last) != 1 || last[0].ID != first[0].ID {
		t.Fatal(last)
	}
	run(func(tx ax.Tx) error {
		if err := tx.Ack(c, last[0], now); err != nil {
			return err
		}
		return tx.Enqueue(c, "q", now.Add(time.Second), last[0].Item)
	})
	if len(claim(false, 1)) != 0 {
		t.Fatal("early delivery")
	}
	now = now.Add(time.Second)
	if len(claim(false, 1)) != 1 {
		t.Fatal("missed deadline")
	}
}

func concurrentClaims(t *testing.T, s ax.Store) {
	c, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := s.Update(c, func(tx ax.Tx) error {
		for range 8 {
			if err := tx.Enqueue(c, "batch", time.Time{}, []byte("work")); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	seen := sync.Map{}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for {
				var jobs []port.Job
				if err := s.Update(c, func(tx ax.Tx) error {
					var err error
					jobs, err = tx.Claim(c, port.Claim{Queue: "batch", Now: time.Now(), Limit: 2, Lease: time.Minute})
					return err
				}); err != nil {
					t.Error(err)
					return
				}
				if len(jobs) == 0 {
					return
				}
				for _, j := range jobs {
					if _, dup := seen.LoadOrStore(j.ID, true); dup {
						t.Error("duplicate claim")
					}
				}
			}
		})
	}
	wg.Wait()
	n := 0
	seen.Range(func(_, _ any) bool { n++; return true })
	if n != 8 {
		t.Fatalf("claimed %d jobs", n)
	}
}

func queueOverlay(t *testing.T, s ax.Store) {
	c := t.Context()
	now := time.Unix(1800000000, 0)
	claim := port.Claim{Queue: "overlay", Limit: 1, Now: now, Lease: time.Minute}
	var head port.Job
	if err := s.Update(c, func(tx ax.Tx) error {
		if err := tx.StateTx().Expire(c, "missing", now); err != nil {
			return err
		}
		if _, err := tx.State().Get(c, "missing"); !errors.Is(err, ax.ErrNotFound) {
			return errors.New("expire created a phantom row")
		}
		if err := tx.Enqueue(c, claim.Queue, time.Time{}, []byte("one")); err != nil {
			return err
		}
		jobs, err := tx.Claim(c, claim)
		if err != nil {
			return err
		}
		if len(jobs) != 1 {
			return errors.New("staged job not visible")
		}
		head = jobs[0]
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var cursor uint64
	if err := s.Update(c, func(tx ax.Tx) error {
		if err := tx.Release(c, head, now); err != nil {
			return err
		}
		jobs, err := tx.Claim(c, claim)
		if err != nil {
			return err
		}
		if len(jobs) != 1 || jobs[0].ID != head.ID {
			return errors.New("release invisible inside transaction")
		}
		if err := tx.Ack(c, jobs[0], now); err != nil {
			return err
		}
		for _, name := range []string{"second", "third"} {
			if err := tx.Enqueue(c, claim.Queue, time.Time{}, []byte(name)); err != nil {
				return err
			}
		}
		jobs, err = tx.Claim(c, claim)
		if err != nil {
			return err
		}
		if len(jobs) != 1 {
			return errors.New("missing second job")
		}
		if err := tx.Ack(c, jobs[0], now); err != nil {
			return err
		}
		left, err := tx.Jobs(c, port.QueueQuery{Queue: claim.Queue, Limit: 2})
		if err != nil {
			return err
		}
		if len(left) != 1 || string(left[0].Item) != "third" {
			return errors.New("missing staged third job")
		}
		cursor = left[0].Position
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(c, func(r ax.Reader) error {
		page, err := r.Jobs(c, port.QueueQuery{Queue: claim.Queue, Limit: 1})
		if err == nil && (len(page) != 1 || page[0].Position != cursor) {
			return errors.New("position changed after commit")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

package db

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"reflect"
	"time"

	"gorm.io/gorm"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/kv"
	port "github.com/apus-run/authxly/store"
)

const unset int64 = -1 << 63

func stamp(t time.Time) int64 {
	if t.IsZero() {
		return unset
	}
	return t.UnixNano()
}

func instant(n int64) time.Time {
	if n == unset {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}

type jobOp struct {
	kind string
	job  port.Job
}

func (t *tx) Push(ctx context.Context, j port.Job) error {
	if err := t.check(ctx); err != nil {
		return err
	}
	j.Item = append([]byte{}, j.Item...)
	t.ops = append(t.ops, jobOp{"push", j})
	return nil
}

func (t *tx) Lease(ctx context.Context, q, id, token string, until time.Time) error {
	if err := t.check(ctx); err != nil {
		return err
	}
	t.ops = append(t.ops, jobOp{"lease", port.Job{Queue: q, ID: id, Lease: token, Until: until}})
	return nil
}

func (t *tx) Remove(ctx context.Context, q, id string) error {
	if err := t.check(ctx); err != nil {
		return err
	}
	t.ops = append(t.ops, jobOp{"remove", port.Job{Queue: q, ID: id}})
	return nil
}

func (r *reader) Count(ctx context.Context, q string) (uint64, error) {
	if err := r.check(ctx); err != nil {
		return 0, err
	}
	var n uint64
	err := r.session(ctx).Raw("SELECT count(*) FROM "+r.table+"_jobs WHERE ns=? AND q=?", r.ns, q).Row().Scan(&n)
	return n, r.dbErr(err)
}

func (t *tx) Count(ctx context.Context, q string) (uint64, error) {
	t.observeQueue(q)
	count, err := t.reader.Count(ctx, q)
	if err != nil {
		return 0, err
	}
	t.checks = append(t.checks, func(c context.Context) error {
		n, err := t.reader.Count(c, q)
		if err == nil && n != count {
			return errChanged
		}
		return err
	})
	n := count
	for _, op := range t.ops {
		if op.job.Queue == q {
			switch op.kind {
			case "push":
				n++
			case "remove":
				if n == 0 {
					return 0, ax.ErrConflict
				}
				n--
			}
		}
	}
	return n, nil
}

func (r *reader) Select(ctx context.Context, f kv.Filter) ([]port.Job, error) {
	return r.selectRows(ctx, f, nil)
}

func (r *reader) selectRows(ctx context.Context, f kv.Filter, include []string) ([]port.Job, error) {
	if err := r.check(ctx); err != nil {
		return nil, err
	}
	// The public cursor is unsigned, but no signed BIGINT can follow
	// this position. Avoid binding out-of-range values to SQL drivers.
	if f.After >= math.MaxInt64 {
		return nil, nil
	}
	q := "SELECT seq,id,v,ready,owner,lease_until FROM " + r.table + "_jobs WHERE ns=? AND q=? AND seq>?"
	args := []any{r.ns, f.Queue, f.After}
	if f.ID != "" {
		q += " AND id=?"
		args = append(args, f.ID)
	}
	if !f.ReadyAt.IsZero() {
		q += " AND ((ready<=? AND lease_until<=?)"
		args = append(args, stamp(f.ReadyAt), stamp(f.ReadyAt))
		if len(include) > 0 {
			q += " OR id IN ?"
			args = append(args, include)
		}
		q += ")"
	}
	q += " ORDER BY seq LIMIT ?"
	args = append(args, f.Limit)
	if f.Lock && r.dialect != "sqlite" {
		q += " FOR UPDATE"
		if f.SkipLocked {
			q += " SKIP LOCKED"
		}
	}
	rows, err := r.session(ctx).Raw(q, args...).Rows()
	if err != nil {
		return nil, r.dbErr(err)
	}
	defer rows.Close()
	var out []port.Job
	for rows.Next() {
		j := port.Job{Queue: f.Queue}
		var ready, until int64
		if err := rows.Scan(&j.Position, &j.ID, &j.Item, &ready, &j.Lease, &until); err != nil {
			return nil, r.dbErr(err)
		}
		j.NotBefore, j.Until = instant(ready), instant(until)
		out = append(out, j)
	}
	return out, r.dbErr(rows.Err())
}

func (t *tx) tail(ctx context.Context, q string) (uint64, error) {
	var n uint64
	err := t.session(ctx).Raw("SELECT tail FROM "+t.table+"_order WHERE ns=? AND q=?", t.ns, q).Row().Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return n, t.dbErr(err)
}

// Select projects this callback's pending operations onto the snapshot.
// Only the short publication transaction locks and validates candidates.
func (t *tx) Select(ctx context.Context, f kv.Filter) ([]port.Job, error) {
	t.observeQueue(f.Queue)
	query := f
	var include []string
	var added []port.Job
	pending := make(map[string]jobOp)
	for _, op := range t.ops {
		if op.job.Queue != f.Queue {
			continue
		}
		if op.kind == "push" {
			added = append(added, op.job)
			continue
		}
		include = append(include, op.job.ID)
		pending[op.job.ID] = op
	}
	query.Limit += len(include)
	query.Lock = false
	rows, err := t.reader.selectRows(ctx, query, include)
	if err != nil {
		return nil, err
	}
	t.checks = append(t.checks, func(c context.Context) error {
		locked := query
		locked.Lock = f.Lock
		now, err := t.reader.selectRows(c, locked, include)
		if err == nil && !reflect.DeepEqual(rows, now) {
			return errChanged
		}
		return err
	})
	var tail uint64
	if len(added) > 0 {
		tail, err = t.tail(ctx, f.Queue)
		if err != nil {
			return nil, err
		}
		t.checks = append(t.checks, func(c context.Context) error {
			n, err := t.tail(c, f.Queue)
			if err == nil && n != tail {
				return errChanged
			}
			return err
		})
		for i := range added {
			added[i].Position = tail + 1 + uint64(i)
		}
	}
	var result []port.Job
	for _, j := range append(rows, added...) {
		if f.ID != "" && j.ID != f.ID || j.Position <= f.After {
			continue
		}
		if op, ok := pending[j.ID]; ok {
			if op.kind == "remove" {
				continue
			}
			j.Lease, j.Until = op.job.Lease, op.job.Until
		}
		if !f.ReadyAt.IsZero() && (f.ReadyAt.Before(j.Until) || f.ReadyAt.Before(j.NotBefore)) {
			continue
		}
		j.Item = append([]byte{}, j.Item...)
		result = append(result, j)
		if len(result) == f.Limit {
			break
		}
	}
	return result, nil
}

// On MySQL acquire the order rows we will update before SERIALIZABLE
// validation locks gaps for absent grant keys. Otherwise concurrent
// producers can hold each other's gaps while waiting for the same tail.
// A new zero tail is indistinguishable from absence to tail(), and rolls
// back with failed validation. Positions are still allocated in flushJobs.
func (t *tx) guardAppends(ctx context.Context) error {
	seen := make(map[string]bool)
	for _, op := range t.ops {
		if op.kind != "push" || seen[op.job.Queue] {
			continue
		}
		seen[op.job.Queue] = true
		query := "INSERT INTO " + t.table + "_order(ns,q,tail) VALUES (?,?,0) ON DUPLICATE KEY UPDATE tail=tail"
		if err := t.session(ctx).Exec(query, t.ns, op.job.Queue).Error; err != nil {
			return err
		}
	}
	return nil
}

// Allocate under a queue-local transactional row lock. An auto-increment
// column alone can publish a smaller cursor after a larger one commits.
func (t *tx) next(ctx context.Context, name string) (uint64, error) {
	g := t.session(ctx)
	q := "INSERT INTO " + t.table + "_order(ns,q,tail) VALUES (?,?,1)"
	if t.dialect == "mysql" {
		if err := g.Exec(q+" ON DUPLICATE KEY UPDATE tail=tail+1", t.ns, name).Error; err != nil {
			return 0, err
		}
		return t.tail(ctx, name)
	}
	var n uint64
	err := g.Raw(q+" ON CONFLICT(ns,q) DO UPDATE SET tail="+t.table+"_order.tail+1 RETURNING tail", t.ns, name).Row().Scan(&n)
	return n, err
}

func (t *tx) flushJobs(ctx context.Context) error {
	g := t.session(ctx)
	for _, op := range t.ops {
		j := op.job
		var result *gorm.DB
		switch op.kind {
		case "push":
			seq, err := t.next(ctx, j.Queue)
			if err != nil {
				return err
			}
			result = g.Exec("INSERT INTO "+t.table+"_jobs(ns,q,id,seq,v,ready,owner,lease_until) VALUES (?,?,?,?,?,?,?,?)", t.ns, j.Queue, j.ID, seq, j.Item, stamp(j.NotBefore), "", unset)
		case "lease":
			result = g.Exec("UPDATE "+t.table+"_jobs SET owner=?,lease_until=? WHERE ns=? AND q=? AND id=?", j.Lease, stamp(j.Until), t.ns, j.Queue, j.ID)
		case "remove":
			result = g.Exec("DELETE FROM "+t.table+"_jobs WHERE ns=? AND q=? AND id=?", t.ns, j.Queue, j.ID)
		}
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 1 {
			continue
		}
		// MySQL normally counts changed rows. Only accept an unchanged
		// lease if the same row still has the exact requested values.
		if t.dialect == "mysql" && op.kind == "lease" && result.RowsAffected == 0 {
			var owner string
			var until int64
			err := g.Raw("SELECT owner,lease_until FROM "+t.table+"_jobs WHERE ns=? AND q=? AND id=? FOR UPDATE", t.ns, j.Queue, j.ID).Row().Scan(&owner, &until)
			if err == nil && owner == j.Lease && until == stamp(j.Until) {
				continue
			}
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
		return errChanged
	}
	return nil
}

func (t *tx) observeQueue(q string) {
	if t.queueReads == nil {
		t.queueReads = map[string]bool{}
	}
	t.queueReads[q] = true
}

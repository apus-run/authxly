package db

import (
	"context"
	"hash/fnv"
	"maps"
	"slices"
	"strings"
)

// PostgreSQL SSI can abort disjoint inserts that share an index page.
// Serialize publication by exact logical key instead. The callback holds
// no locks. After the guards have been granted, READ COMMITTED gives the
// validation query a fresh snapshot. Keep all guards until commit.
//
// Reads (including absence) share a guard. Writes require it exclusively.
// Blind queue appends share a guard and allocate order in flushJobs, while
// a queue predicate needs exclusive validation. Hash collisions only add
// contention. Every writer must use the same adapter and physical table.
func (t *tx) guardKeys(ctx context.Context) error {
	// Migrate uses unquoted, ASCII-only table identifiers.
	table := strings.ToLower(t.table)
	locks := make(map[int64]bool)
	guard := func(kind, name string, exclusive bool) {
		h := fnv.New64a()
		_, _ = h.Write([]byte(table + "\x00" + t.ns + "\x00" + kind + name))
		k := int64(h.Sum64())
		locks[k] = locks[k] || exclusive
	}
	for k := range t.reads {
		guard("v", k, false)
	}
	for k := range t.changes {
		guard("v", k, true)
	}
	for q := range t.queueReads {
		guard("q", q, true)
	}
	for _, op := range t.ops {
		guard("q", op.job.Queue, op.kind != "push")
	}
	for keys := range slices.Chunk(slices.Sorted(maps.Keys(locks)), 500) {
		args := make([]any, 0, len(keys)*2)
		for _, k := range keys {
			args = append(args, k, locks[k])
		}
		values := strings.TrimSuffix(strings.Repeat("(?::bigint,?::boolean),", len(keys)), ",")
		q := "SELECT CASE WHEN writing THEN pg_advisory_xact_lock(id) ELSE pg_advisory_xact_lock_shared(id) END FROM (VALUES " + values + ") AS guards(id,writing) ORDER BY id"
		if err := t.raw.WithContext(ctx).Exec(q, args...).Error; err != nil {
			return err
		}
	}
	return nil
}

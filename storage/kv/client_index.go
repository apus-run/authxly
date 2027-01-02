package kv

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strings"

	ax "github.com/apus-run/authxly"
	port "github.com/apus-run/authxly/store"
)

const clientIndexPrefix = "index/client/v1/"

func hostQueue(name string) bool {
	if name == "" {
		return false
	}
	digest, ok := strings.CutPrefix(name, clientIndexPrefix)
	if !ok || len(digest) != 64 {
		return true
	}
	for _, ch := range digest {
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
			return true
		}
	}
	return false
}

func clientQueue(id ax.ClientID) string { return clientIndexPrefix + fingerprint(string(id)) }

// SQL job IDs are unique across all queues and namespaces in one table.
func clientJobID(ns, queue string, id ax.GrantID) string {
	h := sha256.New()
	for _, s := range []string{ns, queue, string(id)} {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(s)))
		h.Write(size[:])
		h.Write([]byte(s))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func validClientJob(j port.Job, queue, id string) bool {
	return j.Queue == queue && j.ID == id && j.Position != 0 && len(j.Item) > 0 &&
		j.NotBefore.IsZero() && j.Until.IsZero() && j.Lease == ""
}

func removeClientJob(c context.Context, t Tx, ns string, g ax.Grant) error {
	queue := clientQueue(g.ClientID)
	id := clientJobID(ns, queue, g.ID)
	jobs, err := t.Select(c, Filter{QueueQuery: port.QueueQuery{Queue: queue, Limit: 1}, ID: id, Lock: true})
	if err != nil {
		return err
	}
	if len(jobs) != 1 || !validClientJob(jobs[0], queue, id) || string(jobs[0].Item) != string(g.ID) {
		return ax.ErrConflict
	}
	return t.Remove(c, queue, id)
}

// Never fetch more jobs than the remaining page can hold. A short read
// ends the queue segment. A full last page may require one empty follow-up.
func (r records) scanClientQueue(c context.Context, q ax.GrantQuery, page *ax.GrantPage, after uint64, budget int) (uint64, int, error) {
	queue := clientQueue(q.ClientID)
	scanned := 0
	for scanned < budget && len(page.Grants) < q.Limit {
		limit := min(q.Limit-len(page.Grants), budget-scanned)
		jobs, err := r.raw.Select(c, Filter{QueueQuery: port.QueueQuery{Queue: queue, After: after, Limit: limit}})
		if err != nil {
			return 0, 0, err
		}
		if len(jobs) > limit {
			return 0, 0, ax.ErrConflict
		}
		for _, j := range jobs {
			id := ax.GrantID(j.Item)
			if j.Position <= after || !validClientJob(j, queue, clientJobID(r.ns, queue, id)) {
				return 0, 0, ax.ErrConflict
			}
			g, err := r.Grant(c, id)
			if err != nil {
				return 0, 0, err
			}
			if g.ClientID != q.ClientID {
				return 0, 0, ax.ErrConflict
			}
			if q.Match(g) {
				page.Grants = append(page.Grants, g)
			}
			scanned++
			after = j.Position
		}
		if len(jobs) < limit {
			break
		}
	}
	return after, scanned, nil
}

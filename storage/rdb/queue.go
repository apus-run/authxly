package rdb

import (
	"bytes"
	"context"
	"strconv"
	"time"

	"github.com/apus-run/gala/components/rdb"

	ax "github.com/apus-run/authxly"
	"github.com/apus-run/authxly/storage/kv"
	port "github.com/apus-run/authxly/store"
)

// The order index contains opaque job IDs only. Append order is allocated
// by Redis during commit; producers do not read or contend on a tail key.
const applyQueues = `
for i=first,#KEYS,3 do
 local q,z,due=KEYS[i],KEYS[i+1],KEYS[i+2]
 local claimChanged=false
 local count=tonumber(ARGV[pos])
 pos=pos+1
 for j=1,count do
  local op,id,data,at=unpack(ARGV,pos,pos+3)
  pos=pos+4
  local former=redis.call('HGET',q,'d'..id)
  if former then redis.call('ZREM',due,former) end
  if op~='push' then claimChanged=true end
  if op=='push' then
   -- Replacing a job is not a pure append, even for a raw KV writer.
   if former then claimChanged=true end
   local seq=redis.call('HINCRBY',q,'seq',1)
   redis.call('ZADD',z,seq,id)
   redis.call('HSET',q,'i'..id,data,'n'..id,at)
  elseif op=='lease' then
   redis.call('HSET',q,'l'..id,data,'u'..id,at)
  elseif op=='remove' then
   redis.call('ZREM',z,id)
   redis.call('HDEL',q,'l'..id,'u'..id,'i'..id,'n'..id,'d'..id)
  end
  if op~='remove' then
   local seq=redis.call('ZSCORE',z,id)
   local ready=redis.call('HGET',q,'n'..id)
   if at>ready then ready=at end
   if ready=='' then ready='0000000000000000' end
   local member=ready..string.format('%016d',tonumber(seq))..id
   redis.call('HSET',q,'d'..id,member)
   redis.call('ZADD',due,0,member)
  end
 end
 redis.call('HSET',q,'rev',rev)
 if claimChanged then redis.call('HSET',q,'claimRev',rev) end
end
`

var readJobs = rdb.NewScript(guard + `
local z=KEYS[n+2]
local out={1,redis.call('HGET',k,'rev') or '',redis.call('HGET',k,'seq') or '0',redis.call('ZCARD',z),redis.call('HGET',k,'claimRev') or ''}
local id,after,limit,at=unpack(ARGV,pos,pos+3)
local function add(id,seq)
 local ready=redis.call('HGET',k,'n'..id) or ''
 local untilAt=redis.call('HGET',k,'u'..id) or ''
 table.insert(out,{id,seq,redis.call('HGET',k,'i'..id),ready,redis.call('HGET',k,'l'..id) or '',untilAt})
end
local want=tonumber(limit)
if id~='' then
 local seq=redis.call('ZSCORE',z,id)
 if seq then add(id,seq) end
elseif want>0 and at~='' then
 -- Merge immediately available and scheduled work by enqueue position.
 -- At most two bounded pages are examined, even for a long deferred queue.
 local candidates={}
 local due=KEYS[n+3]
 local high=string.char(255)
 local zero='0000000000000000'..high
 local function page(lo,hi)
  for _,m in ipairs(redis.call('ZRANGEBYLEX',due,lo,hi,'LIMIT',0,want)) do
   candidates[string.sub(m,33)]=tonumber(string.sub(m,17,32))
  end
 end
 page('-','['..zero)
 page('('..zero,'['..at..high)
 for i=pos+4,#ARGV do
  local seq=redis.call('ZSCORE',z,ARGV[i])
  if seq then candidates[ARGV[i]]=tonumber(seq) end
 end
 local ids={}
 for job,_ in pairs(candidates) do table.insert(ids,job) end
 table.sort(ids,function(a,b) return candidates[a]<candidates[b] end)
 for i=1,math.min(want,#ids) do add(ids[i],string.format('%.0f',candidates[ids[i]])) end
elseif want>0 then
 local rows=redis.call('ZRANGEBYSCORE',z,'('..after,'+inf','WITHSCORES','LIMIT',0,want)
 for j=1,#rows,2 do add(rows[j],rows[j+1]) end
end
return out
`)

func (r *reader) queueKey(q string) string { return r.base + "q:" + strconv.Itoa(len(q)) + ":" + q }
func instant(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	n, _ := strconv.ParseUint(s, 16, 64)
	return time.Unix(0, int64(n^(1<<63))).UTC()
}

type operation struct {
	kind, id string
	data     []byte
	at       string
}

type delta struct {
	ops    []operation
	jobs   map[string]*port.Job
	added  []string
	change int
}

// A point hit on an untouched ID does not depend on changes to other
// jobs. Scans can depend on any staged change, including a removal.
func (d *delta) affects(id string) bool {
	if d == nil {
		return false
	}
	for _, op := range d.ops {
		if id == "" || op.id == id {
			return true
		}
	}
	return false
}

func (t *tx) delta(q string) *delta {
	if d := t.queues[q]; d != nil {
		return d
	}
	d := &delta{jobs: make(map[string]*port.Job)}
	t.queues[q] = d
	return d
}

func (r *reader) list(c context.Context, f kv.Filter, d *delta) ([]port.Job, uint64, error) {
	key := r.queueKey(f.Queue)
	limit := f.Limit
	if limit > 0 && d != nil {
		limit += len(d.ops)
	}
	args := []any{f.ID, f.After, limit, stamp(f.ReadyAt)}
	if d != nil {
		for _, op := range d.ops {
			if op.kind == "lease" && op.at == "" {
				args = append(args, op.id)
			}
		}
	}
	previous, seen := r.versions[key]
	data, err := r.read(c, readJobs, key, []string{key + ":order", key + ":ready"}, args...)
	if err != nil {
		return nil, 0, err
	}
	seq, err := strconv.ParseUint(data[0].(string), 10, 64)
	if err != nil {
		return nil, 0, err
	}
	count := data[1].(int64)
	var out []port.Job
	appendJob := func(j *port.Job) {
		if j == nil || len(out) >= f.Limit || j.Position <= f.After || f.ID != "" && f.ID != j.ID {
			return
		}
		if !f.ReadyAt.IsZero() && (f.ReadyAt.Before(j.Until) || f.ReadyAt.Before(j.NotBefore)) {
			return
		}
		v := *j
		v.Item = bytes.Clone(v.Item)
		out = append(out, v)
	}
	for _, v := range data[3:] {
		values := v.([]any)
		position, err := strconv.ParseUint(values[1].(string), 10, 64)
		if err != nil {
			return nil, 0, err
		}
		job := &port.Job{Queue: f.Queue, ID: values[0].(string), Position: position, Item: []byte(values[2].(string)), NotBefore: instant(values[3].(string)), Lease: values[4].(string), Until: instant(values[5].(string))}
		if d != nil {
			if staged, ok := d.jobs[job.ID]; ok {
				job = staged
			} else {
				d.jobs[job.ID] = job
			}
		}
		appendJob(job)
	}
	if d != nil {
		count += int64(d.change)
		for _, id := range d.added {
			seq++
			if j := d.jobs[id]; j != nil {
				j.Position = seq
				appendJob(j)
			}
		}
	}
	// The script validated the prior dependency before returning both
	// versions in one snapshot. read installed rev. Keep it on any
	// stronger observation, including staged writes and ready filtering.
	if (!seen || previous.claimOnly) && !d.affects(f.ID) && f.ReadyAt.IsZero() &&
		len(out) > 0 && (f.ID != "" || len(out) == f.Limit) {
		r.versions[key] = observation{version: data[2].(string), claimOnly: true}
	}
	return out, uint64(count), nil
}

func (r *reader) Count(c context.Context, q string) (uint64, error) {
	_, n, err := r.list(c, kv.Filter{QueueQuery: port.QueueQuery{Queue: q}}, nil)
	return n, err
}

func (t *tx) Count(c context.Context, q string) (uint64, error) {
	_, n, err := t.list(c, kv.Filter{QueueQuery: port.QueueQuery{Queue: q}}, t.queues[q])
	return n, err
}

func (r *reader) Select(c context.Context, f kv.Filter) ([]port.Job, error) {
	rows, _, err := r.list(c, f, nil)
	return rows, err
}

func (t *tx) Select(c context.Context, f kv.Filter) ([]port.Job, error) {
	rows, _, err := t.list(c, f, t.delta(f.Queue))
	return rows, err
}

func (t *tx) Push(c context.Context, j port.Job) error {
	if err := t.check(c); err != nil {
		return err
	}
	d := t.delta(j.Queue)
	j.Item = bytes.Clone(j.Item)
	d.jobs[j.ID] = &j
	d.added = append(d.added, j.ID)
	d.change++
	d.ops = append(d.ops, operation{"push", j.ID, j.Item, stamp(j.NotBefore)})
	return nil
}

func (t *tx) Lease(c context.Context, q, id, token string, until time.Time) error {
	if err := t.check(c); err != nil {
		return err
	}
	d := t.delta(q)
	j := d.jobs[id]
	if j == nil {
		return ax.ErrConflict
	}
	j.Lease, j.Until = token, until
	d.ops = append(d.ops, operation{"lease", id, []byte(token), stamp(until)})
	return nil
}

func (t *tx) Remove(c context.Context, q, id string) error {
	if err := t.check(c); err != nil {
		return err
	}
	d := t.delta(q)
	if d.jobs[id] == nil {
		return ax.ErrConflict
	}
	d.jobs[id] = nil
	d.change--
	d.ops = append(d.ops, operation{"remove", id, nil, ""})
	return nil
}

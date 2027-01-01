"""Instrument disposable Go trees. Refuse to silently omit a changed probe site."""
from pathlib import Path
import shutil


def instrument(tree):
    probe = tree / "internal/benchprobe"
    probe.mkdir()
    shutil.copyfile(Path(__file__).parent / "testdata/benchprobe/probe.go", probe / "probe.go")

    def inject(filename, *pairs):
        path = tree / filename
        data = path.read_text().replace('import (', 'import (\n probe "github.com/apus-run/authxly/internal/benchprobe"', 1)
        for old, new in pairs:
            if data.count(old) != 1:
                raise ValueError(f"expected exactly one {old!r} in {filename}")
            data = data.replace(old, new)
        path.write_text(data)

    inject("r6bench/protocol_bench_test.go",
           ("logger.Discard", "sqlMeter{logger.Discard}"),
           ("if migrate {", """if raw,err:=p.DB(b.Context()).DB();err==nil {probe.Pool(raw)}
           if migrate {"""),
           ("type counted struct", """type sqlMeter struct{logger.Interface}
           func (sqlMeter) Trace(_ context.Context,_ time.Time,fc func()(string,int64),_ error) {
             _,rows:=fc()
             probe.Add("sql-statements",1)
             if rows>0 {probe.Add("sql-rows",rows)}
           }
           type counted struct"""))
    inject("r6bench/r6_bench_test.go",
           ("wrapped, err := kv.New(m)", "probe.Reset(b.N, m.heads)\n wrapped, err := kv.New(m)"),
           ("if m.commits.Load()", "probe.Report(b)\n if m.commits.Load()"))
    if (tree / "internal/exchangegate/gate.go").exists():
        inject("internal/exchangegate/gate.go",
               ("return g.acquire(ctx, key{namespace, subject}, parallel, maxWaiting, maxWait)",
                """if probe.Limit == 0 { return nil,nil }
                limit:=parallel
                if probe.Limit>0 {limit=probe.Limit}
                start:=time.Now()
                release,err:=g.acquire(ctx,key{namespace,subject},limit,maxWaiting,maxWait)
                if err!=nil{return nil,err}
                finish:=probe.Admitted(start,release==nil)
                return func(){ finish(); if release!=nil {release()} },nil"""))
    # Return the mismatched guard index only to the disposable Redis adapter.
    # Negative values retain the one-element invalidation response shape.
    inject("storage/rdb/rdb.go",
           ("then return {0} end", "then return {-i} end"),
           ("if len(raw) < 2 {", """if len(raw) < 2 {
             if len(raw)==1 {probe.RedisChange(raw[0],keys,r.base)}"""),
           ("return result[0] == int64(0), nil", """if result[0]!=int64(1){probe.RedisChange(result[0],keys,t.base);return true,nil}
             return false,nil"""))
    memory = "storage/memory/memory.go"
    if "p.CompareAndSwap(" in (tree / memory).read_text():
        publication = [("if p.CompareAndSwap(prev, &next) {", 'probe.Add("cas-attempts",1); if p.CompareAndSwap(prev, &next) {'),
                       ("if p.CompareAndSwap(prev, &next) {\n\t\t\t\treturn false, nil\n\t\t\t}",
                        'if p.CompareAndSwap(prev, &next) {return false,nil};probe.Add("cas-lost",1)')]
    else:
        publication = [('case p.publish <- struct{}{}:', 'case p.publish <- struct{}{}: probe.Elapsed("publish-wait",started);defer probe.Timed("publish-hold")()'),
                       ('select {\n\t\tcase p.publish', 'started:=time.Now();select {\n\t\tcase p.publish')]
    inject(memory, *publication,
           ("next := *prev", 'probe.Add("snapshots",1); next := *prev'),
           ("s.data[i] = maps.Clone", 'probe.Add("shard-entries",int64(len(s.data[i]))); s.data[i] = maps.Clone'),
           ("copy(q.jobs, old.jobs)", 'probe.Add("job-pointers",int64(len(old.jobs)));copy(q.jobs, old.jobs)'),
           ("if now.get(k) != t.base.get(k) {", "if now.get(k) != t.base.get(k) {probe.Changed(k)"))
    inject("storage/db/db.go",
           ("var sqliteWriter bool", """var sqliteWriter bool
           defer func(){
            for q,at:=range t.acquired {probe.Elapsed(q+"-held",at)}
            if retry {probe.Add("sql-retries",1)}
           }()"""),
           ('rollback := t.raw.Rollback().Error', 'if !ro {probe.Add("aborts",1)}; rollback := t.raw.Rollback().Error'),
           ('func conflict(err error) bool {', """func conflict(err error) bool {
             var dead *mysql.MySQLError
             var stateErr interface{ SQLState() string }
             if (errors.As(err,&dead) && dead.Number==1213) || (errors.As(err,&stateErr)&&stateErr.SQLState()=="40P01"){probe.Add("deadlocks",1)}"""),
           ('g := session.Begin(', 'connect:=time.Now();g := session.Begin('),
           ('if g.Error != nil {\n\t\treturn false, g.Error\n\t}\n\tt :=', 'probe.Elapsed("begin",connect); if g.Error != nil {return false,g.Error};t :='),
           ('g = session.Begin(', 'connect=time.Now();g = session.Begin('),
           ('t.raw = g\n', 'probe.Elapsed("begin",connect); t.raw = g\n'),
           ('if t.reads[k] != nil {\n\t\t\treturn false, nil', 'if t.reads[k] != nil {probe.Changed(k);return false,nil'),
           ("type tx struct {", "type tx struct {\n acquired map[string]time.Time"),
           ("valid, err := t.validate(ctx)", 'validation:=time.Now();valid, err := t.validate(ctx);probe.Elapsed("validate",validation)'),
           ("return t.flushJobs(ctx)", 'probe.Elapsed("flush-kv",flushStart);defer probe.Timed("flush-jobs")();return t.flushJobs(ctx)'),
           ("func (t *tx) flush(ctx context.Context) error {", "func (t *tx) flush(ctx context.Context) error {flushStart:=time.Now()"),
           ("if err := g.Commit().Error;", 'defer probe.Timed("commit")();if err := g.Commit().Error;'),
           ("if t.reads[k] == nil || !bytes.Equal(t.reads[k], b) {", "if t.reads[k] == nil || !bytes.Equal(t.reads[k], b) {probe.Changed(k)"))
    inject("storage/db/postgres.go", ("func (t *tx) guardKeys(ctx context.Context) error {",
           'func (t *tx) guardKeys(ctx context.Context) error {defer probe.Timed("pg-guards")()'))
    inject("storage/db/queue.go",
           ('seen[op.job.Queue] = true', 'seen[op.job.Queue] = true; started:=time.Now()'),
           ('Exec(query, t.ns, op.job.Queue).Error; err != nil {\n\t\t\treturn err\n\t\t}',
            '''Exec(query, t.ns, op.job.Queue).Error; err != nil {return err}
            class:=probe.Queue(op.job.Queue)
            probe.Elapsed(class+"-guard",started)
            if t.acquired==nil {t.acquired=make(map[string]time.Time)}
            t.acquired[class]=time.Now()'''),
           ("seq, err := t.next(ctx, j.Queue)", '''class:=probe.Queue(j.Queue)
            started:=time.Now()
            seq, err := t.next(ctx, j.Queue)
            probe.Elapsed(class+"-next",started)
            if err==nil && t.dialect=="postgres"{
              if t.acquired==nil {t.acquired=make(map[string]time.Time)}
              t.acquired[class]=time.Now()
            }'''))

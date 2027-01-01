package protocol_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	ax "github.com/apus-run/authxly"
	probe "github.com/apus-run/authxly/internal/benchprobe"
	"github.com/apus-run/authxly/internal/ledger"
	"github.com/apus-run/authxly/model"
	"github.com/apus-run/authxly/storage/kv"
)

const topologyIssuer = "https://op.example"

type processRun struct {
	DB, Table, Path, Partition, Load   string
	Workers, Requests, Processes, Rank int
	Now                                time.Time
}

type processResult struct {
	Ready    bool
	Finished int64
	Latency  []int64
	Issued   []bool
	Retries  uint64
	Metrics  map[string]float64
}

func processLedger(s ax.Store, part string, now time.Time) ledger.Ledger {
	if part != "" {
		s = kv.Namespace(s.(kv.Source), part)
	}
	return ledger.Ledger{Store: s, Issuer: topologyIssuer, Now: func() time.Time { return now }}
}

// One OS process owns every P-th writer. Standard input carries only the
// synthetic fixture and a start barrier. Credentials remain in the environment.
func TestContentionChild(t *testing.T) {
	if os.Getenv("AX_B9_CHILD") != "1" {
		return
	}
	var r processRun
	in, out := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	if err := in.Decode(&r); err != nil {
		t.Fatal(err)
	}
	l := processLedger(openBackend(t, r.DB, r.Table, r.Path, false), r.Partition, r.Now)
	s := &counted{Store: l.Store}
	l.Store = s
	ctx := t.Context()
	result := processResult{Latency: make([]int64, r.Requests), Issued: make([]bool, r.Requests)}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for slot := r.Rank; slot < r.Workers; slot += r.Processes {
		wg.Go(func() {
			w := scenarioWriter(strconv.Itoa(slot), r.Load)
			<-start
			for i := slot; i < r.Requests; i += r.Workers {
				at := time.Now()
				ok, err := w.issue(ctx, l, "exchange", "g"+strconv.Itoa(i))
				result.Latency[i] = time.Since(at).Nanoseconds()
				if errors.Is(err, ax.ErrConflict) && !errors.Is(err, ax.ErrCommitUnknown) {
					continue
				}
				if err != nil || !ok {
					t.Errorf("request %d: %v", i, err)
					return
				}
				result.Issued[i] = true
			}
		})
	}
	probe.Reset((r.Requests+r.Processes-1-r.Rank)/r.Processes, nil)
	if err := out.Encode(processResult{Ready: true}); err != nil {
		t.Fatal(err)
	}
	var goAhead bool
	if err := in.Decode(&goAhead); err != nil || !goAhead {
		t.Fatal("barrier", err)
	}
	close(start)
	wg.Wait()
	result.Finished = time.Now().UnixNano()
	if s.missed.Load() != 0 || t.Failed() {
		t.Fatal("unverified request")
	}
	result.Metrics = probe.Metrics(t)
	result.Retries = s.attempts.Load() - s.calls.Load()
	if err := out.Encode(result); err != nil {
		t.Fatal(err)
	}
}

func BenchmarkTopology(b *testing.B) {
	protocolStores(b, func(b *testing.B, db string) {
		if db == "memory" {
			return
		}
		for _, p := range []int{1, 2, 4} {
			for _, load := range []string{"B0", "B1", "B2", "B4", "B4-shared-client", "isolated"} {
				if load == "isolated" && p != 2 {
					continue
				}
				b.Run(fmt.Sprintf("p%d/%s", p, load), func(b *testing.B) {
					if b.N < runtime.GOMAXPROCS(0) {
						return
					}
					topology(b, db, p, load)
				})
			}
		}
	})
}

func topology(b *testing.B, db string, p int, load string) {
	c, cancel := context.WithCancel(b.Context())
	defer cancel()
	exe, err := os.Executable()
	if err != nil {
		b.Fatal(err)
	}
	r := processRun{DB: db, Table: "bench_" + strings.ToLower(rand.Text()), Path: filepath.Join(b.TempDir(), "store.db"),
		Load: load, Workers: runtime.GOMAXPROCS(0), Requests: b.N, Processes: p, Now: time.Now()}
	raw := openBackend(b, db, r.Table, r.Path, true)
	if load == "isolated" {
		r.Load = "B4-shared-client"
	}
	type child struct {
		cmd   *exec.Cmd
		start io.WriteCloser
		data  *json.Decoder
	}
	children := make([]child, p)
	ledgers := map[string]ledger.Ledger{}
	pending := map[string]uint64{}
	for i := range p {
		r.Rank = i
		if load == "isolated" {
			r.Partition = strconv.Itoa(i)
		}
		if _, ok := ledgers[r.Partition]; !ok {
			l := processLedger(raw, r.Partition, r.Now)
			ledgers[r.Partition] = l
			seedWriters(b, l, "exchange", r.Load, r.Workers)
			pending[r.Partition] = queueSize(b, l)
		}
		cmd := exec.CommandContext(c, exe, "-test.run=^TestContentionChild$", "-test.timeout=6h")
		cmd.Env = append(os.Environ(), "AX_B9_CHILD=1")
		cmd.Stderr = os.Stderr
		stdin, err := cmd.StdinPipe()
		if err != nil {
			b.Fatal(err)
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			b.Fatal(err)
		}
		if err = cmd.Start(); err != nil {
			b.Fatal(err)
		}
		if err = json.NewEncoder(stdin).Encode(r); err != nil {
			b.Fatal(err)
		}
		reader := json.NewDecoder(stdout)
		var msg processResult
		if err = reader.Decode(&msg); err != nil || !msg.Ready {
			b.Fatal("child setup", err)
		}
		children[i] = child{cmd, stdin, reader}
	}
	lat := make([]int64, b.N)
	var last int64
	var retries uint64
	var successes int
	issued := make([]bool, b.N)
	b.ResetTimer()
	start := time.Now().UnixNano()
	for _, child := range children {
		if err := json.NewEncoder(child.start).Encode(true); err != nil {
			b.Fatal(err)
		}
		child.start.Close()
	}
	for i, child := range children {
		var msg processResult
		if err := child.data.Decode(&msg); err != nil {
			b.Fatal("child result", i, err)
		}
		if err := child.cmd.Wait(); err != nil {
			b.Fatal("child exit", err)
		}
		last = max(msg.Finished, last)
		retries += msg.Retries
		prefix := fmt.Sprintf("p%d-", i)
		b.ReportMetric(float64(r.Workers/p), prefix+"workers")
		for _, key := range []string{"pool-wait-ns", "pool-waits", "events-held-ns", "client-held-ns", "active-peak", "overflow", "admission-p99-us"} {
			b.ReportMetric(msg.Metrics[key], prefix+key)
		}
		var failures int
		part := ""
		if load == "isolated" {
			part = strconv.Itoa(i)
		}
		for j, elapsed := range msg.Latency {
			if elapsed == 0 {
				continue
			}
			if j%r.Workers%p != i || lat[j] != 0 {
				b.Fatal("duplicate or misrouted request")
			}
			lat[j] = elapsed
			issued[j] = msg.Issued[j]
			if issued[j] {
				successes++
				pending[part]++
			} else {
				failures++
			}
		}
		b.ReportMetric(float64(failures), prefix+"conflicts")
	}
	b.StopTimer()
	for part, l := range ledgers {
		if queueSize(b, l) != pending[part] {
			b.Fatal("event delta")
		}
	}
	for i, ok := range issued {
		part := ""
		if load == "isolated" {
			part = strconv.Itoa(i % r.Workers % p)
		}
		if lat[i] <= 0 {
			b.Fatal("missing request", i)
		}
		verifyExchange(b, ledgers[part], "g"+strconv.Itoa(i), ok, scenarioWriter(strconv.Itoa(i%r.Workers), r.Load))
	}
	if last <= start {
		b.Fatal("invalid process clock")
	}
	slices.Sort(lat)
	b.ReportMetric(float64(successes), "success")
	b.ReportMetric(float64(b.N-successes), "conflicts")
	b.ReportMetric(float64(retries), "retries")
	b.ReportMetric(float64(successes)*1e9/float64(last-start), "success/s")
	b.ReportMetric(float64(lat[(99*b.N-1)/100])/1e3, "p99-us")
}

func queueSize(b testing.TB, l ledger.Ledger) uint64 {
	a, err := ax.NewAdmin(l.Issuer, l.Store)
	if err != nil {
		b.Fatal(err)
	}
	s, err := a.Outbox().Status(b.Context())
	if err != nil {
		b.Fatal(err)
	}
	return s.Pending
}

func verifyExchange(b testing.TB, l ledger.Ledger, id string, ok bool, w writer) {
	c := b.Context()
	err := l.Store.View(c, func(r ax.Reader) error {
		g, ge := r.Grant(c, ax.GrantID(id))
		tok, te := r.Token(c, model.Digest("at"+id))
		if !ok && errors.Is(ge, ax.ErrNotFound) && errors.Is(te, ax.ErrNotFound) {
			return nil
		}
		if !ok || ge != nil || te != nil || tok.GrantID != g.ID || g.ClientID != w.access.ClientID || g.Subject != w.access.Subject || string(g.SessionRef) != w.session {
			return fmt.Errorf("%s issued=%v grant=%v token=%v", id, ok, ge, te)
		}
		return nil
	})
	if err != nil {
		b.Fatal(err)
	}
}

package cacheprobe

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ory/fosite"
)

// Run explicitly from contrib/fosite with GOWORK=off and -timeout=65m.
// One fetcher lives for the full hour. Every 60 rounds, force a refresh
// and wait for cache admission before checking the next four readers.
func TestCacheHour(t *testing.T) {
	var requests atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"keys":[{"kty":"oct","kid":"key-%d","k":"AQIDBA"}]}`, requests.Add(1))
	}))
	defer s.Close()
	f := fosite.NewDefaultJWKSFetcherStrategy().(*fosite.DefaultJWKSFetcherStrategy)
	start := time.Now()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var calls, rounds int64
	for time.Since(start) < time.Hour {
		if rounds%60 == 0 {
			set, err := f.Resolve(t.Context(), s.URL, true)
			calls++
			if err != nil || len(set.Keys) != 1 || set.Keys[0].KeyID != fmt.Sprintf("key-%d", calls) {
				t.Fatalf("forced refresh %d err=%v", calls, err)
			}
			f.WaitForCache()
		}
		want := fmt.Sprintf("key-%d", calls)
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				set, err := f.Resolve(t.Context(), s.URL, false)
				if err != nil || len(set.Keys) != 1 || set.Keys[0].KeyID != want {
					t.Errorf("cached read %s err=%v", want, err)
				}
			})
		}
		wg.Wait()
		if requests.Load() != calls || t.Failed() {
			t.Fatalf("round=%d requests=%d expected=%d", rounds, requests.Load(), calls)
		}
		rounds++
		if rounds%300 == 0 {
			t.Logf("rounds=%d requests=%d cache_reads=%d", rounds, calls, rounds*4)
		}
		<-tick.C
	}
	t.Logf("elapsed=%v rounds=%d requests=%d cache_reads=%d", time.Since(start), rounds, calls, rounds*4)
}

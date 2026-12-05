package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func rateLimitedServer(t *testing.T, limit int32) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) <= limit {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func TestFetch_RecoversFrom429(t *testing.T) {
	srv, calls := rateLimitedServer(t, 2)
	s := newTestScanner(srv.URL, 0)
	s.thr = newThrottle(50 * time.Millisecond)

	r, err := s.fetch(context.Background(), srv.URL+"/x")
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != 200 {
		t.Errorf("status = %d, esperaba 200", r.Status)
	}
	if got := calls.Load(); got != 3 {
		t.Errorf("peticiones = %d, esperaba 3", got)
	}
	if got := s.Throttled(); got != 2 {
		t.Errorf("Throttled() = %d, esperaba 2", got)
	}
}

func TestFetch_GivesUpOn429(t *testing.T) {
	srv, calls := rateLimitedServer(t, 1000)
	s := newTestScanner(srv.URL, 0)
	s.thr = newThrottle(time.Millisecond)

	r, err := s.fetch(context.Background(), srv.URL+"/x")
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != http.StatusTooManyRequests {
		t.Errorf("status = %d, esperaba 429", r.Status)
	}
	if got := calls.Load(); got != maxThrottleRetries+1 {
		t.Errorf("peticiones = %d, esperaba %d", got, maxThrottleRetries+1)
	}
}

func TestThrottle_Escalates(t *testing.T) {
	th := newThrottle(100 * time.Millisecond)

	th.hit(0)
	if th.interval != 100*time.Millisecond {
		t.Fatalf("primer 429: interval = %v, esperaba 100ms", th.interval)
	}

	for range 20 {
		th.hit(0)
	}
	if th.interval != 100*time.Millisecond {
		t.Errorf("ráfaga simultánea: interval = %v, no debería subir", th.interval)
	}

	th.lastHit = time.Now().Add(-time.Second)
	th.hit(0)
	if th.interval != 200*time.Millisecond {
		t.Errorf("segundo 429: interval = %v, esperaba 200ms", th.interval)
	}
}

func TestThrottle_RecoversSlowly(t *testing.T) {
	th := newThrottle(100 * time.Millisecond)
	th.hit(0)
	th.ok()
	if th.interval != 95*time.Millisecond {
		t.Errorf("tras un ok: interval = %v, esperaba 95ms", th.interval)
	}
	for range 200 {
		th.ok()
	}
	if th.interval != 0 {
		t.Errorf("tras muchos ok: interval = %v, esperaba 0", th.interval)
	}
}

func TestThrottle_SpacesRequests(t *testing.T) {
	th := newThrottle(50 * time.Millisecond)
	th.hit(0) // intervalo de 50ms

	start := time.Now()
	for range 4 {
		if err := th.wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}

	if elapsed := time.Since(start); elapsed < 140*time.Millisecond {
		t.Errorf("4 peticiones en %v: no se espaciaron", elapsed)
	}
}

func TestParseRetryAfter(t *testing.T) {
	tests := map[string]time.Duration{
		"":          0,
		"5":         5 * time.Second,
		"9999":      maxRetryAfter,
		"no-válido": 0,
	}
	for in, want := range tests {
		if got := parseRetryAfter(in); got != want {
			t.Errorf("parseRetryAfter(%q) = %v, esperaba %v", in, got, want)
		}
	}

	date := time.Now().Add(3 * time.Second).UTC().Format(http.TimeFormat)
	if got := parseRetryAfter(date); got <= 0 || got > 3*time.Second {
		t.Errorf("parseRetryAfter(fecha) = %v, esperaba ~3s", got)
	}
}

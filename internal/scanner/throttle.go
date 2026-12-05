package scanner

import (
	"context"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const (
	maxThrottleInterval = 5 * time.Second
	maxRetryAfter       = 30 * time.Second
	maxThrottleRetries  = 5
	escalateEvery       = time.Second
)

type throttle struct {
	mu       sync.Mutex
	base     time.Duration
	interval time.Duration
	next     time.Time
	lastHit  time.Time
}

func newThrottle(base time.Duration) *throttle {
	return &throttle{base: base}
}

func (t *throttle) wait(ctx context.Context) error {
	t.mu.Lock()
	now := time.Now()
	if t.interval == 0 && !t.next.After(now) {
		t.mu.Unlock()
		return nil // sin freno, adelante
	}
	slot := t.next
	if slot.Before(now) {
		slot = now
	}
	t.next = slot.Add(t.interval)
	t.mu.Unlock()

	d := time.Until(slot)
	if d <= 0 {
		return nil
	}
	select {
	case <-time.After(d):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (t *throttle) hit(retryAfter time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()

	if t.interval == 0 || now.Sub(t.lastHit) >= escalateEvery {
		t.interval = min(max(t.interval*2, t.base), maxThrottleInterval)
		t.lastHit = now
	}
	if retryAfter > 0 {
		if resume := now.Add(retryAfter); resume.After(t.next) {
			t.next = resume
		}
	}
}

func (t *throttle) ok() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.interval == 0 {
		return
	}
	t.interval = t.interval * 95 / 100
	if t.interval < time.Millisecond {
		t.interval = 0
	}
}

func parseRetryAfter(v string) time.Duration {
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil && secs >= 0 {
		return min(time.Duration(secs)*time.Second, maxRetryAfter)
	}
	if when, err := http.ParseTime(v); err == nil {
		return min(max(time.Until(when), 0), maxRetryAfter)
	}
	return 0
}

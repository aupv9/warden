package egress

import (
	"context"
	"hash/maphash"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// limiter spaces requests out. No second ever sees more than rate of them.
type limiter struct {
	mu     sync.Mutex
	rate   float64
	factor float64 // 1, less after 429 and 503
	sent   []time.Time
	at     int       // the oldest of sent
	next   time.Time // for clients that must not burst
	pause  time.Time
	slowed time.Time
	good   int
}

const (
	maxPause     = 30 * time.Second // of a Retry-After
	slowestRate  = 0.5              // requests a second
	recoverAfter = 20               // good answers in a row
)

func newLimiter(rate int) *limiter {
	return &limiter{rate: float64(rate), factor: 1, sent: make([]time.Time, rate)}
}

// wait returns when a request may go. burst lets up to rate requests go at the
// same moment: a scenario that tests for a race needs them to.
func (l *limiter) wait(ctx context.Context, burst bool) error {
	for {
		l.mu.Lock()
		now := time.Now()
		second := time.Duration(float64(time.Second) / l.factor)
		at := l.pause
		if t := l.sent[l.at].Add(second); !l.sent[l.at].IsZero() && t.After(at) {
			at = t
		}
		if !burst && l.next.After(at) {
			at = l.next
		}
		if !at.After(now) {
			l.sent[l.at] = now
			l.at = (l.at + 1) % len(l.sent)
			l.next = now.Add(time.Duration(float64(time.Second) / (l.rate * l.factor)))
			l.mu.Unlock()
			return ctx.Err()
		}
		l.mu.Unlock()
		if err := sleep(ctx, at.Sub(now)); err != nil {
			return err
		}
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// slower halves the rate, once for answers that come together, and honours a
// Retry-After up to maxPause.
func (l *limiter) slower(retryAfter string) {
	now := time.Now()
	var d time.Duration
	if n, err := strconv.Atoi(retryAfter); err == nil && n > 0 {
		d = time.Duration(min(n, 3600)) * time.Second
	} else if t, err := http.ParseTime(retryAfter); err == nil {
		d = t.Sub(now)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if p := now.Add(min(d, maxPause)); p.After(l.pause) {
		l.pause = p
	}
	l.good = 0
	if now.Sub(l.slowed) > time.Second {
		l.slowed = now
		l.factor = max(l.factor/2, min(1, slowestRate/l.rate))
	}
}

func (l *limiter) fine() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.good++; l.good >= recoverAfter && l.factor < 1 {
		l.good = 0
		l.factor = min(1, l.factor*1.5)
	}
}

// health notices a target that stopped working. An answer of 5xx says little by
// itself: some pages always fail, and an attack may make one fail on
// purpose. So only failures of endpoints that worked before count, a row of
// them makes the proxy repeat a harmless request that worked, unchanged,
// and only when that fails again and again is the target taken for broken.
type health struct {
	mu     sync.Mutex
	seed   maphash.Seed
	worked map[uint64]struct{}
	fails  int
	limit  int // fails before a probe; doubles when the probe finds nothing wrong
	good   *probe
}

type probe struct {
	target string // path and query of a GET that worked
	actor  *actor
}

const (
	firstProbe = 10
	mostProbe  = 320
	maxWorked  = 100_000
)

func newHealth() *health {
	return &health{seed: maphash.MakeSeed(), worked: map[uint64]struct{}{}, limit: firstProbe}
}

func (h *health) key(method, path string) uint64 { return maphash.String(h.seed, method+" "+path) }

func (h *health) hasWorked(key uint64) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, ok := h.worked[key]
	return ok
}

// result records an answer (status 0: none; noConn: not even a connection) and
// says whether it is time to probe.
func (h *health) result(key uint64, status int, noConn bool, good *probe) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, worked := h.worked[key]
	switch {
	case status > 0 && status < 500:
		h.fails = 0
		if len(h.worked) < maxWorked {
			h.worked[key] = struct{}{}
		}
		if good != nil && (h.good == nil || len(good.target) < len(h.good.target)) {
			h.good = good
		}
	case worked || noConn:
		h.fails++
	}
	if h.fails >= h.limit {
		h.fails = 0
		return true
	}
	return false
}

func (h *health) probe() *probe {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.good
}

func (h *health) falseAlarm() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.limit = min(h.limit*2, mostProbe)
}

package worker

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/scan/orchestrator"
)

// The kill switch. While a scan runs, the guard asks the database every
// dastPoll whether it still may: not cancelled, org not paused, approval not
// revoked, target not changed. A "no" cancels guard.ctx, which closes the proxy
// and removes the tool's container. The README promises ten seconds from the
// click to the last request: a poll of two, a query bounded to four, and the
// proxy's own PingTimeout of eight if the worker is gone altogether.

// Tests shorten them.
var (
	dastPoll      = 2 * time.Second
	dastPollQuery = 4 * time.Second
	dastBeat      = 10 * time.Second
	// dastBlind is how long a scan goes on when the database doesn't answer
	// (a failover). Nobody can press the switch then either, since the API
	// uses the same database.
	dastBlind = 30 * time.Second
)

// dastStop is why a scan was killed.
type dastStop struct {
	code      string
	cancelled bool
	why       string
}

func (s *dastStop) Error() string { return s.why }

type dastGuard struct {
	e         *Env
	org, scan uuid.UUID
	log       *slog.Logger

	// ctx ends when the scan is killed: every request must stop now. soft,
	// its child, also ends when the scan's window closed: the tools stop, but
	// the proxy still reports and what was found counts.
	ctx      context.Context
	kill     context.CancelCauseFunc
	soft     context.Context
	softStop context.CancelFunc
	end      chan struct{}
	endOnce  sync.Once
	done     chan struct{}

	mu    sync.Mutex
	over  bool      // no traffic any more: nothing left to kill
	until time.Time // the grant's end
	cut   bool
}

func newDASTGuard(ctx context.Context, e *Env, org, scan uuid.UUID, log *slog.Logger) *dastGuard {
	g := &dastGuard{e: e, org: org, scan: scan, log: log, end: make(chan struct{}), done: make(chan struct{})}
	g.ctx, g.kill = context.WithCancelCause(ctx)
	g.soft, g.softStop = context.WithCancel(g.ctx)
	return g
}

func (g *dastGuard) close() {
	g.endOnce.Do(func() { close(g.end) })
	<-g.done
	g.kill(nil)
	g.softStop()
}

func (g *dastGuard) trafficOver() {
	g.mu.Lock()
	g.over = true
	g.mu.Unlock()
}

func (g *dastGuard) isOver() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.over
}

func (g *dastGuard) softCut() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.cut
}

// windowEnds reports whether deadline was the grant's rather than max_minutes.
func (g *dastGuard) windowEnds(deadline time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.until.IsZero() && !g.until.After(deadline)
}

func (g *dastGuard) stop(s *dastStop) {
	if g.isOver() {
		return
	}
	g.log.Warn("dynamic scan stopped", "code", s.code, "why", s.why)
	g.kill(s)
}

// stopped says why ctx ended; nil while it hasn't.
func (g *dastGuard) stopped() *dastStop {
	if g.ctx.Err() == nil {
		return nil
	}
	cause := context.Cause(g.ctx)
	var s *dastStop
	switch {
	case errors.As(cause, &s):
		return s
	case errors.Is(cause, context.DeadlineExceeded):
		return &dastStop{code: CodeTimeout, why: "the job ran out of time"}
	}
	return &dastStop{code: dast.ErrInterrupted, why: "the worker stopped"}
}

// watch beats the heartbeat and polls until close. It goes on after the
// traffic, so the stale sweep leaves a scan alone whose results are being
// screened.
func (g *dastGuard) watch() {
	defer close(g.done)
	tick := time.NewTicker(dastPoll)
	defer tick.Stop()
	seen, beat := time.Now(), time.Now()
	stopping := g.e.dastStop.done()
	for {
		select {
		case <-g.end:
			return
		case <-stopping:
			stopping = nil
			g.stop(&dastStop{code: dast.ErrInterrupted, why: "the worker is stopping"})
			continue
		case <-tick.C:
		}
		due := time.Since(beat) >= dastBeat
		// Bounded apart from the job: a stuck query is no reason to go on.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(g.ctx), dastPollQuery)
		stop, err := g.poll(ctx, due)
		cancel()
		switch {
		case err != nil:
			g.log.Warn("dynamic scan: kill switch not readable", "err", err)
			if time.Since(seen) > dastBlind {
				g.stop(&dastStop{code: dast.ErrInterrupted, why: "the database didn't answer, so nobody could stop the scan"})
			}
			continue
		case stop != nil:
			g.stop(stop)
		}
		seen = time.Now()
		if due {
			beat = time.Now()
		}
	}
}

func (g *dastGuard) poll(ctx context.Context, beat bool) (stop *dastStop, err error) {
	over := g.isOver()
	err = g.e.Tx(ctx, g.org, func(db DB) error {
		var st string
		if err := db.QueryRow(ctx, `SELECT status FROM scan WHERE id = $1`, g.scan).Scan(&st); err != nil {
			return err
		}
		switch orchestrator.ScanStatus(st) {
		case orchestrator.Running:
		case orchestrator.Cancelled:
			stop = &dastStop{cancelled: true, code: string(orchestrator.Cancelled), why: "cancelled"}
			return nil
		default:
			// The stale sweep took this worker for dead.
			stop = &dastStop{code: dast.ErrInterrupted, why: "the scan is " + st}
			return nil
		}
		if beat {
			if _, err := db.Exec(ctx, `UPDATE scan SET heartbeat_at = now() WHERE id = $1 AND status = 'running'`, g.scan); err != nil {
				return err
			}
		}
		if over {
			return nil
		}
		grant, err := g.e.DAST.Check(ctx, db, g.scan, g.e.Now())
		if code, refused := permissionCode(err); refused {
			stop = g.refused(code)
			return nil
		}
		if err == nil {
			g.setUntil(grant.Until)
		}
		return err
	})
	return stop, err
}

// refused: a window that closed ends the scan in good order. Anything else
// (revoked, paused, changed, archived) is somebody saying stop.
func (g *dastGuard) refused(code string) *dastStop {
	g.mu.Lock()
	expired := !g.until.IsZero() && !g.e.Now().Before(g.until)
	if !expired || (code != dast.ErrOutsideWindow && code != dast.ErrNotApproved) {
		g.mu.Unlock()
		return &dastStop{code: code, why: "no longer allowed: " + code}
	}
	g.cut = true
	g.mu.Unlock()
	g.softStop()
	return nil
}

func (g *dastGuard) setUntil(t time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.until = t
}

// permission is the last check before traffic.
func (g *dastGuard) permission(ctx context.Context) (until time.Time, err error) {
	err = g.e.Tx(ctx, g.org, func(db DB) error {
		grant, err := g.e.DAST.Check(ctx, db, g.scan, g.e.Now())
		until = grant.Until
		return err
	})
	if code, refused := permissionCode(err); refused {
		return until, failDAST(code, err)
	}
	if err != nil {
		return until, failDAST(CodeInternal, err)
	}
	if !until.IsZero() && until.Sub(g.e.Now()) < time.Minute {
		return until, failDAST(dast.ErrOutsideWindow, errors.New("the window closes within a minute"))
	}
	g.setUntil(until)
	return until, nil
}

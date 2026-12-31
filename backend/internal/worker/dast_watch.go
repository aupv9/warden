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
//
// A scenario run made test data on the target and removes it only if its runner
// may end by itself (sandbox.ToolSpec.StopGrace). So a cancelled scan, one whose
// time is up and one whose worker stops wind down instead: SIGTERM, up to thirty
// seconds of teardown through the proxy, then the end. Somebody taking the
// permission away (a pause, a revoked approval, a changed or archived target)
// still kills it, also while it winds down.

// Tests shorten them.
var (
	dastPoll      = 2 * time.Second
	dastPollQuery = 4 * time.Second
	dastBeat      = 10 * time.Second
	// dastBlind is how long a scan goes on when the database doesn't answer
	// (a failover). Nobody can press the switch then either, since the API
	// uses the same database.
	dastBlind = 30 * time.Second
	// dastWind is the most a scan takes to wind down: the runner's grace, and
	// removing its container and stopping the proxy.
	dastWind = 45 * time.Second
)

// dastStop is why a scan was stopped.
type dastStop struct {
	code      string
	cancelled bool
	// kill: at once, whatever it leaves on the target.
	kill bool
	why  string
}

func (s *dastStop) Error() string { return s.why }

type dastGuard struct {
	e         *Env
	org, scan uuid.UUID
	log       *slog.Logger

	// ctx ends when the scan is killed: every request must stop now. soft,
	// its child, also ends when the scan's window closed or it winds down: the
	// tools stop, but the proxy still reports.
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
	tidy  bool      // the running tool cleans up after itself
	wound *dastStop // why the scan winds down
	limit *time.Timer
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
	g.mu.Lock()
	if g.limit != nil {
		g.limit.Stop()
	}
	g.mu.Unlock()
	g.kill(nil)
	g.softStop()
}

// cleansUp says that from here on a scan has something to clean up.
func (g *dastGuard) cleansUp() {
	g.mu.Lock()
	g.tidy = true
	g.mu.Unlock()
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

// wind stops a scan in good order, unless there is nothing to clean up.
func (g *dastGuard) wind(s *dastStop) {
	g.mu.Lock()
	tidy, first := g.tidy && !s.kill && !g.over, g.wound == nil
	if tidy && first {
		g.wound = s
		g.limit = time.AfterFunc(dastWind, func() { g.stop(s) })
	}
	g.mu.Unlock()
	switch {
	case !tidy:
		g.stop(s)
	case first:
		g.log.Info("dynamic scan winds down", "code", s.code, "why", s.why)
		g.softStop()
	}
}

// stopped says why the scan was stopped; nil if it wasn't.
func (g *dastGuard) stopped() *dastStop {
	if g.ctx.Err() == nil {
		g.mu.Lock()
		defer g.mu.Unlock()
		return g.wound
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
			g.wind(&dastStop{code: dast.ErrInterrupted, why: "the worker is stopping"})
			continue
		case <-tick.C:
		}
		due := time.Since(beat) >= dastBeat
		// Bounded apart from the job: a stuck query is no reason to go on.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(g.ctx), dastPollQuery)
		stop, err := g.poll(ctx, due)
		cancel()
		if stop != nil { // it was read, whatever failed after that
			g.wind(stop)
		}
		if err != nil {
			g.log.Warn("dynamic scan: kill switch not readable", "err", err)
			if time.Since(seen) > dastBlind {
				g.stop(&dastStop{code: dast.ErrInterrupted, kill: true, why: "the database didn't answer, so nobody could stop the scan"})
			}
			continue
		}
		seen = time.Now()
		if due {
			beat = time.Now()
		}
	}
}

// poll asks whether the scan may go on, and beats. stop holds also next to an
// error.
func (g *dastGuard) poll(ctx context.Context, beat bool) (stop *dastStop, err error) {
	err = g.e.Tx(ctx, g.org, func(db DB) error {
		var err error
		if stop, err = g.ask(ctx, db); err != nil || !beat {
			return err
		}
		// Last, since it locks the scan's row: revoking an approval or archiving
		// a target locks the target first and its scans after, and a deadlock
		// would undo that. A cancelled scan beats until it is settled, so that
		// its target isn't free while it still cleans up there.
		_, err = db.Exec(ctx, `UPDATE scan SET heartbeat_at = now()
			WHERE id = $1 AND status IN ('running', 'cancelled') AND heartbeat_at IS NOT NULL`, g.scan)
		return err
	})
	return stop, err
}

// ask reads whether the scan may go on, and locks no scan.
func (g *dastGuard) ask(ctx context.Context, db DB) (stop *dastStop, err error) {
	over := g.isOver()
	var st, code string
	if err := db.QueryRow(ctx, `SELECT status, coalesce(error_code, '') FROM scan WHERE id = $1`, g.scan).Scan(&st, &code); err != nil {
		return nil, err
	}
	switch orchestrator.ScanStatus(st) {
	case orchestrator.Running:
	case orchestrator.Cancelled:
		// Revoking an approval and archiving a target cancel their scans too:
		// the former leaves its code, the latter fails the check below.
		stop = &dastStop{cancelled: true, code: string(orchestrator.Cancelled), kill: code != "", why: "cancelled"}
		if over || stop.kill {
			return stop, nil
		}
		if _, err := g.e.DAST.Check(ctx, db, g.scan, g.e.Now()); err != nil {
			code, refused := permissionCode(err)
			if !refused {
				// The database's trouble is no "no": the next polls ask again,
				// and dastWind and dastBlind bound the rest.
				return stop, err
			}
			stop.kill = !g.expired(code)
		}
		return stop, nil
	default:
		// The stale sweep took this worker for dead.
		return &dastStop{code: dast.ErrInterrupted, kill: true, why: "the scan is " + st}, nil
	}
	if over {
		return nil, nil
	}
	grant, err := g.e.DAST.Check(ctx, db, g.scan, g.e.Now())
	if code, refused := permissionCode(err); refused {
		return g.refused(code), nil
	}
	if err == nil {
		g.setUntil(grant.Until)
	}
	return nil, err
}

// refused: a window that closed ends the scan in good order. Anything else
// (revoked, paused, changed, archived) is somebody saying stop.
func (g *dastGuard) refused(code string) *dastStop {
	if !g.expired(code) {
		return &dastStop{code: code, kill: true, why: "no longer allowed: " + code}
	}
	g.mu.Lock()
	g.cut = true
	g.mu.Unlock()
	g.softStop()
	return nil
}

// expired: the refusal is only the grant running out.
func (g *dastGuard) expired(code string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.until.IsZero() && !g.e.Now().Before(g.until) && (code == dast.ErrOutsideWindow || code == dast.ErrNotApproved)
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

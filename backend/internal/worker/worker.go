// Package worker defines the background jobs (River, Postgres-backed). Scans run
// on the "scan" queue, dynamic scans on "dast"; notifications and sweeps on
// "default".
package worker

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"

	"github.com/aupv9/warden/backend/internal/scan/orchestrator"
)

const (
	QueueScan = "scan"
	// How long River keeps finished jobs (see Config).
	CompletedJobRetention = 7 * 24 * time.Hour
	CancelledJobRetention = 7 * 24 * time.Hour
	DiscardedJobRetention = 30 * 24 * time.Hour
	// MaxScanAttempts: a scan whose worker died is retried exactly once.
	MaxScanAttempts = 2
)

var errNoEnv = river.JobCancel(errors.New("worker has no job environment"))

// ScanArgs is enqueued by the API on scan start. Field names and JSON are a
// contract with the API: keep them stable.
type ScanArgs struct {
	orchestrator.Job
}

func (ScanArgs) Kind() string { return "run_scan" }

func (ScanArgs) InsertOpts() river.InsertOpts {
	return river.InsertOpts{Queue: QueueScan, MaxAttempts: MaxScanAttempts}
}

type ScanWorker struct {
	river.WorkerDefaults[ScanArgs]
	Env        *Env
	MaxRuntime time.Duration
}

func (w *ScanWorker) Timeout(*river.Job[ScanArgs]) time.Duration { return w.MaxRuntime }

func (w *ScanWorker) Work(ctx context.Context, job *river.Job[ScanArgs]) error {
	if w.Env == nil {
		return errNoEnv
	}
	defer kickDispatch(ctx) // scan.finished, auto-assign and reopen events
	return w.Env.RunScan(ctx, job.Args.Job, job.Attempt)
}

type PurgeExpiredSourcesArgs struct{}

func (PurgeExpiredSourcesArgs) Kind() string { return "purge_expired_sources" }

type PurgeExpiredSourcesWorker struct {
	river.WorkerDefaults[PurgeExpiredSourcesArgs]
	Env *Env
}

func (w PurgeExpiredSourcesWorker) Work(ctx context.Context, _ *river.Job[PurgeExpiredSourcesArgs]) error {
	if w.Env == nil {
		return errNoEnv
	}
	return w.Env.PurgeExpiredSources(ctx)
}

type ReopenExpiredRiskAcceptedArgs struct{}

func (ReopenExpiredRiskAcceptedArgs) Kind() string { return "reopen_expired_risk_accepted" }

type ReopenExpiredRiskAcceptedWorker struct {
	river.WorkerDefaults[ReopenExpiredRiskAcceptedArgs]
	Env *Env
}

func (w ReopenExpiredRiskAcceptedWorker) Work(ctx context.Context, _ *river.Job[ReopenExpiredRiskAcceptedArgs]) error {
	if w.Env == nil {
		return errNoEnv
	}
	defer kickDispatch(ctx) // issue.reopened events
	return w.Env.ReopenExpiredRiskAccepted(ctx)
}

// HourlyAt fires once an hour at the given minute.
type HourlyAt int

func (m HourlyAt) Next(now time.Time) time.Time {
	next := now.Truncate(time.Hour).Add(time.Duration(m) * time.Minute)
	if !next.After(now) {
		next = next.Add(time.Hour)
	}
	return next
}

type Options struct {
	ScanTimeout time.Duration
	ScanSlots   int
	// DASTSlots dynamic scans run at once on queue dast; 0: none.
	DASTSlots int
	// DASTMaxMinutes is dast.max_minutes, which sizes run_dast's timeout.
	DASTMaxMinutes int
	// Queues this worker takes jobs from (worker.queues); empty: all.
	Queues []string
	// Env runs the jobs. Without it (queue plumbing tests) every job is
	// cancelled and no periodic job is scheduled.
	Env *Env
}

// Config builds the River configuration. ScanSlots=0 gives an insert-only
// client (the API enqueues scans but doesn't run them).
func Config(opts Options) (*river.Config, error) {
	cfg := &river.Config{
		// River's defaults delete completed and cancelled jobs after 24 hours and
		// discarded ones after 7 days. A discarded job is the only record of work
		// that failed every attempt (a scan whose worker died twice, an org whose
		// dispatch keeps failing), so it is kept a month for whoever investigates;
		// completed and cancelled jobs a week, to see what ran around an incident.
		// Set explicitly so a River upgrade can't change them silently.
		CompletedJobRetentionPeriod: CompletedJobRetention,
		CancelledJobRetentionPeriod: CancelledJobRetention,
		DiscardedJobRetentionPeriod: DiscardedJobRetention,
	}
	if opts.ScanSlots <= 0 {
		return cfg, nil
	}
	workers := river.NewWorkers()
	river.AddWorker(workers, &ScanWorker{Env: opts.Env, MaxRuntime: opts.ScanTimeout + finalizeTimeout + time.Minute})
	river.AddWorker(workers, PurgeExpiredSourcesWorker{Env: opts.Env})
	river.AddWorker(workers, ReopenExpiredRiskAcceptedWorker{Env: opts.Env})
	river.AddWorker(workers, DispatchNotificationsWorker{Env: opts.Env})
	river.AddWorker(workers, SLADigestWorker{Env: opts.Env})
	river.AddWorker(workers, LoadVulnIntelWorker{Env: opts.Env})
	river.AddWorker(workers, MatchMaliciousWorker{Env: opts.Env})
	river.AddWorker(workers, SendWebhooksWorker{Env: opts.Env})
	river.AddWorker(workers, PruneWebhookDeliveriesWorker{Env: opts.Env})
	river.AddWorker(workers, PruneNotificationsWorker{Env: opts.Env})
	river.AddWorker(workers, TestRulesWorker{Env: opts.Env})
	river.AddWorker(workers, PruneRuleTestsWorker{Env: opts.Env})
	// Every worker knows every kind, whatever its queues: River's leader, any
	// one of them, discards stuck jobs of a kind it doesn't know, and asks a
	// kind's worker for its timeout before it calls a job stuck. A dynamic
	// scan taken for stuck is discarded, never run again (MaxAttempts 1); the
	// stale sweep settles its row.
	river.AddWorker(workers, &DASTWorker{Env: opts.Env, MaxRuntime: DASTTimeout(max(opts.DASTMaxMinutes, 1))})
	river.AddWorker(workers, TestDASTCredentialWorker{Env: opts.Env})
	river.AddWorker(workers, SweepDASTWorker{Env: opts.Env})
	cfg.Workers = workers
	cfg.Queues = map[string]river.QueueConfig{}
	for queue, slots := range map[string]int{QueueScan: opts.ScanSlots, QueueDAST: opts.DASTSlots, river.QueueDefault: 10} {
		if slots > 0 && (len(opts.Queues) == 0 || slices.Contains(opts.Queues, queue)) {
			cfg.Queues[queue] = river.QueueConfig{MaxWorkers: slots}
		}
	}
	if len(cfg.Queues) == 0 {
		return nil, errors.New("worker.queues leaves this worker without a queue (dast needs dast.enabled)")
	}
	// Must exceed the job's runtime, or a running scan would be "rescued" and run twice.
	cfg.RescueStuckJobsAfter = opts.ScanTimeout + finalizeTimeout + 10*time.Minute
	if opts.Env == nil {
		return cfg, nil
	}
	cfg.PeriodicJobs = []*river.PeriodicJob{
		river.NewPeriodicJob(river.PeriodicInterval(10*time.Minute),
			func() (river.JobArgs, *river.InsertOpts) { return PurgeExpiredSourcesArgs{}, nil },
			&river.PeriodicJobOpts{ID: "purge_expired_sources", RunOnStart: true}),
		river.NewPeriodicJob(HourlyAt(15),
			func() (river.JobArgs, *river.InsertOpts) { return ReopenExpiredRiskAcceptedArgs{}, nil },
			&river.PeriodicJobOpts{ID: "reopen_expired_risk_accepted"}),
		river.NewPeriodicJob(river.PeriodicInterval(time.Minute),
			func() (river.JobArgs, *river.InsertOpts) { return DispatchNotificationsArgs{}, nil },
			&river.PeriodicJobOpts{ID: "dispatch_notifications", RunOnStart: true}),
		river.NewPeriodicJob(DailyAt(opts.Env.DigestHour),
			func() (river.JobArgs, *river.InsertOpts) { return SLADigestArgs{}, nil },
			&river.PeriodicJobOpts{ID: "sla_digest"}),
		// Cheap when nothing changed (a hash per feed file); the mirror is
		// synced on its own schedule (intel.go).
		river.NewPeriodicJob(river.PeriodicInterval(time.Hour),
			func() (river.JobArgs, *river.InsertOpts) { return LoadVulnIntelArgs{}, nil },
			&river.PeriodicJobOpts{ID: "load_vuln_intel", RunOnStart: true}),
		river.NewPeriodicJob(river.PeriodicInterval(time.Minute),
			func() (river.JobArgs, *river.InsertOpts) { return SendWebhooksArgs{}, nil },
			&river.PeriodicJobOpts{ID: "send_webhooks", RunOnStart: true}),
		river.NewPeriodicJob(HourlyAt(45),
			func() (river.JobArgs, *river.InsertOpts) { return PruneWebhookDeliveriesArgs{}, nil },
			&river.PeriodicJobOpts{ID: "prune_webhook_deliveries"}),
		river.NewPeriodicJob(HourlyAt(50),
			func() (river.JobArgs, *river.InsertOpts) { return PruneNotificationsArgs{}, nil },
			&river.PeriodicJobOpts{ID: "prune_notifications"}),
		river.NewPeriodicJob(HourlyAt(55),
			func() (river.JobArgs, *river.InsertOpts) { return PruneRuleTestsArgs{}, nil },
			&river.PeriodicJobOpts{ID: "prune_rule_tests"}),
		river.NewPeriodicJob(river.PeriodicInterval(time.Minute),
			func() (river.JobArgs, *river.InsertOpts) { return SweepDASTArgs{}, nil },
			&river.PeriodicJobOpts{ID: "sweep_dast", RunOnStart: true}),
	}
	return cfg, nil
}

// NewClient builds the River client. Pass Options{} with ScanSlots=0 for an
// insert-only client.
func NewClient(pool *pgxpool.Pool, opts Options) (*river.Client[pgx.Tx], error) {
	cfg, err := Config(opts)
	if err != nil {
		return nil, err
	}
	return river.NewClient(riverpgxv5.New(pool), cfg)
}

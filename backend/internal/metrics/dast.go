package metrics

import "github.com/prometheus/client_golang/prometheus"

// Dynamic scans. Reasons and codes are Warden's own (dast.Block*, dast.Cut*,
// dast.Err*); a proxy or a target can't add a series.
var (
	dastRequests = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "warden_dast_requests_total",
		Help: "Requests egress proxies forwarded to targets.",
	})
	dastBlocked = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "warden_dast_blocked_requests_total",
		Help: "Requests egress proxies refused, by reason (client, origin, scope, address, budget, request).",
	}, []string{"reason"})
	dastHalts = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "warden_dast_halts_total",
		Help: "Dynamic scans whose traffic ended early, by reason: a limit (max_requests, max_minutes, window_closed), the target (target_errors, auth_lost), or an error code.",
	}, []string{"reason"})
	dastTraffic = prometheus.NewHistogram(prometheus.HistogramOpts{
		Name:    "warden_dast_traffic_seconds",
		Help:    "How long a dynamic scan's egress proxy was open.",
		Buckets: []float64{30, 60, 300, 900, 1800, 3600, 7200, 14400},
	})
	dastSchedules = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "warden_dast_scheduled_runs_total",
		Help: "Scheduled dynamic scans that came due, by outcome (started, refused).",
	}, []string{"outcome"})
	dastStale = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "warden_dast_stale_scans_total",
		Help: "Dynamic scans failed because their worker stopped reporting, or none picked them up for a day.",
	})
)

func init() {
	Registry.MustRegister(dastRequests, dastBlocked, dastHalts, dastTraffic, dastSchedules, dastStale)
}

var (
	dastBlockReasons = []string{"client", "origin", "scope", "address", "budget", "request"}
	dastHaltReasons  = []string{
		"max_requests", "max_minutes", "window_closed", "target_errors", "auth_lost",
		"DAST_NOT_VERIFIED", "DAST_NOT_APPROVED", "DAST_OUTSIDE_WINDOW", "DAST_PAUSED", "DAST_DISABLED", "DAST_AUTH_FAILED",
		"DAST_TARGET_UNREACHABLE", "DAST_TARGET_BLOCKED", "DAST_TARGET_TLS", "DAST_EGRESS_FAILED", "INTERRUPTED",
	}
)

// DASTTraffic records what one scan's proxy reported and how long it was open.
func DASTTraffic(requests int64, blocked map[string]int64, seconds float64) {
	dastRequests.Add(float64(max(requests, 0)))
	for reason, n := range blocked {
		dastBlocked.WithLabelValues(bounded(reason, dastBlockReasons)).Add(float64(max(n, 0)))
	}
	dastTraffic.Observe(seconds)
}

// DASTHalted records why a scan's traffic ended early.
func DASTHalted(reason string) {
	dastHalts.WithLabelValues(bounded(reason, dastHaltReasons)).Inc()
}

// DASTScheduled records a schedule that came due.
func DASTScheduled(started bool) {
	outcome := "refused"
	if started {
		outcome = "started"
	}
	dastSchedules.WithLabelValues(outcome).Inc()
}

// DASTStale records n scans the stale sweep failed.
func DASTStale(n int) { dastStale.Add(float64(n)) }

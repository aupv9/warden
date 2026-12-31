package worker

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/aupv9/warden/backend/internal/config"
	"github.com/aupv9/warden/backend/internal/db"
	"github.com/aupv9/warden/backend/internal/notify"
	"github.com/aupv9/warden/backend/internal/registry"
	"github.com/aupv9/warden/backend/internal/scan/archpath"
	"github.com/aupv9/warden/backend/internal/scan/orchestrator"
	"github.com/aupv9/warden/backend/internal/scan/redact"
	"github.com/aupv9/warden/backend/internal/scan/results"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	"github.com/aupv9/warden/backend/internal/scan/sandbox/kube"
	"github.com/aupv9/warden/backend/internal/scan/zipcheck"
	"github.com/aupv9/warden/backend/internal/webhook"
)

// DB is what job code may do inside a transaction.
type DB = results.DB

// TxFunc runs fn in one transaction scoped to orgID for RLS (db.WithOrg). The
// worker connects as warden_app, so every org's work happens inside its own
// scope; uuid.Nil leaves app.org_id unset (only organization is readable).
type TxFunc func(ctx context.Context, orgID uuid.UUID, fn func(DB) error) error

// PoolTx is the production TxFunc.
func PoolTx(pool *pgxpool.Pool) TxFunc {
	return func(ctx context.Context, orgID uuid.UUID, fn func(DB) error) error {
		return db.WithOrg(ctx, pool, orgID, func(tx pgx.Tx) error { return fn(tx) })
	}
}

// Store is the object storage the worker needs (storage.Client).
type Store interface {
	Download(ctx context.Context, key, dest string) error
	Delete(ctx context.Context, key string) error
	// Put stores an artifact Warden produced (SBOMs).
	Put(ctx context.Context, key string, body []byte, sha256Hex, contentType string) error
}

// Sandbox runs scanner containers: DockerSandbox (sandbox.Run /
// sandbox.Kill) or kube.Backend, per scan.sandbox_backend.
type Sandbox interface {
	Run(ctx context.Context, spec sandbox.ToolSpec, c sandbox.RunConfig) sandbox.ToolRun
	Kill(scanID, tool string)
}

type DockerSandbox struct{}

func (DockerSandbox) Run(ctx context.Context, spec sandbox.ToolSpec, c sandbox.RunConfig) sandbox.ToolRun {
	return sandbox.Run(ctx, spec, c)
}
func (DockerSandbox) Kill(scanID, tool string) { sandbox.Kill(scanID, tool) }
func (DockerSandbox) StartEgress(ctx context.Context, spec sandbox.EgressSpec) (sandbox.EgressProc, error) {
	return sandbox.StartEgress(ctx, spec)
}
func (DockerSandbox) Reserved(ctx context.Context, network string) ([]netip.Addr, error) {
	return sandbox.Reserved(ctx, network)
}

type Settings struct {
	ScratchDir  string // absolute; per-scan directories are created under it
	MirrorDir   string // absolute; offline scanner data
	Runtime     string // runsc, or runc for local development
	Images      map[string]string
	HMACMaster  []byte
	GuardRatio  float64
	ScanTimeout time.Duration
	// SourceRetention: uploaded objects of finished scans older than this are deleted.
	SourceRetention time.Duration
	// AbandonUploadAfter: pending_upload scans older than this are cancelled.
	AbandonUploadAfter time.Duration
	// StuckAfter: queued/running scans older than this lose their source too.
	StuckAfter time.Duration
	// PublicBaseURL prefixes links in notification emails (validated).
	PublicBaseURL string
	// DigestHour is the UTC hour of the daily SLA digest.
	DigestHour int
	// Limits are the archive limits (scan.upload_max_mb, unzip_max_mb,
	// unzip_max_files) and the image and history ones.
	Limits orchestrator.Limits
	// SBOMRetention: stored SBOMs are deleted this long after their scan.
	SBOMRetention time.Duration
	// Webhooks configure webhook delivery (webhooks.go).
	Webhooks WebhookSettings
	// Registry configures image pulls (registry.go).
	Registry RegistrySettings
	// NotifyRetention: how long in-app notifications are kept (prune_notifications).
	NotifyRetention notify.Retention
	// DASTSandbox is what the preflight checks for dynamic scans (preflight_dast.go).
	DASTSandbox DASTSandbox
}

// Env is everything the jobs need; tests substitute fakes.
type Env struct {
	Tx      TxFunc
	Store   Store
	Sandbox Sandbox
	// Kube is the kubernetes backend (also Sandbox), nil with docker: the
	// preflight and the readiness check use it.
	Kube *kube.Backend
	// Mailer sends notification email; nil disables email.
	Mailer notify.Sender
	Settings
	// DAST runs dynamic scans (dast.go).
	DAST     DASTSettings
	dastStop stopSignal
	Now      func() time.Time
	Log      *slog.Logger
}

const (
	abandonUploadAfter = time.Hour
	// Generous so a long queue doesn't lose sources; the retention sweep still
	// bounds how long an upload can outlive a crashed worker.
	stuckAfter = 24 * time.Hour
)

// NewEnv builds the production environment from configuration.
func NewEnv(cfg *config.Config, pool *pgxpool.Pool, store Store, log *slog.Logger) (*Env, error) {
	s := cfg.Scan
	master := []byte(s.HMACKey.Reveal())
	if len(master) < redact.MinKeyBytes {
		return nil, fmt.Errorf("WARDEN_SCAN__HMAC_KEY must be at least %d bytes", redact.MinKeyBytes)
	}
	scratch, err := filepath.Abs(s.ScratchDir)
	if err != nil {
		return nil, err
	}
	mirror, err := filepath.Abs(s.MirrorDir)
	if err != nil {
		return nil, err
	}
	if missing := cfg.MissingImages(); len(missing) > 0 {
		if cfg.App.Env == config.EnvProd {
			return nil, fmt.Errorf("config: app.env=prod: no image for scanners %s; set WARDEN_SCAN__IMAGES", strings.Join(missing, ", "))
		}
		log.Warn("no scanner image configured; these tools will fail", "tools", missing)
	}
	var sb Sandbox = DockerSandbox{}
	var kb *kube.Backend
	if s.SandboxBackend == "kubernetes" {
		if kb, err = newKube(cfg, log); err != nil {
			return nil, err
		}
		sb = kb
	} else if s.SandboxRuntime != "runsc" {
		log.Warn("scanner sandbox is not gVisor (runsc); acceptable for local development only", "runtime", s.SandboxRuntime)
	}
	m := cfg.SMTP
	base, err := notify.BaseURL(m.PublicBaseURL)
	if err != nil {
		return nil, fmt.Errorf("WARDEN_SMTP__PUBLIC_BASE_URL: %w", err)
	}
	mailer, err := notify.NewSMTP(notify.SMTPConfig{Host: m.Host, Port: m.Port, From: m.From,
		Username: m.Username, Password: m.Password.Reveal(), ImplicitTLS: m.ImplicitTLS})
	if err != nil {
		return nil, fmt.Errorf("smtp: %w", err)
	}
	keys, err := cfg.Keyring()
	if err != nil {
		return nil, err
	}
	if keys == nil {
		log.Info("no secrets.key: webhooks and registry credentials are unavailable; existing webhooks aren't sent")
	}
	if len(cfg.Registry.AllowHosts) > 0 {
		log.Warn("registry.allow_hosts may be pulled from over http and at private addresses; for development only",
			"hosts", []string(cfg.Registry.AllowHosts))
	}
	platform, err := registry.ParsePlatform(s.PullPlatform)
	if err != nil {
		return nil, fmt.Errorf("scan.pull_platform: %w", err)
	}
	pulls := RegistrySettings{Keys: keys, Platform: platform,
		Client: registry.NewClient(registry.Options{AllowHosts: cfg.Registry.AllowHosts})}
	if len(cfg.Webhook.AllowHosts) > 0 {
		log.Warn("webhook.allow_hosts may be reached over http and at private addresses; for development only",
			"hosts", []string(cfg.Webhook.AllowHosts))
	}
	hooks := WebhookSettings{Keys: keys, FailureLimit: cfg.Webhook.FailureLimit,
		Client: webhook.NewClient(webhook.Policy{AllowHosts: cfg.Webhook.AllowHosts}, webhook.ClientOptions{})}
	dyn, err := newDASTSettings(cfg, keys, sb, log)
	if err != nil {
		return nil, err
	}
	return &Env{
		DAST: dyn,
		Tx:   PoolTx(pool), Store: store, Sandbox: sb, Kube: kb, Mailer: mailer, Now: time.Now, Log: log,
		Settings: Settings{
			ScratchDir: scratch, MirrorDir: mirror, Runtime: s.SandboxRuntime, Images: s.Images,
			HMACMaster: master, GuardRatio: s.AutocloseGuardRatio, ScanTimeout: s.Timeout,
			SourceRetention: s.SourceRetention, AbandonUploadAfter: abandonUploadAfter, StuckAfter: stuckAfter,
			PublicBaseURL: base, DigestHour: m.DigestHour, Limits: ScanLimits(s), SBOMRetention: s.SBOMRetention,
			Webhooks:        hooks,
			Registry:        pulls,
			NotifyRetention: notify.Retention{Read: cfg.Notify.ReadRetention, Unread: cfg.Notify.UnreadRetention},
			DASTSandbox:     dastSandbox(cfg),
		},
	}, nil
}

// newKube connects the kubernetes backend (scan.sandbox_backend=kubernetes).
// What a run may send into a Pod is bounded by the largest input any scan
// kind accepts, plus the HMAC key and a rules file; the entry bound can't
// refuse a tree zipcheck accepted (each file brings at most one directory
// per level of its path).
func newKube(cfg *config.Config, log *slog.Logger) (*kube.Backend, error) {
	s, k := cfg.Scan, cfg.Scan.Kube
	dastNamespace := ""
	if dastSandbox(cfg).Enabled {
		dastNamespace = cfg.DAST.KubeNamespace
	}
	// A pulled image's tarball is at most PullMaxMB plus registry.TarOverhead
	// (well under the 2 MiB of slack). An import's screening file is at most
	// the imported file's size: each string in it is a JSON string of the
	// file, cleaned and capped, written once.
	maxMB := max(s.UnzipMaxMB, s.ImageUploadMaxMB, s.HistoryUploadMaxMB, s.PullMaxMB, s.ImportMaxMB)
	b, err := kube.New(kube.Config{
		Namespace: k.Namespace, RuntimeClass: k.RuntimeClass, MirrorPVC: k.MirrorPVC, IOImage: k.IOImage,
		MaxInputBytes:   int64(maxMB)<<20 + 2<<20,
		MaxInputEntries: s.UnzipMaxFiles*(archpath.MaxPathDepth+1) + 16,
		DASTNamespace:   dastNamespace,
	}, k.Kubeconfig, log)
	if err != nil {
		return nil, fmt.Errorf("scan.kube: %w", err)
	}
	if k.RuntimeClass == "" {
		log.Warn("scan.kube.runtime_class is empty: scanner pods use the cluster's default runtime, not gVisor; acceptable for local development only")
	}
	if k.MirrorPVC == "" {
		log.Warn("scan.kube.mirror_pvc is empty: scanners get an empty /data and those that need the mirror fail")
	}
	if k.Kubeconfig != "" {
		log.Warn("scan.kube.kubeconfig is set: for development only")
	}
	return b, nil
}

// ScanLimits maps the archive settings onto the checks: the archive itself
// may be as large as an upload, its content as large as unzip_max_mb.
func ScanLimits(s config.ScanSection) orchestrator.Limits {
	return orchestrator.Limits{Zip: zipcheck.Limits{
		MaxZipBytes: int64(s.UploadMaxMB) << 20, MaxTotalBytes: int64(s.UnzipMaxMB) << 20, MaxEntries: s.UnzipMaxFiles,
	}, ImageMaxBytes: int64(s.ImageUploadMaxMB) << 20,
		HistoryMaxBytes: int64(s.HistoryUploadMaxMB) << 20, HistoryMaxCommits: s.HistoryMaxCommits,
		PullMaxBytes: int64(s.PullMaxMB) << 20, ImportMaxBytes: int64(s.ImportMaxMB) << 20}
}

// OrgKey derives the organization's secret-fingerprint key from the master key:
// HMAC-SHA256(master, label || org_id), hex-encoded (64 bytes). Keys differ per
// org, so identical secrets in two orgs don't correlate, and nothing per-org has
// to be stored.
func OrgKey(master []byte, orgID string) ([]byte, error) {
	if len(master) < redact.MinKeyBytes {
		return nil, errors.New("HMAC master key too short")
	}
	if _, err := uuid.Parse(orgID); err != nil {
		return nil, fmt.Errorf("org id: %w", err)
	}
	m := hmac.New(sha256.New, master)
	m.Write([]byte("warden/org-secret-key/v1\x00" + orgID))
	return []byte(hex.EncodeToString(m.Sum(nil))), nil
}

var imageRef = regexp.MustCompile(`^(?:[^@]*/)?[^/@:]+(?::([^@/]+))?@(sha256:[0-9a-f]{64})$`)

// imageInfo returns the tag (as the tool version, may be empty) and digest of a
// digest-pinned image reference.
func imageInfo(ref string) (version, digest string) {
	m := imageRef.FindStringSubmatch(ref)
	if m == nil {
		return "", ""
	}
	return m[1], m[2]
}

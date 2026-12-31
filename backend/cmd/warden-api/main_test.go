package main

import (
	"log/slog"
	"testing"
	"time"

	"go.uber.org/fx"

	"github.com/aupv9/warden/backend/internal/config"
)

// The dependency graph is complete (no constructor runs, so no database is needed).
func TestAppGraph(t *testing.T) {
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.ValidateApp(appOptions(cfg)); err != nil {
		t.Fatal(err)
	}
	sc := ServiceConfig(cfg, slog.New(slog.DiscardHandler))
	if sc.UploadMaxBytes != int64(cfg.Scan.UploadMaxMB)<<20 || sc.UploadURLTTL != 15*time.Minute || sc.Limits.ScanTimeoutMinutes != 30 ||
		len(sc.RequireMFARoles) != 2 || sc.RequireMFARoles[0] != "org_admin" || sc.ImportMaxBytes != 50<<20 {
		t.Fatalf("%+v", sc)
	}
	if d := sc.DAST; d.Enabled || d.Verifier == nil || d.Caps != cfg.DASTCaps() || d.Caps.RPS == 0 || d.RateLimitPerHour != cfg.DAST.RateLimitPerHour {
		t.Fatalf("%+v", d)
	}
}

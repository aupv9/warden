package orchestrator

import (
	"context"
	"log/slog"

	"github.com/aupv9/warden/backend/internal/domain/coverage"
	"github.com/aupv9/warden/backend/internal/scan/reach"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
	"github.com/aupv9/warden/backend/internal/scan/trivyjson"
)

// dependencyContext adds to Trivy's findings what ranks them: whether the
// package is a direct dependency, what brings it in, and in a source scan
// whether the project's code imports it. Findings stay as they are when any of
// it can't be told.
//
// skipped is what the upload check left out of src (every file, zipcheck's
// Result.Skipped); nil when it isn't known, and then no package is said to be
// not imported: an excluded directory may be the one that imports it.
func dependencyContext(ctx context.Context, job Job, srcDir, rootDir string, skipped []coverage.Skip, fs []sarif.Finding, rep *trivyjson.Report) {
	rep.Annotate(fs)
	if job.kind() != KindSource {
		return
	}
	if err := reach.Annotate(ctx, srcDir, rootDir, skipped, fs, rep.Packages); err != nil {
		slog.Warn("cannot read the source for imports", "scan_id", job.ScanID, "err", err)
	}
}

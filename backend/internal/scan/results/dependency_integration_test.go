//go:build integration

package results_test

import (
	"context"
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

// Dependency and reachability only rank: whatever they say, an issue has the
// same severity, status and due date, and the scan the same outcome (which is
// all the gate reads). A later scan replaces them, and nothing else.
func TestDependencyContextOnlyRanks(t *testing.T) {
	contexts := []struct{ dependency, reachability string }{{"", ""}, {"direct", "imported"}, {"direct", "not_imported"}, {"indirect", ""}}
	findings := func(shift int) map[string][]sarif.Finding {
		var fs []sarif.Finding
		for i := range contexts {
			c := contexts[(i+shift)%len(contexts)]
			f := fnd("trivy", "CVE-x", "package-lock.json", "high", "")
			f.PackageName, f.PackageVersion = fmt.Sprintf("p%d", i), "1.0.0"
			f.Dependency, f.Reachability = c.dependency, c.reachability
			if c.dependency != "" {
				f.DependencyPath = []string{"a@1", f.PackageName + "@1.0.0"}
			}
			fs = append(fs, f)
		}
		return map[string][]sarif.Finding{"trivy": fs}
	}
	f := newFixture(t)
	read := func() (fixed, ranks []string) {
		ownerTx(t, f.org, func(tx pgx.Tx) error {
			rows, err := tx.Query(context.Background(), `SELECT concat_ws(' ', severity, status, due_at - created_at, assignee_id),
				concat_ws(' ', coalesce(dependency, '-'), coalesce(reachability, '-'), array_to_string(dependency_path, '>'))
				FROM issue WHERE project_id = $1 ORDER BY package_name`, f.project)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var a, b string
				if err := rows.Scan(&a, &b); err != nil {
					return err
				}
				fixed, ranks = append(fixed, a), append(ranks, b)
			}
			return rows.Err()
		})
		return
	}
	_, err := f.process(f.scan("trivy"), ok("trivy"), findings(0))
	if err != nil {
		t.Fatal(err)
	}
	fixed, ctxs := read()
	if len(fixed) != len(contexts) || !strings.HasPrefix(fixed[0], "high open ") {
		t.Fatal(fixed)
	}
	for _, x := range fixed {
		if x != fixed[0] {
			t.Errorf("%q, not %q like without a dependency context", x, fixed[0])
		}
	}
	if want := []string{"- - ", "direct imported a@1>p1@1.0.0", "direct not_imported a@1>p2@1.0.0", "indirect - a@1>p3@1.0.0"}; !same(ctxs, want) {
		t.Fatalf("%q", ctxs)
	}

	// The same scan twice, then with the contexts moved around.
	again, err := f.process(f.scan("trivy"), ok("trivy"), findings(0))
	if err != nil {
		t.Fatal(err)
	}
	moved, err := f.process(f.scan("trivy"), ok("trivy"), findings(1))
	if err != nil {
		t.Fatal(err)
	}
	if again.Stats != moved.Stats || !maps.Equal(again.ToolCounts, moved.ToolCounts) {
		t.Errorf("the outcome depends on the context: %+v, %+v", again.Stats, moved.Stats)
	}
	after, ctxs := read()
	if !same(after, fixed) {
		t.Errorf("changed from %q to %q", fixed, after)
	}
	if strings.TrimSpace(ctxs[3]) != "- -" || !strings.HasPrefix(ctxs[0], "direct imported") {
		t.Errorf("not replaced: %q", ctxs)
	}
}

func same(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if strings.TrimSpace(a[i]) != strings.TrimSpace(b[i]) {
			return false
		}
	}
	return true
}

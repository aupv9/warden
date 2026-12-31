//go:build integration

package worker

import (
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/domain/coverage"
	st "github.com/aupv9/warden/backend/internal/scan/scantest"
)

// The worker's own way with Joern, from the job to the database: a scan that
// asks for it without an image isn't clean but partial, and only a run that read
// everything fixes its issue.
func TestJoernEndToEnd(t *testing.T) {
	it := newITest(t)
	it.env.GuardRatio = 1
	const rule = "wdn.flow.python.command-injection"
	report := func(found bool, said st.M) st.M {
		results := []any{}
		if found {
			at := st.M{"physicalLocation": st.M{"artifactLocation": st.M{"uri": "app/a.py"}, "region": st.M{"startLine": 1}}}
			results = append(results, st.M{"ruleId": rule, "level": "error", "message": st.M{"text": "m"}, "locations": []any{at}})
		}
		return st.M{"version": "2.1.0", "runs": []any{st.M{"results": results, "properties": st.M{"warden": said},
			"tool": st.M{"driver": st.M{"name": "warden-flow", "rules": []any{st.M{"id": rule, "properties": st.M{"tags": []any{"CWE-78"}}}}}}}}}
	}
	python := func(files, analyzed int, complete bool) st.M {
		return st.M{"languages": []any{st.M{"name": "python", "files": files, "analyzed": analyzed, "complete": complete}}}
	}
	opengrep := st.Doc([]any{}, st.M{"id": "data.rules.r1"})
	scan := func(joern st.M, tools ...string) uuid.UUID {
		t.Helper()
		it.sb.docs = map[string]st.M{"opengrep": opengrep, "joern": joern}
		return it.sourceScan(tools...)
	}
	expect := func(what string, id uuid.UUID, scanStatus, toolStatus, issue string) {
		t.Helper()
		var s, r, i string
		it.one(fmt.Sprintf(`SELECT status, coalesce((SELECT status::text FROM scan_tool_run WHERE scan_id = scan.id AND tool = 'joern'), '-'),
			coalesce((SELECT status::text FROM issue WHERE project_id = scan.project_id AND tool = 'joern'), '-') FROM scan WHERE id = '%s'`, id), &s, &r, &i)
		if got, want := strings.Join([]string{s, r, i}, " "), strings.Join([]string{scanStatus, toolStatus, issue}, " "); got != want {
			t.Fatalf("%s: %s, want %s", what, got, want)
		}
	}

	id := scan(report(true, python(1, 1, true)), "opengrep", "joern")
	expect("no image", id, "partial", "failed", "-")
	var msg string
	it.one(fmt.Sprintf(`SELECT error FROM scan_tool_run WHERE scan_id = '%s' AND tool = 'joern'`, id), &msg)
	if msg != errNoImage {
		t.Fatal(msg)
	}

	it.env.Images = maps.Clone(testImages)
	it.env.Images["joern"] = "ghcr.io/aupv9/warden-joern:v1@sha256:" + strings.Repeat("d", 64)
	id = scan(report(true, python(1, 1, true)), "opengrep", "joern")
	expect("found", id, "completed", "succeeded", "open")
	var raw []byte
	it.one(fmt.Sprintf(`SELECT coverage FROM scan WHERE id = '%s'`, id), &raw)
	var c coverage.Report
	if err := json.Unmarshal(raw, &c); err != nil || c.Files != 1 {
		t.Fatalf("%s %v", raw, err)
	}

	expect("not asked", scan(nil, "opengrep"), "completed", "-", "open")
	expect("a file unread", scan(report(false, st.M{"languages": python(1, 0, true)["languages"], "parse_error": []any{"app/a.py"}}), "opengrep", "joern"),
		"completed", "succeeded", "open")
	expect("the language left out", scan(report(false, st.M{"languages": []any{}}), "opengrep", "joern"), "partial", "timeout", "open")
	expect("a report that lies", scan(report(false, python(7, 7, true)), "opengrep", "joern"), "partial", "failed", "open")
	expect("read and gone", scan(report(false, python(1, 1, true)), "opengrep", "joern"), "completed", "succeeded", "fixed")
}

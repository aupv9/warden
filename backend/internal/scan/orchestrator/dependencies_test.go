package orchestrator

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/aupv9/warden/backend/internal/domain/coverage"
	"github.com/aupv9/warden/backend/internal/scan/reach"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
	"github.com/aupv9/warden/backend/internal/scan/trivyjson"
	"github.com/aupv9/warden/backend/internal/scan/zipcheck"
)

// Trivy's real output (trivyjson's fixtures) with source next to two of its
// lockfiles.
func TestDependencyContext(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("..", "trivyjson", "testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range map[string]string{
		"npm/index.js": `const express = require("express")`, "poetry/app.py": "import urllib3\n",
	} {
		w, _ := zw.Create(name)
		_, _ = w.Write([]byte(content))
	}
	_ = zw.Close()
	sum := sha256.Sum256(buf.Bytes())
	d := newDeps(t, buf.Bytes(), map[string]sandbox.ToolStatus{"trivy": sandbox.Succeeded})
	d.trivyOut = map[string]string{"trivy.json": string(read("lockfiles.trivy.json"))}
	out, err := Execute(context.Background(), newJob(hex.EncodeToString(sum[:]), "trivy"), trivyDeps{d, read("lockfiles.sarif")})
	if err != nil || out.Status == Failed {
		t.Fatal(out, err)
	}
	// Said only when zipcheck told what it left out (Result.Skipped not nil).
	unused := ""
	if res, err := zipcheck.Extract(writeZip(t, buf.Bytes()), filepath.Join(t.TempDir(), "src"), zipcheck.DefaultLimits()); err != nil {
		t.Fatal(err)
	} else if res.Skipped != nil {
		unused = reach.NotImported
	}
	type key struct{ path, name string }
	got := map[key]sarif.Finding{}
	for _, f := range out.Findings["trivy"] {
		got[key{f.FilePath, f.PackageName}] = f
	}
	for k, want := range map[key][3]string{
		{"npm/package-lock.json", "qs"}:      {"indirect", "", "express"},
		{"npm/package-lock.json", "lodash"}:  {"direct", unused, "lodash"},
		{"poetry/poetry.lock", "urllib3"}:    {"indirect", "imported", "requests"},
		{"npm/package-lock.json", "express"}: {"direct", "imported", "express"},
	} {
		if f := got[k]; f.Dependency != want[0] || f.Reachability != want[1] || len(f.DependencyPath) == 0 || !bytes.HasPrefix([]byte(f.DependencyPath[0]), []byte(want[2]+"@")) {
			t.Errorf("%v: %q %q %q", k, f.Dependency, f.Reachability, f.DependencyPath)
		}
	}
}

// With what was left out known, a direct package nothing imports is said to be so.
func TestDependencyContextSkipped(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.js"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(kind string, skipped []coverage.Skip) string {
		fs := []sarif.Finding{{Tool: "trivy", FilePath: "package-lock.json", PackageName: "lodash", PackageVersion: "1", Dependency: "direct"}}
		rep := &trivyjson.Report{Packages: []trivyjson.Package{{Class: trivyjson.ClassLangPackages, Ecosystem: "npm", Name: "lodash", MatchName: "lodash",
			Version: "1", FilePath: "package-lock.json", Standalone: true}}}
		dependencyContext(context.Background(), Job{Kind: kind}, dir, "", skipped, fs, rep)
		return fs[0].Reachability
	}
	got := []string{run("", nil), run("", []coverage.Skip{}), run("", []coverage.Skip{{Reason: coverage.ExcludedDir, Count: 1, Examples: []string{"dist/x.js"}}}),
		run(KindImage, []coverage.Skip{})}
	if !slices.Equal(got, []string{"", "not_imported", "", ""}) {
		t.Fatalf("%q", got)
	}
}

// trivyDeps is fakeDeps with the SARIF that belongs to trivyOut.
type trivyDeps struct {
	*fakeDeps
	doc []byte
}

func (d trivyDeps) RunTool(ctx context.Context, tool, image, scanDir string) sandbox.ToolRun {
	run := d.fakeDeps.RunTool(ctx, tool, image, scanDir)
	_ = os.WriteFile(run.Sarif, d.doc, 0o600)
	return run
}

func writeZip(t *testing.T, b []byte) string {
	p := filepath.Join(t.TempDir(), "a.zip")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

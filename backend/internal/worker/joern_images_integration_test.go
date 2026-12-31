//go:build integration

package worker

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aupv9/warden/backend/internal/scan/zipcheck"
)

// The scanners themselves, from the job to the database: request data that
// reaches a command in another file is Joern's issue, one both tools see is a
// single issue under Opengrep's name, and a scan of repaired code fixes both.
func TestJoernAndOpengrepImages(t *testing.T) {
	images := map[string]string{"opengrep": os.Getenv("WARDEN_SCANNER_TEST_IMAGE_OPENGREP"), "joern": os.Getenv("WARDEN_SCANNER_TEST_IMAGE_JOERN")}
	if images["opengrep"] == "" || images["joern"] == "" {
		t.Skip("WARDEN_SCANNER_TEST_IMAGE_OPENGREP and _JOERN aren't both set")
	}
	it := newITest(t)
	it.env.Sandbox, it.env.Images, it.env.MirrorDir = DockerSandbox{}, images, t.TempDir()
	it.env.GuardRatio, it.env.ScanTimeout = 1, 20*time.Minute
	t.Cleanup(func() { zipcheck.MakeWritable(it.env.ScratchDir) })
	rules := filepath.Join(it.env.MirrorDir, "opengrep", "rules")
	if err := os.MkdirAll(rules, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rules, "r.yml"), []byte(`rules:
- id: ping
  languages: [python]
  severity: WARNING
  message: m
  metadata: {cwe: ["CWE-78: OS Command Injection"]}
  pattern: "subprocess.check_output(..., shell=True)"
`), 0o644); err != nil {
		t.Fatal(err)
	}
	scan := func(shell, ping string) {
		t.Helper()
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for name, body := range map[string]string{
			"shop/web.py": "from flask import Flask, request\nfrom tools.shell import launch\n\napp = Flask(__name__)\n\n\n@app.route(\"/run\")\ndef run():\n    return str(launch(request.args.get(\"cmd\")))\n",
			"shop/ping.py": "import subprocess\nfrom flask import Blueprint, request\n\nbp = Blueprint(\"b\", __name__)\n\n\n@bp.route(\"/ping\")\ndef ping():\n" +
				"    host = request.args.get(\"host\")\n    return " + ping + "\n",
			"shop/tools/__init__.py": "", "shop/tools/shell.py": "import os\n\n\ndef launch(value):\n    return " + shell + "\n",
		} {
			w, err := zw.Create(name)
			if err == nil {
				_, err = w.Write([]byte(body))
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(buf.Bytes())
		id, key := it.scan("queued", hex.EncodeToString(sum[:]), 0, "opengrep", "joern")
		it.store.objects[key] = buf.Bytes()
		it.run(id)
		var status, runs string
		it.one(fmt.Sprintf(`SELECT status, (SELECT string_agg(concat_ws(' ', tool, status, duration_ms || 'ms', error), '; ' ORDER BY tool)
			FROM scan_tool_run WHERE scan_id = scan.id) FROM scan WHERE id = '%s'`, id), &status, &runs)
		t.Log(runs)
		if status != "completed" {
			t.Fatalf("scan %s: %s", status, runs)
		}
	}
	// Only command injection: what else the image's rules say isn't this test's.
	issues := func() string {
		var s string
		it.one(fmt.Sprintf(`SELECT coalesce(string_agg(concat_ws(' ', tool, rule_id, array_to_string(also_rules, '+'), file_path, start_line, status,
			CASE WHEN data_flow->0->>'file_path' <> file_path THEN 'from ' || (data_flow->0->>'file_path') END), E'\n' ORDER BY file_path), '')
			FROM issue WHERE project_id = '%s' AND 'CWE-78' = ANY(cwe)`, it.project), &s)
		return s
	}
	const flow = "wdn.flow.python.command-injection"
	scan("os.system(value)", `subprocess.check_output("ping " + host, shell=True)`)
	if got, want := issues(), "opengrep ping "+flow+" ping.py 10 open\njoern "+flow+" tools/shell.py 5 open from web.py"; got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	scan("len(value)", `subprocess.check_output(["ping", "-c1", "example.com"])`)
	if got, want := issues(), "opengrep ping "+flow+" ping.py 10 fixed\njoern "+flow+" tools/shell.py 5 fixed from web.py"; got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

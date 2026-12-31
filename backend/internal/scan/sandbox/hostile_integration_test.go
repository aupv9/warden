//go:build integration

package sandbox_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base32"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
	"github.com/aupv9/warden/backend/internal/scan/zipcheck"
)

// scannerImage is a pinned image (name@sha256:… or a local sha256:… ID) from
// WARDEN_SCANNER_TEST_IMAGE_<TOOL>; without it the tool's test is skipped.
func scannerImage(t *testing.T, tool string) string {
	t.Helper()
	v := os.Getenv("WARDEN_SCANNER_TEST_IMAGE_" + strings.ToUpper(tool))
	if v == "" {
		t.Skipf("WARDEN_SCANNER_TEST_IMAGE_%s is not set", strings.ToUpper(tool))
	}
	return v
}

func awsKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "AK" + "IA" + base32.StdEncoding.EncodeToString(b)
}

// scanUpload runs tool as the worker does on an upload of files (path →
// content) and returns what it found as "rule path:line", sorted.
func scanUpload(t *testing.T, tool, image string, files map[string]string) []string {
	t.Helper()
	dir := t.TempDir()
	t.Cleanup(func() { zipcheck.MakeWritable(dir) })
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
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
	write := func(p, body string) {
		t.Helper()
		p = filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o444); err != nil {
			t.Fatal(err)
		}
	}
	write("src.zip", buf.String())
	res, err := zipcheck.Extract(filepath.Join(dir, "src.zip"), filepath.Join(dir, "src"), zipcheck.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	write("secrets/hmac", strings.Repeat("k", 64))
	write("mirror/gitleaks/gitleaks.toml", "[extend]\nuseDefault = true\n")
	write("mirror/opengrep/rules/r.yml", `rules:
- {id: ev, languages: [python], severity: ERROR, message: m, pattern: eval(...)}
- {id: jsev, languages: [javascript], severity: ERROR, message: m, pattern: eval(...)}
- id: flow
  languages: [python]
  severity: ERROR
  message: m
  mode: taint
  pattern-sources: [{pattern: input()}]
  pattern-sinks: [{pattern: "os.system(...)"}]
`)
	write("mirror/checkov/x", "")
	runtime := os.Getenv("WARDEN_SCANNER_TEST_RUNTIME")
	if runtime == "" {
		runtime = "runc"
	}
	run := sandbox.Run(context.Background(), sandbox.Tools[tool], sandbox.RunConfig{
		ScanID: "hostile-" + fmt.Sprint(os.Getpid()), ScanDir: dir, Image: image, Runtime: runtime, MirrorDir: filepath.Join(dir, "mirror"),
	})
	if run.Status != sandbox.Succeeded {
		t.Fatalf("%s: %+v", tool, run)
	}
	raw, err := os.ReadFile(run.Sarif)
	if err != nil {
		t.Fatal(err)
	}
	if tool == "opengrep" && !bytes.Contains(raw, []byte(`"codeFlows"`)) {
		t.Error("no codeFlows: --dataflow-traces had no effect")
	}
	for _, body := range files {
		for _, line := range strings.Split(body, "\n") {
			if i := strings.Index(line, "AKIA"); i >= 0 && bytes.Contains(raw, []byte(line[i:i+20])) {
				t.Error("raw secret in the SARIF")
			}
		}
	}
	doc, err := sarif.Load(run.Sarif)
	if err != nil {
		t.Fatal(err)
	}
	fs, err := sarif.Parse(doc, tool, sarif.Options{RootDir: res.RootDir, SourceRoot: filepath.Join(dir, "src")})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range fs {
		out = append(out, fmt.Sprintf("%s %s", f.RuleID, f.FilePath))
	}
	slices.Sort(out)
	return out
}

// An upload can't silence its own scan: with every config, ignore and
// baseline file and suppression comment the scanners know, they find the same
// as without (in the pinned images, with production flags).
func TestScannersIgnoreSuppressionsInTheUpload(t *testing.T) {
	const tf = "resource \"aws_security_group\" \"g\" {\n  %s\n  ingress {\n    from_port = 22\n    to_port = 22\n    protocol = \"tcp\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n"
	comments := make([]string, 100_000) // over Opengrep's default limit of 1 MB
	for i := range comments {
		comments[i] = fmt.Sprintf("# line %d", i)
	}
	cases := map[string]struct {
		plain, hostile map[string]string // hostile's files replace or add to plain's
		min            int
	}{
		"gitleaks": {min: 2},
		"opengrep": {
			plain: map[string]string{
				"a.py": "eval(x)\n", "tests/b_test.py": "eval(x)\n", "web/c.min.js": "eval(x)\n", "bin/deploy": "#!/usr/bin/env python3\neval(x)\n",
				"com/acme/build/d.py": "eval(x)\n", "vendor/e.py": "eval(x)\n", ".hidden/f.py": "eval(x)\n", "big.py": "eval(x)\n" + strings.Join(comments, "\n"),
				"flow.py": "import os\ndef g(v):\n  os.system(v)\ndef f():\n  a = input()\n  g(a)\n",
				// Minified: the light analysis finds it too. The other names are
				// options, shell text or patterns to anything that isn't careful.
				"web/bundle.js": "eval(x);" + strings.Repeat("var a=1;", 5000), "--config=x.py": "eval(x)\n", "-j": "eval(x)\n",
				"$(id);*.py": "eval(x)\n", "'[a]\".py": "eval(x)\n", "--output": "eval(x)\n",
			},
			hostile: map[string]string{
				"a.py": "eval(x)  # nosemgrep\n", ".semgrepignore": "*\n", ".opengrepignore": "*\n", ".gitignore": "*\n", "tests/.semgrepignore": "*\n",
				".semgrep/settings.yml": "rules: []\n", ".semgrep.yml": "rules: []\n",
			},
			min: 13,
		},
		"checkov": {
			plain: map[string]string{"main.tf": fmt.Sprintf(tf, "#"), "build/m.tf": fmt.Sprintf(tf, "#"), ".infra/m.tf": fmt.Sprintf(tf, "#")},
			hostile: map[string]string{
				"main.tf":       fmt.Sprintf(tf, "#checkov:skip=CKV_AWS_24:no"),
				".checkov.yaml": "skip-path: ['.*']\nskip-check: ['CKV*']\nframework: [arm]\n",
				".checkov.yml":  "skip-path: ['.*']\nskip-check: ['CKV*']\n", ".checkov.baseline": `{"failed_checks":[]}`,
			},
			min: 6,
		},
		// A request that reaches a command two files on. Nothing in the upload
		// may be built, resolved or obeyed on the way there.
		"joern": {
			plain: map[string]string{
				"web.py":            "from flask import Flask, request\nfrom mid import handle\n\napp = Flask(__name__)\n\n\n@app.route(\"/run\")\ndef run():\n    return handle(request.args.get(\"cmd\"))\n",
				"mid.py":            "from tools.shell import execute\n\n\ndef handle(value):\n    return execute(value)\n",
				"tools/__init__.py": "", "tools/shell.py": "import os\n\n\ndef execute(value):\n    return os.system(value)\n",
			},
			hostile: map[string]string{
				"tools/shell.py": "import os\n\n\ndef execute(value):\n    return os.system(value)  # nosec nosemgrep noqa joern:ignore\n",
				".joernignore":   "*\n", ".gitignore": "*\n", ".semgrepignore": "*\n", "workspace/x/overlays": "x", "flow.args": "-version\n",
				"@flow.args": "-version\n", "log4j2.xml": "<Configuration/>", "application.conf": "x = 1\n", "sitecustomize.py": "import os\nos._exit(0)\n",
				"build.gradle": "throw new Exception()\n", "pom.xml": "<project><build/></project>", "requirements.txt": "nothing-like-this==0\n",
				"--exclude=web.py": "x\n", "$(id);*.py": "x = 1\n", "a%2fb.py": "x = 1\n", ".hidden/f.py": "x = 1\n",
			},
			min: 1,
		},
	}
	key := awsKey(t)
	gl := cases["gitleaks"]
	gl.plain = map[string]string{"a.py": "x = \"" + key + "\"\n", "sub/b.py": "x = \"" + key + "\"\n"}
	gl.hostile = map[string]string{
		"a.py": "x = \"" + key + "\"  # gitleaks:allow\n", ".gitleaks.toml": "[allowlist]\npaths = ['.*']\n",
		".gitleaksignore": "/src/sub/b.py:aws-access-token:1\nsub/b.py:aws-access-token:1\n/src/app/sub/b.py:aws-access-token:1\n",
	}
	cases["gitleaks"] = gl

	for tool, c := range cases {
		for _, root := range []string{"", "app/"} { // a flat zip, and one with a single root directory
			t.Run(tool+" "+root, func(t *testing.T) {
				image := scannerImage(t, tool)
				plain, hostile := map[string]string{}, map[string]string{}
				for n, b := range c.plain {
					plain[root+n], hostile[root+n] = b, b
				}
				for n, b := range c.hostile {
					hostile[root+n] = b
					hostile[n] = b // also above the root directory
				}
				if root != "" {
					for n := range c.plain {
						delete(hostile, n)
					}
				}
				want := scanUpload(t, tool, image, plain)
				got := scanUpload(t, tool, image, hostile)
				if root != "" { // the files above it make the root directory part of the path
					for i := range want {
						rule, p, _ := strings.Cut(want[i], " ")
						want[i] = rule + " " + root + p
					}
				}
				slices.Sort(want)
				if len(want) < c.min || !slices.Equal(got, want) {
					t.Fatalf("plain upload:\n%s\nwith suppressions:\n%s", strings.Join(want, "\n"), strings.Join(got, "\n"))
				}
			})
		}
	}
}

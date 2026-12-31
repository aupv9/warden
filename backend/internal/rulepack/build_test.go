package rulepack

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"

	"go.yaml.in/yaml/v3"
)

// ruleYAML is a minimal valid rule; extra is appended at the rule's level.
func ruleYAML(id, langs string, extra ...string) string {
	s := "  - id: " + id + "\n    languages: [" + langs + "]\n    severity: ERROR\n    message: m\n    pattern: f(...)\n"
	for _, e := range extra {
		s += "    " + strings.ReplaceAll(e, "\n", "\n    ") + "\n"
	}
	return s
}

const securityMeta = "metadata:\n  category: security\n  impact: HIGH\n  likelihood: LOW\n  confidence: MEDIUM"

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func build(t *testing.T, upstream, own map[string]string) (*Pack, error) {
	t.Helper()
	if own == nil {
		own = map[string]string{"README": ""}
	}
	return Build(writeTree(t, upstream), writeTree(t, own))
}

func ids(p *Pack) []string { return sortedKeys(p.Manifest.Rules) }

func TestBuildSelects(t *testing.T) {
	p, err := build(t, map[string]string{
		"java/lang/security/a.yaml":                  "rules:\n" + ruleYAML("sqli", "java", securityMeta) + ruleYAML("xss", "java, kt"),
		"java/lang/security/a.test.yaml":             "rules:\n" + ruleYAML("test-input", "java"),
		"java/lang/security/fixtures/a.yaml":         "rules:\n" + ruleYAML("fixture", "java"),
		"java/lang/security/input.yaml":              "apiVersion: v1\n",
		"java/lang/correctness/b.yaml":               "rules:\n" + ruleYAML("style", "java"),
		"swift/webview/c.yaml":                       "rules:\n" + ruleYAML("webview", "swift", securityMeta),
		"python/jwt/security/j.yaml":                 "rules:\n" + ruleYAML("jwt-python-hardcoded-secret", "py"),
		"python/lang/security/pw.yaml":               "rules:\n" + ruleYAML("pw", "py", "metadata:\n  cwe: 'CWE-798: Use of Hard-coded Credentials'"),
		"generic/secrets/security/s.yaml":            "rules:\n" + ruleYAML("detected-key", "regex"),
		"terraform/aws/security/t.yaml":              "rules:\n" + ruleYAML("bucket", "hcl"),
		"yaml/kubernetes/security/priv.yaml":         "rules:\n" + ruleYAML("privileged-container", "yaml"),
		"org/lang/security/o.yaml":                   "rules:\n" + ruleYAML("fake", "java"),
		"csharp/lang/security/ssrf/http-client.yaml": "rules:\n" + ruleYAML("ssrf", "C#"),
		"csharp/lang/security/ssrf/web-client.yaml":  "rules:\n" + ruleYAML("ssrf", "csharp"),
		// Not in renamedRules, and one id built from two directories.
		"java/lang/security/b.yaml": "rules:\n" + ruleYAML("sqli", "java"),
		"java/lang/z.yaml":          "rules:\n" + ruleYAML("security.xss", "java", securityMeta),
	}, map[string]string{
		"wdn/java/x.yaml": "rules:\n" + ruleYAML("spring-sqli", "java", "metadata:\n  confidence: HIGH\n  security-severity: \"9.9\"\n  impact: LOW"),
		"wdn/java/X.java": "class X {}",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"csharp.lang.security.ssrf.ssrf-http-client", "csharp.lang.security.ssrf.ssrf-web-client", "java.lang.security.sqli", "java.lang.security.xss", "swift.webview.webview", "wdn.java.spring-sqli"}
	if !slices.Equal(ids(p), want) {
		t.Errorf("rules %q, want %q", ids(p), want)
	}
	if got := p.Manifest.Languages; !reflect.DeepEqual(got, map[string]int{"csharp": 2, "java": 3, "kotlin": 1, "swift": 1}) {
		t.Errorf("languages %v", got)
	}
	if r := p.Manifest.Rules["wdn.java.spring-sqli"]; r.Confidence != "high" || !slices.Equal(r.Languages, []string{"java"}) {
		t.Errorf("rule %+v", r)
	}
	if got := p.Dropped; !reflect.DeepEqual(got, map[string]int{notSecurity: 1, secretRule: 3, checkovRule: 1, repeatedRule: 2}) {
		t.Errorf("dropped %v", got)
	}
	if f := string(p.Files["csharp/rules.yaml"]); !strings.Contains(f, "id: lang.security.ssrf.ssrf-web-client\n") {
		t.Errorf("the merged file names rules after the rest of their path:\n%s", f)
	}
	if !slices.ContainsFunc(p.Notes, func(n string) bool { return strings.Contains(n, `"org" is new upstream`) }) {
		t.Errorf("unknown directory not reported: %q", p.Notes)
	}
	if f := string(p.Files["wdn/java/rules.yaml"]); !strings.Contains(f, `security-severity: "9.9"`) || strings.Count(f, "security-severity") != 1 {
		t.Errorf("a stated security-severity must stay as it is:\n%s", f)
	}
	if f := string(p.Files["java/rules.yaml"]); strings.Count(f, "security-severity") != 1 {
		t.Errorf("want a security-severity for the rule that states its impact:\n%s", f)
	}
	if fmt.Sprint(sortedKeys(p.Files)) != "[csharp/rules.yaml java/rules.yaml swift/rules.yaml wdn/java/rules.yaml]" {
		t.Errorf("files %v", sortedKeys(p.Files))
	}
}

func TestVersionIsOfTheContent(t *testing.T) {
	up := map[string]string{"go/lang/security/a.yaml": "rules:\n" + ruleYAML("a", "go"), "go/lang/security/b.yaml": "rules:\n" + ruleYAML("b", "go")}
	one, err := build(t, up, nil)
	if err != nil {
		t.Fatal(err)
	}
	two, err := build(t, up, nil)
	if err != nil {
		t.Fatal(err)
	}
	if one.Manifest.Version != two.Manifest.Version || len(one.Manifest.Version) != 64 {
		t.Errorf("versions %s, %s", one.Manifest.Version, two.Manifest.Version)
	}
	up["go/lang/security/b.yaml"] = strings.Replace(up["go/lang/security/b.yaml"], "f(...)", "g(...)", 1)
	if three, err := build(t, up, nil); err != nil || three.Manifest.Version == one.Manifest.Version {
		t.Errorf("a changed pattern keeps the version (%v)", err)
	}
}

// What the mirror gets must mean what upstream wrote, whatever its layout.
func TestRulesKeepTheirMeaning(t *testing.T) {
	for name, body := range map[string]string{
		"indented list":     "rules:\n    - id: x\n      languages: [go]\n      severity: ERROR\n      message: m\n      pattern: |\n        a\n          b\n",
		"dash alone":        "rules:\n-\n  id: x\n  languages: [go]\n  severity: ERROR\n  message: m\n  pattern: f()\n",
		"quoted id":         "rules:\n- id: \"x\"\n  languages: [go]\n  severity: ERROR\n  message: m\n  pattern: f()\n",
		"CRLF":              "rules:\r\n- id: x\r\n  languages: [go]\r\n  severity: ERROR\r\n  message: m\r\n  pattern: |\r\n    a\r\n    b\r\n",
		"no final newline":  "rules:\n- id: x\n  languages: [go]\n  severity: ERROR\n  message: m\n  pattern: |\n    a\n    b",
		"blank-only lines":  "rules:\n- id: x\n  languages: [go]\n  severity: ERROR\n  message: m\n  pattern: |\n    a\n      \n    b\n      \n  metadata:\n    impact: HIGH\n    likelihood: LOW\n    confidence: LOW\n",
		"spaces at the end": "rules:\n- id: x\n  languages: [go]\n  severity: ERROR\n  message: m\n  pattern: |\n    a\n    ",
		"keep":              "rules:\n- id: x\n  languages: [go]\n  severity: ERROR\n  message: m\n  pattern: |+\n    a\n\n\n",
		"folded, comments":  "# c\nrules:\n# c\n- id: x # c\n  # c\n  languages: [go]\n  severity: ERROR\n  metadata:\n    # c\n    impact: LOW # c\n    likelihood: LOW\n    confidence: LOW\n  message: >-\n    a\n    b\n\n    # not a comment\n  pattern: 'yes'\n# c\n",
		"yaml 1.1 scalars":  "rules:\n- id: x\n  languages: [go]\n  severity: ERROR\n  message: \"no\"\n  pattern: on\n  options: {a: yes, b: 0x1F, c: 1_000, d: ~}\n",
	} {
		t.Run(name, func(t *testing.T) {
			// Followed by another file's rule, so that a leak into it shows.
			p, err := build(t, map[string]string{"go/lang/security/a.yaml": body, "go/lang/security/b.yaml": "rules:\n" + ruleYAML("next", "go")}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(p.Dropped) != 0 {
				t.Fatalf("dropped %v: %q", p.Dropped, p.Notes)
			}
			var src, out struct{ Rules []map[string]any }
			if err := yaml.Unmarshal([]byte(body), &src); err != nil {
				t.Fatal(err)
			}
			if err := yaml.Unmarshal(p.Files["go/rules.yaml"], &out); err != nil {
				t.Fatal(err)
			}
			if len(out.Rules) != 2 || out.Rules[1]["id"] != "lang.security.next" {
				t.Fatalf("got %v", out.Rules)
			}
			got := out.Rules[0]
			if got["id"] != "lang.security.x" {
				t.Errorf("id %v", got["id"])
			}
			got["id"] = "x"
			if m, ok := got["metadata"].(map[string]any); ok {
				if m["security-severity"] == nil {
					t.Error("no security-severity")
				}
				delete(m, "security-severity")
			}
			if !reflect.DeepEqual(got, src.Rules[0]) {
				t.Errorf("got  %#v\nwant %#v", got, src.Rules[0])
			}
		})
	}
}

// One bad file of the downloaded tree is left out; it never stops the build,
// and never reaches the rules directory, where Opengrep would refuse the lot.
func TestHostileUpstreamRules(t *testing.T) {
	bomb := "a: &a [x,x,x,x,x,x,x,x,x]\n"
	for c := 'b'; c < 'k'; c++ {
		bomb += fmt.Sprintf("%c: &%c [*%c,*%c,*%c,*%c,*%c,*%c,*%c,*%c]\n", c, c, c-1, c-1, c-1, c-1, c-1, c-1, c-1, c-1)
	}
	for name, body := range map[string]string{
		"billion laughs":        bomb + "rules: *j\n",
		"alias in a rule":       "rules:\n  - &r\n    id: x\n    languages: [go]\n    severity: ERROR\n    message: m\n    pattern: f()\n  - *r\n",
		"merge key":             "rules:\n" + ruleYAML("x", "go", "<<: {id: y}"),
		"tag":                   "rules:\n" + ruleYAML("x", "go", "fix: !!python/object/apply:os.system ['id']"),
		"deep nesting":          "rules: " + strings.Repeat("[", 5000) + strings.Repeat("]", 5000) + "\n",
		"many nodes":            "rules:\n" + ruleYAML("x", "go", "a: ["+strings.Repeat("a,", maxRuleNodes)+"]"),
		"too large":             "rules:\n" + ruleYAML("x", "go", "fix: "+strings.Repeat("a", maxRuleFile)),
		"two documents":         "rules:\n" + ruleYAML("x", "go") + "---\nrules: []\n",
		"other top-level keys":  "rules:\n" + ruleYAML("x", "go") + "extends: https://example.com\n",
		"NUL":                   "rules:\n" + ruleYAML("x", "go", "fix: \"\x00\""),
		"not UTF-8":             "rules:\n" + ruleYAML("x", "go", "fix: \"\xff\""),
		"lone CR":               "rules:\n" + ruleYAML("x", "go", "fix: \"a\rb\""),
		"next line":             "rules:\n" + ruleYAML("x", "go", "fix: \"a\u0085b\""),
		"duplicate key":         "rules:\n" + ruleYAML("x", "go", "message: other"),
		"id with a slash":       "rules:\n" + ruleYAML("../../org/x", "go"),
		"id with a newline":     "rules:\n" + ruleYAML(`"x\nrules"`, "go"),
		"long id":               "rules:\n" + ruleYAML(strings.Repeat("x", maxRuleID), "go"),
		"unknown language":      "rules:\n" + ruleYAML("x", "klingon"),
		"generic and go":        "rules:\n" + ruleYAML("x", "go, generic"),
		"regex and go":          "rules:\n" + ruleYAML("x", "regex, go"),
		"languages not a list":  "rules:\n  - id: x\n    languages: go\n    severity: ERROR\n    message: m\n    pattern: f()\n",
		"no message":            "rules:\n  - id: x\n    languages: [go]\n    severity: ERROR\n    pattern: f()\n",
		"unknown severity":      "rules:\n  - id: x\n    languages: [go]\n    severity: error\n    message: m\n    pattern: f()\n",
		"no pattern":            "rules:\n  - id: x\n    languages: [go]\n    severity: ERROR\n    message: m\n",
		"taint without sinks":   "rules:\n" + ruleYAML("x", "go", "mode: taint\npattern-sources: [{pattern: a}]"),
		"extract mode":          "rules:\n" + ruleYAML("x", "go", "mode: extract"),
		"flow rules":            "rules: [{id: x, languages: [go], severity: ERROR, message: m, pattern: f()}]\n",
		"flow rule":             "rules:\n  - {id: x, languages: [go], severity: ERROR, message: m, pattern: f()}\n",
		"flow metadata":         "rules:\n" + ruleYAML("x", "go", "metadata: {impact: HIGH, likelihood: LOW, confidence: LOW}"),
		"rule not a mapping":    "rules:\n  - x\n",
		"metadata not a map":    "rules:\n" + ruleYAML("x", "go", "metadata: [a]"),
		"id is not on one line": "rules:\n  - id: \"x\\\n      y\"\n    languages: [go]\n    severity: ERROR\n    message: m\n    pattern: f()\n",
	} {
		t.Run(name, func(t *testing.T) {
			p, err := build(t, map[string]string{"go/lang/security/a.yaml": body, "go/lang/security/ok.yaml": "rules:\n" + ruleYAML("ok", "go")}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(ids(p), "go.lang.security.ok") || p.Dropped[unusableRule] == 0 {
				t.Fatalf("rules %q, dropped %v", ids(p), p.Dropped)
			}
			if len(ids(p)) != 1 {
				t.Errorf("rules %q", ids(p))
			}
			for _, n := range p.Notes {
				if len(n) > 600 {
					t.Errorf("a note of %d bytes", len(n))
				}
			}
			// The same file in Warden's own pack fails the build.
			_, err = build(t, map[string]string{"go/lang/security/ok.yaml": "rules:\n" + ruleYAML("ok", "go")}, map[string]string{"wdn/go/a.yaml": body})
			if err == nil || !strings.Contains(err.Error(), "wdn/go/a.yaml") {
				t.Errorf("in the pack: %v", err)
			}
		})
	}
}

// The tree is an unpacked third-party tarball: nothing outside it is read.
func TestHostileUpstreamTree(t *testing.T) {
	outside := writeTree(t, map[string]string{"evil.yaml": "rules:\n" + ruleYAML("evil", "go"), "lang/security/evil.yaml": "rules:\n" + ruleYAML("evil", "go")})
	up := writeTree(t, map[string]string{
		"go/lang/security/ok.yaml":                                       "rules:\n" + ruleYAML("ok", "go"),
		"go/lang/security/a b.yaml":                                      "rules:\n" + ruleYAML("space", "go"),
		"go/lang/security/we.ird/a.yaml":                                 "rules:\n" + ruleYAML("dotted", "go"),
		"go/lang/security/new\nline/a.yaml":                              "rules:\n" + ruleYAML("newline", "go"),
		"go/lang/security/.hidden/a.yaml":                                "rules:\n" + ruleYAML("hidden", "go"),
		"go/" + strings.Repeat("d/", maxTreeDepth+2) + "security/a.yaml": "rules:\n" + ruleYAML("deep", "go"),
	})
	for link, target := range map[string]string{
		"go/lang/security/link.yaml":     filepath.Join(outside, "evil.yaml"),
		"go/lang/security/relative.yaml": "ok.yaml",
		"go/linkdir":                     outside,
		"java":                           outside, // a whole language as a link
	} {
		if err := os.Symlink(target, filepath.Join(up, link)); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Mkfifo(filepath.Join(up, "go/lang/security/fifo.yaml"), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := Build(up, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ids(p), []string{"go.lang.security.ok"}) {
		t.Errorf("rules %q", ids(p))
	}
	for _, f := range []string{"link.yaml", "relative.yaml", "fifo.yaml", "a b.yaml", "we.ird"} {
		if !slices.ContainsFunc(p.Notes, func(n string) bool { return strings.Contains(n, f) }) {
			t.Errorf("%s not reported: %q", f, p.Notes)
		}
	}
	// A link in Warden's own pack is a mistake, not something to skip.
	own := writeTree(t, map[string]string{"wdn/go/a.yaml": "rules:\n" + ruleYAML("a", "go")})
	if err := os.Symlink("a.yaml", filepath.Join(own, "wdn/go/b.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, err := Build(up, own); err == nil {
		t.Error("a link in the pack was accepted")
	}
}

func TestTreeLimits(t *testing.T) {
	root, err := os.OpenRoot(writeTree(t, map[string]string{"go/a.yaml": "x", "go/b.yaml": "y"}))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	nothing := func(string, []byte) error { return nil }
	if err := (&walker{root: root, entries: maxTreeEntries - 2}).walk("go", nothing); err == nil {
		t.Error("too many entries accepted")
	}
	if err := (&walker{root: root, bytes: maxTreeBytes - 1}).walk("go", nothing); err == nil {
		t.Error("too many bytes accepted")
	}
}

func TestOwnPackMustBeFlawless(t *testing.T) {
	up := map[string]string{"go/lang/security/ok.yaml": "rules:\n" + ruleYAML("ok", "go")}
	for name, own := range map[string]map[string]string{
		"duplicate id":      {"wdn/go/a.yaml": "rules:\n" + ruleYAML("a", "go"), "wdn/go/b.yaml": "rules:\n" + ruleYAML("a", "go")},
		"finds secrets":     {"wdn/go/a.yaml": "rules:\n" + ruleYAML("a", "go", "metadata:\n  cwe: ['CWE-798: x']")},
		"no language dir":   {"wdn/a.yaml": "rules:\n" + ruleYAML("a", "go")},
		"not a rule file":   {"wdn/go/a.yaml": "foo: bar\n"},
		"empty file":        {"wdn/go/a.yaml": ""},
		"bad name":          {"wdn/go/a b.yaml": "rules:\n" + ruleYAML("a", "go")},
		"wdn is not a tree": {"wdn": "x"},
	} {
		if _, err := build(t, up, own); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Build(writeTree(t, up), filepath.Join(t.TempDir(), "gone")); err == nil {
		t.Error("a missing pack directory was accepted")
	}
	if _, err := build(t, map[string]string{"README.md": "x"}, nil); err == nil {
		t.Error("an empty upstream tree was accepted")
	}
}

// The repository's own pack is built the way a mirror is. The packtest package reads the
// files by itself, so it wouldn't see one over a limit, such as maxRuleFile.
func TestRepositoryPackBuilds(t *testing.T) {
	up := writeTree(t, map[string]string{"go/a.yaml": "rules:\n" + ruleYAML("a", "go", securityMeta)})
	p, err := Build(up, filepath.Join("..", "..", "..", "rules", "pack"))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(p.Manifest.Rules); n < 150 {
		t.Errorf("%d rules", n)
	}
}

func TestWriteReplaces(t *testing.T) {
	out := filepath.Join(t.TempDir(), "mirror/opengrep")
	for i, up := range []map[string]string{
		{"go/lang/security/a.yaml": "rules:\n" + ruleYAML("a", "go"), "java/lang/security/a.yaml": "rules:\n" + ruleYAML("a", "java")},
		{"go/lang/security/b.yaml": "rules:\n" + ruleYAML("b", "go")},
	} {
		p, err := build(t, up, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Write(out); err != nil {
			t.Fatal(err)
		}
		m, err := Load(filepath.Join(out, ManifestFile))
		if err != nil || !reflect.DeepEqual(m, p.Manifest) {
			t.Fatalf("manifest %+v (%v), want %+v", m, err, p.Manifest)
		}
		left, err := filepath.Glob(filepath.Join(out, "*"))
		if err != nil || len(left) != 2 {
			t.Errorf("left in the mirror: %q (%v)", left, err)
		}
		if hidden, _ := filepath.Glob(filepath.Join(out, ".*")); len(hidden) != 0 {
			t.Errorf("left behind: %q", hidden)
		}
		files, err := os.ReadDir(filepath.Join(out, "rules"))
		if err != nil || len(files) != 2-i {
			t.Errorf("round %d: %v (%v)", i, files, err)
		}
		if st, err := os.Stat(filepath.Join(out, "rules")); err != nil || st.Mode().Perm() != 0o755 {
			t.Errorf("mode of rules/: %v (%v)", st.Mode(), err)
		}
	}
}

// Every id the policy lists by hand must be written the way build compares it.
func TestPolicyLists(t *testing.T) {
	for _, id := range slices.Concat(sortedKeys(checkovRules), sortedKeys(noisyRules), secretRules, mislabeledInjections) {
		if top, _, _ := strings.Cut(id, "."); !slices.Contains(upstreamDirs, top) {
			t.Errorf("%s: %q isn't read from upstream", id, top)
		}
	}
	for _, d := range upstreamDirs {
		if skippedDirs[d] != "" {
			t.Errorf("%s is both taken and skipped", d)
		}
	}
}

func TestCheckLoaded(t *testing.T) {
	type obj = map[string]any
	write := func(rules []string, notes ...string) string {
		var rs, ns []obj
		for _, r := range rules {
			rs = append(rs, obj{"id": "data.rules." + r})
		}
		for _, n := range notes {
			d, text, _ := strings.Cut(n, ":")
			ns = append(ns, obj{"descriptor": obj{"id": d}, "message": obj{"text": text}})
		}
		b, err := json.Marshal(obj{"runs": []obj{{"tool": obj{"driver": obj{"rules": rs}}, "invocations": []obj{{"toolExecutionNotifications": ns}}}}})
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), "o.sarif")
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	want := []string{"a.x", "a.y"}
	if err := CheckLoaded(write([]string{"a.x", "a.y", "a.z"}, "Syntax error:in A.java", "Timeout:A.java"), want); err != nil {
		t.Errorf("all loaded: %v", err)
	}
	if err := CheckLoaded(write([]string{"a.x"}), want); err == nil || !strings.Contains(err.Error(), "a.y") {
		t.Errorf("a.y missing: %v", err)
	}
	if err := CheckLoaded(write([]string{"a.x", "a.y"}, "Rule parse error:bad pattern"), want); err == nil || !strings.Contains(err.Error(), "bad pattern") {
		t.Errorf("rule error: %v", err)
	}
	if err := CheckLoaded(filepath.Join(t.TempDir(), "gone"), want); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("no file: %v", err)
	}
}

package packtest

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const (
	packDir  = "../../../../rules/pack/wdn"
	testsDir = "../../../../rules/pack/tests"
)

type rule struct {
	ID        string   `yaml:"id"`
	Languages []string `yaml:"languages"`
	Severity  string   `yaml:"severity"`
	Message   string   `yaml:"message"`
	Sources   []any    `yaml:"pattern-sources"`
	// Sanitizers holds each entry's own keys, such as "exact".
	Sanitizers []map[string]any `yaml:"pattern-sanitizers"`
	Metadata   struct {
		Category         string   `yaml:"category"`
		CWE              []string `yaml:"cwe"`
		OWASP            []string `yaml:"owasp"`
		Confidence       string   `yaml:"confidence"`
		Impact           string   `yaml:"impact"`
		Likelihood       string   `yaml:"likelihood"`
		SecuritySeverity string   `yaml:"security-severity"`
		License          string   `yaml:"license"`
		References       []string `yaml:"references"`
	} `yaml:"metadata"`
}

// loadPack returns the rules by "<lang>.<id>": the finding's id without "wdn.".
func loadPack(t *testing.T) map[string]rule {
	t.Helper()
	pack := map[string]rule{}
	err := filepath.WalkDir(packDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(packDir, path)
		lang, name, _ := strings.Cut(filepath.ToSlash(rel), "/")
		if filepath.Ext(name) != ".yaml" || strings.Contains(name, "/") {
			t.Errorf("%s: only <lang>/<class>.yaml files belong here", rel)
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		// Opengrep reads rule files in the locale's encoding, which is ASCII in a
		// container without LANG: one other character and no rule loads at all.
		for i, c := range b {
			if c >= 0x80 {
				t.Errorf("%s: non-ASCII byte at offset %d", rel, i)
				break
			}
		}
		var file struct {
			Rules []rule `yaml:"rules"`
		}
		if err := yaml.Unmarshal(b, &file); err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
		for _, r := range file.Rules {
			key := lang + "." + r.ID
			if _, dup := pack[key]; dup {
				t.Errorf("%s: duplicate rule %s", rel, key)
			}
			pack[key] = r
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(pack) == 0 {
		t.Fatal("no rules in " + packDir)
	}
	return pack
}

var (
	ruleIDRe = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	cweRe    = regexp.MustCompile(`^CWE-[0-9]+: \S`)
	owaspRe  = regexp.MustCompile(`^A(0[1-9]|10):2021 - \S`)
	levels   = []string{"HIGH", "MEDIUM", "LOW"}
)

func TestPackMetadata(t *testing.T) {
	for key, r := range loadPack(t) {
		m := r.Metadata
		if !ruleIDRe.MatchString(r.ID) {
			t.Errorf("%s: id must be lower-case words joined by hyphens", key)
		}
		if r.Severity != "ERROR" && r.Severity != "WARNING" && r.Severity != "INFO" {
			t.Errorf("%s: severity %q", key, r.Severity)
		}
		if m.Category != "security" || m.License != "MIT" {
			t.Errorf("%s: category %q, license %q", key, m.Category, m.License)
		}
		if len(m.CWE) == 0 || !cweRe.MatchString(m.CWE[0]) {
			t.Errorf("%s: cwe %q", key, m.CWE)
		}
		if len(m.OWASP) == 0 || !owaspRe.MatchString(m.OWASP[0]) {
			t.Errorf("%s: owasp %q", key, m.OWASP)
		}
		for name, v := range map[string]string{"confidence": m.Confidence, "impact": m.Impact, "likelihood": m.Likelihood} {
			if !slices.Contains(levels, v) {
				t.Errorf("%s: %s %q", key, name, v)
			}
		}
		if s, err := strconv.ParseFloat(m.SecuritySeverity, 64); err != nil || s <= 0 || s > 10 {
			t.Errorf("%s: security-severity %q", key, m.SecuritySeverity)
		} else if s >= 9 && (m.Confidence != "HIGH" || r.Severity != "ERROR") {
			// 9.0 makes the issue Critical (domain/severity).
			t.Errorf("%s: only a high-confidence ERROR rule may be Critical", key)
		}
		if len(m.References) == 0 || !strings.HasPrefix(m.References[0], "https://") {
			t.Errorf("%s: references %q", key, m.References)
		}
		if len(r.Message) < 80 {
			t.Errorf("%s: the message must explain the risk and the fix", key)
		}
		// Opengrep interpolates $X in a message, which could copy a secret from the
		// scanned code into the report. "${...}" and "$_GET" stay as they are.
		if s := regexp.MustCompile(`\$(\.\.\.)?[A-Z][A-Z0-9_]*`).FindString(r.Message); s != "" {
			t.Errorf("%s: message interpolates %s", key, s)
		}
	}
}

// A rule can't share its list of request sources with the next one, as YAML
// aliases are refused (internal/rulepack). Copies that drift apart would make one
// bug class blind to a framework, so rules of a language that share most of
// their sources share them all.
func TestSharedSources(t *testing.T) {
	pack := loadPack(t)
	keys := slices.Sorted(maps.Keys(pack))
	for i, a := range keys {
		for _, b := range keys[i+1:] {
			if langA, _, _ := strings.Cut(a, "."); !strings.HasPrefix(b, langA+".") {
				continue
			}
			sa, sb := pack[a].Sources, pack[b].Sources
			shared := 0
			for _, x := range sa {
				if slices.ContainsFunc(sb, func(y any) bool { return reflect.DeepEqual(x, y) }) {
					shared++
				}
			}
			if shared*3 > max(len(sa), len(sb))*2 && !reflect.DeepEqual(sa, sb) {
				t.Errorf("%s and %s share most of their pattern-sources but not all", a, b)
			}
		}
	}
}

// Opengrep doesn't look for sinks inside an expression that a sanitizer matches, unless the
// sanitizer is exact: int(...) alone would hide int(db.execute("..." + x)). So each one says
// what it is. "exact: false" is for a name taken from a path object, which opens no file.
func TestSanitizersSayWhatTheyHide(t *testing.T) {
	for key, r := range loadPack(t) {
		for i, s := range r.Sanitizers {
			_, exact := s["exact"]
			_, side := s["by-side-effect"]
			if !exact && !side {
				t.Errorf("%s: sanitizer %d has neither exact nor by-side-effect", key, i+1)
			}
		}
	}
}

type want struct{ found, clean map[string]bool } // rule keys

var annotationRe = regexp.MustCompile(`(?:^|[\s/#*<!-])(ruleid|ok|todoruleid):\s*([a-z0-9, -]+?)\s*(?:\*/|-->|--%>|\*\}\}|$)`)

// annotations maps a line number to what the comments above it ask for.
func annotations(t *testing.T, path, lang string) map[int]want {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	lines := map[int]want{}
	next := want{map[string]bool{}, map[string]bool{}}
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		m := annotationRe.FindStringSubmatch(sc.Text())
		if m == nil {
			if len(next.found)+len(next.clean) > 0 {
				lines[n] = next
				next = want{map[string]bool{}, map[string]bool{}}
			}
			continue
		}
		for _, id := range strings.Split(m[2], ",") {
			key := lang + "." + strings.TrimSpace(id)
			switch m[1] {
			case "ruleid":
				next.found[key] = true
			case "ok":
				next.clean[key] = true
			}
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return lines
}

// fixtures copies the fixtures under dir without their ".txt" and returns their
// annotations by the copy's path relative to dir.
func fixtures(t *testing.T, dir string) map[string]map[int]want {
	t.Helper()
	out := map[string]map[int]want{}
	err := filepath.WalkDir(testsDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(testsDir, path)
		name, ok := strings.CutSuffix(rel, ".txt")
		if !ok {
			t.Errorf("%s: a fixture's name must end in .txt (see doc.go)", rel)
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		dst := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		lang, _, _ := strings.Cut(filepath.ToSlash(rel), "/")
		out[filepath.ToSlash(name)] = annotations(t, path, lang)
		return os.WriteFile(dst, b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestEveryRuleHasFixtures(t *testing.T) {
	pack := loadPack(t)
	found, clean := map[string]bool{}, map[string]bool{}
	for path, lines := range fixtures(t, t.TempDir()) {
		for n, w := range lines {
			maps.Copy(found, w.found)
			maps.Copy(clean, w.clean)
			for _, set := range []map[string]bool{w.found, w.clean} {
				for key := range set {
					if _, ok := pack[key]; !ok {
						t.Errorf("%s:%d: no rule %s", path, n, key)
					}
				}
			}
		}
	}
	for key := range pack {
		if !found[key] || !clean[key] {
			t.Errorf("%s: needs a vulnerable (ruleid) and a safe (ok) case", key)
		}
	}
}

// TestPackFindings runs the pinned Opengrep the way a scan does, one language at
// a time (RUN=TestPackFindings/php make test-rules). WARDEN_OPENGREP is its path;
// scripts/test-rules.sh sets it.
func TestPackFindings(t *testing.T) {
	bin := os.Getenv("WARDEN_OPENGREP")
	if bin == "" {
		t.Skip("WARDEN_OPENGREP not set: run make test-rules")
	}
	pack := loadPack(t)
	src := t.TempDir()
	byLang := map[string]map[string]map[int]want{}
	for path, lines := range fixtures(t, src) {
		lang, _, _ := strings.Cut(path, "/")
		if byLang[lang] == nil {
			byLang[lang] = map[string]map[int]want{}
		}
		byLang[lang][path] = lines
	}
	for _, lang := range slices.Sorted(maps.Keys(byLang)) {
		t.Run(lang, func(t *testing.T) { checkFindings(t, bin, pack, src, lang, byLang[lang]) })
	}
}

func checkFindings(t *testing.T, bin string, pack map[string]rule, src, lang string, files map[string]map[int]want) {
	tmp := t.TempDir()
	// As in the mirror: the rule ids come from the directories below "rules".
	if err := os.CopyFS(filepath.Join(tmp, "rules", "wdn", lang), os.DirFS(filepath.Join(packDir, lang))); err != nil {
		t.Fatal(err)
	}
	report := filepath.Join(tmp, "out.json")
	// The scan's own flags (sandbox.Tools), but JSON output, which has the errors,
	// and a timeout that a busy machine doesn't hit.
	cmd := exec.Command(bin, "scan", "--config", "rules", "--disable-nosem", "--taint-intrafile",
		"--timeout", "60", "--disable-version-check", "--json", "--output", report, filepath.Join(src, lang))
	cmd.Dir = tmp
	// No LANG, so that rules load in a container that sets none either.
	cmd.Env = []string{"HOME=" + src, "PATH=" + os.Getenv("PATH")}
	out, runErr := cmd.CombinedOutput()
	b, err := os.ReadFile(report)
	if err != nil {
		t.Fatalf("opengrep: %v\n%s", runErr, out)
	}
	var res struct {
		Results []struct {
			CheckID string `json:"check_id"`
			Path    string `json:"path"`
			Start   struct {
				Line int `json:"line"`
			} `json:"start"`
		} `json:"results"`
		Errors []struct {
			Message string `json:"message"`
			Path    string `json:"path"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(b, &res); err != nil {
		t.Fatal(err)
	}
	if runErr != nil && len(res.Errors) == 0 {
		t.Errorf("opengrep: %v\n%s", runErr, out)
	}
	for _, e := range res.Errors {
		t.Errorf("opengrep error in %q: %s", e.Path, e.Message)
	}
	type at struct {
		path, key string
		line      int
	}
	got := map[at]bool{}
	for _, r := range res.Results {
		rel, err := filepath.Rel(src, r.Path)
		if err != nil {
			t.Fatal(err)
		}
		_, key, ok := strings.Cut(r.CheckID, "wdn.")
		if _, known := pack[key]; !ok || !known {
			t.Errorf("finding with the unknown id %q", r.CheckID)
			continue
		}
		f := at{filepath.ToSlash(rel), key, r.Start.Line}
		if !got[f] && !files[f.path][f.line].found[key] {
			t.Errorf("%s:%d: unexpected finding of %s", f.path, f.line, key)
		}
		got[f] = true
	}
	for path, lines := range files {
		for n, w := range lines {
			for key := range w.found {
				if !got[at{path, key, n}] {
					t.Errorf("%s:%d: %s found nothing", path, n, key)
				}
			}
		}
	}
}

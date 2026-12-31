package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

// Real vulnerabilities (-mode cve): published data sets that name, for each CVE,
// the functions its fix changed. A CVE is found when a finding of the right
// class passes the way each data set's paper counts it (benchmarks/README.md).

// cveSet is an entry of benchmarks/cve.json: somebody's data set, fetched at a
// pinned commit and never committed here, or Warden's own list (fresh.go).
type cveSet struct {
	Language string `json:"language"`
	Repo     string `json:"repo,omitempty"`
	Commit   string `json:"commit,omitempty"`
	// File: a data set that is committed here instead (benchmarks/<File>).
	File    string `json:"file,omitempty"`
	Format  string `json:"format"` // cwe-bench-java, pysastbench or warden-fresh
	Paper   string `json:"paper,omitempty"`
	License string `json:"license"`
	// Pins: for a data set that names versions only in words, the commits
	// they stand for (benchmarks/<Pins>).
	Pins string `json:"pins,omitempty"`
}

// label is one function that a CVE's fix changed. Java has Class and Func,
// Python the dotted path in Func ("" is the whole file).
type label struct {
	File, Class, Func string
}

// cve is one vulnerability of a data set.
type cve struct {
	ID         string // unique in its set: the CVE, or the data set's own slug
	CVE        string
	CWE        int
	Class      string // a key of accepted
	Labels     []label
	Vulnerable source
	Patched    *source // nil: never fixed, or no commit known
	Skip       string  // why it can't be scored
}

// cweClass: the classes the data sets cover.
var cweClass = map[int]string{
	22: "pathtraver", 77: "cmdi", 78: "cmdi", 79: "xss", 89: "sqli", 94: "codeinj", 502: "deserialization",
	611: "xxe", 918: "ssrf", 1336: "codeinj",
}

var (
	cveID   = regexp.MustCompile(`CVE-\d{4}-\d{4,7}$`)
	cweID   = regexp.MustCompile(`^(?:CWE-)?0*([1-9]\d{0,3})$`)
	pyLabel = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$`)
)

const (
	maxDatasetBytes = 16 << 20
	maxDatasetRows  = 20_000
	maxLabels       = 500 // of one CVE
)

// missReasons are the values of benchmarks/cve-misses.json, which says why a
// CVE isn't found, for whoever plans what to build next. They were read from the code
// and its fix by hand; the tool only counts them.
var missReasons = []struct{ key, text string }{
	{"cross-file", "the input and the dangerous call are in different files of the project"},
	{"source-sink", "both are in one file, and the rules don't know the source or the call"},
	{"library", "the input is an argument of the library's own public API, so no source is in the project"},
	{"weak-check", "there is a check or an escape, and the flaw is in it"},
	{"logic", "no flow into a dangerous call: a missing permission, a design or configuration flaw"},
	{"template", "the output is in a template or in browser code"},
	{"cwe", "a rule reports the place with a CWE of another class"},
	{"label", "the labelled functions are missing in the vulnerable version or have nothing to do with the flaw"},
}

// loadMisses reads data set → CVE → reason; a file that isn't there is empty.
func loadMisses(root string) (map[string]map[string]string, error) {
	raw, err := os.ReadFile(filepath.Join(root, "benchmarks/cve-misses.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	out := map[string]map[string]string{}
	if err := decodeStrict(raw, &out); err != nil {
		return nil, fmt.Errorf("cve-misses.json: %w", err)
	}
	for _, set := range out {
		for id, r := range set {
			if !cveID.MatchString(id) || !slices.ContainsFunc(missReasons, func(m struct{ key, text string }) bool { return m.key == r }) {
				return nil, fmt.Errorf("cve-misses.json: %.40q has an unknown reason %.40q", id, r)
			}
		}
	}
	return out, nil
}

// markdownMisses counts why the missed CVEs of each data set are missed.
func markdownMisses(scores []*cveScore, misses map[string]map[string]string) string {
	// Nobody has read the misses of a set that is kept unseen, and nobody should.
	scores = slices.DeleteFunc(slices.Clone(scores), func(s *cveScore) bool { return misses[s.Name] == nil })
	if len(scores) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n| Why a CVE is missed |")
	for _, s := range scores {
		b.WriteString(" " + s.Name + " |")
	}
	b.WriteString("\n|---|" + strings.Repeat("--:|", len(scores)) + "\n")
	count := func(text string, is func(set string, r cveResult) bool) {
		b.WriteString("| " + text + " |")
		for _, s := range scores {
			n := 0
			for _, r := range s.Results {
				if r.Skip == "" && !r.Vulnerable.Found && is(s.Name, r) {
					n++
				}
			}
			fmt.Fprintf(&b, " %d |", n)
		}
		b.WriteString("\n")
	}
	// A rule that ran out of time isn't a rule that misses.
	count("Opengrep gave up on a rule or a part of a labelled file", func(_ string, r cveResult) bool { return len(r.Lost) > 0 })
	for _, m := range missReasons {
		count("`"+m.key+"`: "+m.text, func(set string, r cveResult) bool { return len(r.Lost) == 0 && misses[set][r.CVE] == m.key })
	}
	count("not read yet", func(set string, r cveResult) bool { return len(r.Lost) == 0 && misses[set][r.CVE] == "" })
	return b.String()
}

// readCapped reads a data file of a fetched data set through its root, so a link
// in it can't lead elsewhere.
func readCapped(dir, name string) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	st, err := root.Stat(name)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxDatasetBytes {
		return nil, fmt.Errorf("%s: not a regular file of at most %d bytes", name, maxDatasetBytes)
	}
	return root.ReadFile(name)
}

// table is a CSV with a header, as one map per row. Every wanted column must exist.
func table(raw []byte, want ...string) ([]map[string]string, error) {
	r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(raw, []byte("\ufeff"))))
	head, err := r.Read()
	if err != nil {
		return nil, err
	}
	for _, w := range want {
		if !slices.Contains(head, w) {
			return nil, fmt.Errorf("no column %q", w)
		}
	}
	rows, err := r.ReadAll()
	if err != nil {
		return nil, err
	}
	if len(rows) > maxDatasetRows {
		return nil, fmt.Errorf("more than %d rows", maxDatasetRows)
	}
	out := make([]map[string]string, len(rows))
	for i, row := range rows {
		out[i] = map[string]string{}
		for j, v := range row {
			out[i][head[j]] = strings.TrimSpace(v)
		}
	}
	return out, nil
}

func parseCWE(s string) (int, error) {
	m := cweID.FindStringSubmatch(s)
	if m == nil {
		return 0, fmt.Errorf("unexpected CWE %.40q", s)
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || cweClass[n] == "" {
		return 0, fmt.Errorf("CWE %.40q has no class here", s)
	}
	return n, nil
}

// addLabel skips a label seen before and tests, which the IRIS paper's scoring
// leaves out too.
func (c *cve) addLabel(l label) error {
	if !safePath(l.File) {
		return fmt.Errorf("%s: unusable path %.200q", c.ID, l.File)
	}
	if slices.Contains(c.Labels, l) {
		return nil
	}
	if c.Labels = append(c.Labels, l); len(c.Labels) > maxLabels {
		return fmt.Errorf("%s: more than %d labels", c.ID, maxLabels)
	}
	return nil
}

func (c *cve) files() []string {
	var out []string
	for _, l := range c.Labels {
		if !slices.Contains(out, l.File) {
			out = append(out, l.File)
		}
	}
	return out
}

// loadCWEBenchJava reads https://github.com/iris-sast/cwe-bench-java: a CVE per
// row of project_info.csv, its functions in fix_info.csv.
func loadCWEBenchJava(projectInfo, fixInfo []byte) ([]*cve, error) {
	projects, err := table(projectInfo, "project_slug", "cve_id", "cwe_id", "github_url", "buggy_commit_id", "fix_commit_ids")
	if err != nil {
		return nil, fmt.Errorf("project_info.csv: %w", err)
	}
	fixes, err := table(fixInfo, "project_slug", "cve_id", "github_repository_name", "file", "class", "method")
	if err != nil {
		return nil, fmt.Errorf("fix_info.csv: %w", err)
	}
	bySlug, byCVE := map[string][]map[string]string{}, map[string][]map[string]string{}
	for _, f := range fixes {
		if strings.Contains(f["file"], "src/test") {
			continue
		}
		bySlug[f["project_slug"]] = append(bySlug[f["project_slug"]], f)
		// Some slugs of fix_info carry a suffix that project_info doesn't have.
		key := f["cve_id"] + "/" + f["github_repository_name"]
		byCVE[key] = append(byCVE[key], f)
	}
	var out []*cve
	for _, p := range projects {
		c := &cve{ID: p["project_slug"], CVE: p["cve_id"]}
		if !projectID.MatchString(c.ID) || !cveID.MatchString(c.CVE) {
			return nil, fmt.Errorf("project_info.csv: unusable row %.80q", c.ID)
		}
		if c.CWE, err = parseCWE(p["cwe_id"]); err != nil {
			return nil, fmt.Errorf("%s: %w", c.ID, err)
		}
		c.Class = cweClass[c.CWE]
		rows := bySlug[c.ID]
		if rows == nil {
			rows = byCVE[c.CVE+"/"+path.Base(p["github_url"])]
		}
		for _, f := range rows {
			// A row without a method is a change to a field or the class itself: the
			// paper's scoring can't match it either, but the file is still scanned.
			if err := c.addLabel(label{f["file"], f["class"], f["method"]}); err != nil {
				return nil, err
			}
		}
		if len(c.Labels) == 0 {
			c.Skip = "the data set labels no function"
		}
		c.Vulnerable = source{ID: c.ID, Repo: p["github_url"], Commit: p["buggy_commit_id"], Files: c.files()}
		// "Sequentially ordered": the last commit has all of the fix.
		if ids := strings.Split(p["fix_commit_ids"], ";"); commitID.MatchString(strings.TrimSpace(ids[len(ids)-1])) {
			fixed := c.Vulnerable
			fixed.Commit = strings.TrimSpace(ids[len(ids)-1])
			c.Patched = &fixed
		}
		out = append(out, c)
	}
	return out, nil
}

// pin is where the versions of one PySASTBench CVE are.
type pin struct {
	Repo       string `json:"repo,omitempty"` // when the data set's own link is wrong
	Vulnerable string `json:"vulnerable,omitempty"`
	Patched    string `json:"patched,omitempty"`
	Note       string `json:"note"`
}

// loadPySASTBench reads https://github.com/Victor725/PySASTBench: a CVE per row
// of RealworldDataset.csv, with "file:Class.method; …" as its place.
func loadPySASTBench(dataset []byte, pins map[string]pin) ([]*cve, error) {
	rows, err := table(dataset, "CVE", "CWE Type", "vul position", "project")
	if err != nil {
		return nil, fmt.Errorf("RealworldDataset.csv: %w", err)
	}
	var out []*cve
	for _, r := range rows {
		id := cveID.FindString(r["CVE"])
		if id == "" {
			return nil, fmt.Errorf("RealworldDataset.csv: unusable CVE %.80q", r["CVE"])
		}
		c := &cve{ID: id, CVE: id}
		first, _, _ := strings.Cut(r["CWE Type"], ";") // "94;664,707": its CWE, then its pillars
		if c.CWE, err = parseCWE(first); err != nil {
			return nil, fmt.Errorf("%s: %w", id, err)
		}
		c.Class = cweClass[c.CWE]
		for place := range strings.SplitSeq(r["vul position"], ";") {
			file, fn, _ := strings.Cut(strings.TrimSpace(place), ":")
			// One row has "Class:method". The paper's own script never matches it.
			fn = strings.ReplaceAll(fn, ":", ".")
			if fn != "" && !pyLabel.MatchString(fn) {
				return nil, fmt.Errorf("%s: unusable place %.200q", id, place)
			}
			if err := c.addLabel(label{File: file, Func: fn}); err != nil {
				return nil, err
			}
		}
		p, ok := pins[id]
		if p.Repo == "" {
			// Several cells repeat the link without a separator.
			url := r["project"]
			if i := strings.LastIndex(url, "https://"); i > 0 {
				url = url[i:]
			}
			p.Repo = url
		}
		c.Vulnerable = source{ID: id, Repo: p.Repo, Commit: p.Vulnerable, Files: c.files()}
		if p.Patched != "" {
			fixed := c.Vulnerable
			fixed.Commit = p.Patched
			c.Patched = &fixed
		}
		if !ok || p.Vulnerable == "" {
			c.Skip = cmp.Or(p.Note, "no commit known for the vulnerable version")
		}
		out = append(out, c)
	}
	return out, nil
}

func decodeStrict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("more than one JSON value")
	}
	return nil
}

// source is how a report names where the set comes from.
func (e cveSet) source() string {
	if e.File != "" {
		return "benchmarks/" + e.File
	}
	return e.Repo + " @ " + e.Commit
}

func loadCVESets(root string) (map[string]cveSet, error) {
	p := filepath.Join(root, "benchmarks/cve.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	sets := map[string]cveSet{}
	if err := decodeStrict(raw, &sets); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	return sets, nil
}

func (e cveSet) load(root, name string) ([]*cve, error) {
	dir := filepath.Join(root, ".cache/bench/corpora", name+"-"+e.Commit)
	read := func(file string) []byte {
		if raw, err := readCapped(dir, file); err == nil {
			return raw
		}
		return nil
	}
	var out []*cve
	var err error
	switch e.Format {
	case "cwe-bench-java":
		out, err = loadCWEBenchJava(read("data/project_info.csv"), read("data/fix_info.csv"))
	case "pysastbench":
		pins := map[string]pin{}
		raw, rerr := os.ReadFile(filepath.Join(root, "benchmarks", filepath.Base(e.Pins)))
		if rerr != nil {
			return nil, rerr
		}
		if err := decodeStrict(raw, &pins); err != nil {
			return nil, fmt.Errorf("%s: %w", e.Pins, err)
		}
		out, err = loadPySASTBench(read("RealworldDataset.csv"), pins)
	case "warden-fresh":
		raw, rerr := os.ReadFile(filepath.Join(root, "benchmarks", filepath.Base(e.File)))
		if rerr != nil {
			return nil, rerr
		}
		out, err = loadFresh(raw, name)
	default:
		return nil, fmt.Errorf("%s: unknown format %q", name, e.Format)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w (scripts/bench.sh cve fetches it)", name, err)
	}
	seen := map[string]bool{}
	for _, c := range out {
		if seen[c.ID] {
			return nil, fmt.Errorf("%s: %s is listed twice", name, c.ID)
		}
		seen[c.ID] = true
		if c.Skip != "" {
			continue
		}
		if err := c.Vulnerable.check(); err != nil {
			return nil, err
		}
		if c.Patched != nil {
			if err := c.Patched.check(); err != nil {
				return nil, err
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no CVEs", name)
	}
	return out, nil
}

// at reports whether a finding is at one of the labelled functions. In Java any
// step of its flow counts (the IRIS paper's "a path passing through"), in
// Python only the line it is reported on (the PySASTBench script's rule), unless
// anyStep asks for the wider rule there too.
func (c *cve) at(f sarif.Finding, file string, spans map[string]scopes, prefix string, anyStep bool) bool {
	hit := func(file string, line int) bool {
		rel, ok := strings.CutPrefix(file, prefix)
		if !ok {
			return false
		}
		s := spans[file]
		for _, l := range c.Labels {
			if l.File != rel {
				continue
			}
			if strings.HasSuffix(rel, ".java") {
				if l.Func != "" && s.innermost(line, false) == l.Func && s.innermost(line, true) == l.Class {
					return true
				}
			} else if l.Func == "" || s.path(line) == l.Func {
				return true // without a function, the label is the file, as in the paper's script
			}
		}
		return false
	}
	if hit(file, f.Line()) {
		return true
	}
	if anyStep || strings.HasSuffix(file, ".java") {
		for _, step := range f.DataFlow {
			if hit(step.FilePath, step.Line) {
				return true
			}
		}
	}
	return false
}

// verdict is what the findings in one version of a CVE's code say.
type verdict struct {
	Found bool `json:"found"` // right function, right class
	High  bool `json:"high"`  // the same, by a finding of High or Critical severity
	Place bool `json:"place"` // right function, any CWE
	File  bool `json:"file"`  // right class, anywhere in a labelled file
	// Rules that gave Found, or else Place.
	Rules []string `json:"rules,omitempty"`
}

// resolve completes Python labels that name no function of the vulnerable
// version, such as a method without its class: the functions of that file with
// the same last name take their place. It returns how many labels it replaced.
func (c *cve) resolve(spans map[string]scopes, prefix string) int {
	last := func(name string) string { return name[strings.LastIndexByte(name, '.')+1:] }
	var out []label
	n := 0
	for _, l := range c.Labels {
		s := spans[prefix+l.File]
		if !strings.HasSuffix(l.File, ".py") || l.Func == "" || slices.ContainsFunc(s, func(x span) bool { return x.Name == l.Func }) {
			out = append(out, l)
			continue
		}
		found := false
		for _, x := range s {
			if !x.Class && last(x.Name) == last(l.Func) {
				found = true
				if y := (label{File: l.File, Func: x.Name}); !slices.Contains(out, y) {
					out = append(out, y)
				}
			}
		}
		if found {
			n++
		} else {
			out = append(out, l)
		}
	}
	c.Labels = out
	return n
}

// present counts the labelled functions that a version's files have.
func (c *cve) present(spans map[string]scopes, prefix string) int {
	n := 0
	for _, l := range c.Labels {
		s, ok := spans[prefix+l.File]
		if ok && (l.Func == "" && l.Class == "" || slices.ContainsFunc(s, func(x span) bool { return !x.Class && x.Name == l.Func })) {
			n++
		}
	}
	return n
}

func (c *cve) judge(findings []sarif.Finding, spans map[string]scopes, prefix string) verdict {
	var v verdict
	var right, other []string
	for _, f := range findings {
		rel, ok := strings.CutPrefix(f.FilePath, prefix)
		if !ok {
			continue
		}
		class, place := anyCWE(f.CWE, accepted[c.Class]), c.at(f, f.FilePath, spans, prefix, false)
		switch {
		case class && place:
			v.Found, v.Place = true, true
			v.High = v.High || severity.Rank(f.Severity) <= severity.Rank(severity.High)
			right = append(right, f.RuleID)
		case place:
			v.Place = true
			other = append(other, f.RuleID)
		}
		v.File = v.File || class && slices.Contains(c.files(), rel)
	}
	if v.Rules = right; !v.Found {
		v.Rules = other
	}
	slices.Sort(v.Rules)
	v.Rules = slices.Compact(v.Rules)
	return v
}

// cveResult is one CVE in the report.
type cveResult struct {
	ID         string   `json:"id"`
	CVE        string   `json:"cve"`
	CWE        int      `json:"cwe"`
	Vulnerable verdict  `json:"vulnerable"`
	Patched    *verdict `json:"patched,omitempty"` // null when there is no fixed version
	// Labels is how many of the labelled functions the vulnerable version has.
	// None: the fix put its check into new code, and no scan can hit that.
	Labels int `json:"labels_present"`
	// Completed: labels that name no function, matched by the last part of the name.
	Completed int `json:"labels_completed,omitempty"`
	// Lost: labelled files that Opengrep reported it didn't analyze in full.
	Lost []string `json:"lost,omitempty"`
	Skip string   `json:"skip,omitempty"`
	Full *volume  `json:"whole_project,omitempty"`
}

// volume is what a scan of a whole project reports.
type volume struct {
	Files, Lines int
	High         int  // findings of High or Critical severity, any class
	Alerts       int  // findings of the CVE's class
	Hits         int  // of those, at the labelled functions
	Found        bool // the same verdict as on the labelled files alone?
	Unanalyzed   int  // files that no rule looked at: the counts are lower bounds
	Seconds      float64
	Error        string `json:",omitempty"`
}

// cveScore sums up one data set.
type cveScore struct {
	Name     string          `json:"name"`
	Source   string          `json:"source"`
	Total    int             `json:"cves"`
	Skipped  int             `json:"skipped"`
	High     int             `json:"found_high"`
	Place    int             `json:"right_place_any_cwe"`
	CWEs     map[int]*cweSum `json:"by_cwe"`
	Results  []cveResult     `json:"results"`
	NoFix    int             `json:"without_a_fixed_version"`
	FixPlace int             `json:"fixed_right_place_any_cwe"`
}

type cweSum struct {
	tally
	High  int `json:"found_high"`
	Place int `json:"right_place_any_cwe"`
}

// add counts one CVE: its vulnerable version as a vulnerable case and, when
// there is one, its fixed version as a safe case.
func (s *cveScore) add(r cveResult, g *groupScore, class string) {
	s.Results = append(s.Results, r)
	s.Total++
	if r.Skip != "" {
		s.Skipped++
		return
	}
	sum := s.CWEs[r.CWE]
	if sum == nil {
		sum = &cweSum{}
		s.CWEs[r.CWE] = sum
	}
	t := g.Classes[class]
	if t == nil {
		t = &tally{}
		g.Classes[class] = t
	}
	for _, x := range []*tally{&sum.tally, t, &g.Total} {
		x.add(true, r.Vulnerable.Found)
		if r.Patched != nil {
			x.add(false, r.Patched.Found)
		}
	}
	if r.Vulnerable.High {
		sum.High++
		s.High++
	}
	if r.Vulnerable.Place {
		sum.Place++
		s.Place++
	}
	if !r.Vulnerable.Found {
		g.Missed = append(g.Missed, r.ID)
	}
	switch {
	case r.Patched == nil:
		s.NoFix++
	default:
		if r.Patched.Found {
			g.FalseAlarms = append(g.FalseAlarms, r.ID)
		}
		if r.Patched.Place {
			s.FixPlace++
		}
	}
}

// fetchAll fetches sources a few at a time; the errors stand at their index.
func fetchAll(ctx context.Context, cache string, srcs []source) ([]string, []error) {
	dirs, errs := make([]string, len(srcs)), make([]error, len(srcs))
	slots := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i, s := range srcs {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			dirs[i], errs[i] = s.fetch(ctx, cache)
		})
	}
	wg.Wait()
	return dirs, errs
}

// cveCorpus is the scan of one data set: the labelled files of every CVE, before
// and after the fix. Opengrep's analysis ends at the file, so a scan of the
// whole project can't find more in them (-whole-projects checks that).
func cveCorpus(ctx context.Context, name string, cves []*cve, cache string) (*corpus, error) {
	var srcs []source
	var of []*cve
	var sides []string
	for _, c := range cves {
		if c.Skip != "" {
			continue
		}
		srcs, of, sides = append(srcs, c.Vulnerable), append(of, c), append(sides, "vulnerable")
		if c.Patched != nil {
			srcs, of, sides = append(srcs, *c.Patched), append(of, c), append(sides, "patched")
		}
	}
	dirs, errs := fetchAll(ctx, cache, srcs)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	out := &corpus{Name: name, Files: map[string]string{}}
	for i, c := range of {
		if errs[i] == nil {
			errs[i] = out.addTree(dirs[i], c.prefix(name, sides[i]))
		}
		if errs[i] == nil {
			continue
		}
		fmt.Fprintf(os.Stderr, "    %s, %s: %v\n", c.ID, sides[i], errs[i])
		if sides[i] == "vulnerable" {
			c.Skip = "the vulnerable version can't be fetched"
			if errors.Is(errs[i], errNoFiles) {
				c.Skip = "the vulnerable version has none of the labelled files"
			}
		} else {
			c.Patched = nil
		}
	}
	return out, nil
}

func (c *cve) prefix(set, side string) string { return path.Join(set, c.ID, side) + "/" }

// readSpans reads the functions of the files that have labels.
func readSpans(files map[string]string, want func(rel string) bool) (map[string]scopes, error) {
	out := map[string]scopes{}
	for rel, p := range files {
		if !want(rel) {
			continue
		}
		src, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		out[rel] = spansOf(rel, src)
	}
	return out, nil
}

// runCVE measures Opengrep on the data sets.
func runCVE(ctx context.Context, s *scanner, root string, names []string, sets map[string]cveSet, only []string, whole bool) (*cveRuns, error) {
	cache := filepath.Join(root, ".cache/bench/cve")
	out := &cveRuns{board: &scoreboard{}}
	for _, name := range names {
		e := sets[name]
		cves, err := e.load(root, name)
		if err != nil {
			return nil, err
		}
		drawn := draw(name, cves)
		if len(only) > 0 {
			cves = slices.DeleteFunc(cves, func(c *cve) bool { return !slices.Contains(only, c.CVE) })
		}
		c, err := cveCorpus(ctx, name, cves, cache)
		if err != nil {
			return nil, err
		}
		if len(c.Files) == 0 {
			return nil, fmt.Errorf("%s: nothing could be fetched", name)
		}
		spans, err := readSpans(c.Files, func(string) bool { return true })
		if err != nil {
			return nil, err
		}
		res, err := s.scan(ctx, c)
		if err != nil {
			return nil, err
		}
		out.scans = append(out.scans, res)
		g := &groupScore{Name: name, Language: e.Language, Gated: true, Classes: map[string]*tally{}, Missed: []string{}, FalseAlarms: []string{}}
		sc := &cveScore{Name: name, Source: e.source(), CWEs: map[int]*cweSum{}}
		for _, v := range cves {
			r := cveResult{ID: v.ID, CVE: v.CVE, CWE: v.CWE, Skip: v.Skip}
			if v.Skip == "" {
				before := v.prefix(name, "vulnerable")
				r.Completed = v.resolve(spans, before)
				r.Vulnerable, r.Labels = v.judge(res.Findings, spans, before), v.present(spans, before)
				if v.Patched != nil {
					p := v.judge(res.Findings, spans, v.prefix(name, "patched"))
					r.Patched = &p
				}
				for _, n := range res.Notes.Files {
					if rel, ok := strings.CutPrefix(n.Path, before); ok {
						r.Lost = append(r.Lost, fmt.Sprintf("%s: %s %s", rel, n.Reason, strings.Join(n.Rules, " ")))
					}
				}
				if whole {
					if r.Full, err = v.wholeProject(ctx, s, name, e.Language, filepath.Join(root, ".cache/bench/cve-whole")); err != nil {
						return nil, err
					}
					if r.Full.Error == "" && r.Full.Found != r.Vulnerable.Found {
						fmt.Fprintf(os.Stderr, "    %s: found in the labelled files: %t, in the whole project: %t\n", v.ID, r.Vulnerable.Found, r.Full.Found)
					}
				}
			}
			sc.add(r, g, v.Class)
		}
		out.board.Groups, out.scores = append(out.board.Groups, g), append(out.scores, sc)
		out.sets = append(out.sets, &cveRun{name: name, language: e.Language, cves: cves, sample: drawn, spans: spans, findings: res.Findings})
	}
	return out, nil
}

// cveRuns is what Opengrep's part of -mode cve gives.
type cveRuns struct {
	scores []*cveScore
	board  *scoreboard // what the thresholds are checked against
	scans  []*scanResult
	sets   []*cveRun // for Joern's part
}

// wholeProject scans every file of the data set's language in the vulnerable
// version, for the number of alerts that the labelled files alone can't tell.
func (c *cve) wholeProject(ctx context.Context, s *scanner, set, language, cache string) (*volume, error) {
	src := c.Vulnerable
	src.Files, src.Ext = nil, map[string]string{"java": ".java", "python": ".py"}[language]
	if src.Ext == "" {
		return nil, fmt.Errorf("%s: no file extension for %q", set, language)
	}
	failed := func(err error) (*volume, error) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		fmt.Fprintf(os.Stderr, "    %s, whole project: %v\n", c.ID, err)
		return &volume{Error: fmt.Sprintf("%.300s", err)}, nil
	}
	dir, err := src.fetch(ctx, cache)
	if err != nil {
		return failed(err)
	}
	all := &corpus{Name: set + "-whole." + c.ID, Files: map[string]string{}}
	if err := all.addTree(dir, ""); err != nil {
		return failed(err)
	}
	labelled := c.files()
	spans, err := readSpans(all.Files, func(rel string) bool { return slices.Contains(labelled, rel) })
	if err != nil {
		return failed(err)
	}
	v := &volume{Files: len(all.Files)}
	if v.Lines, err = countLines(all.Files); err != nil {
		return failed(err)
	}
	res, err := s.scan(ctx, all)
	if err != nil {
		return failed(err)
	}
	v.Seconds, v.Unanalyzed = res.Duration.Seconds(), res.Notes.Unanalyzed
	for _, f := range res.Findings {
		if severity.Rank(f.Severity) <= severity.Rank(severity.High) {
			v.High++
		}
		if anyCWE(f.CWE, accepted[c.Class]) {
			v.Alerts++
			if c.at(f, f.FilePath, spans, "", false) {
				v.Hits++
			}
		}
	}
	v.Found = v.Hits > 0
	return v, nil
}

// codeExts are the files whose lines count as code.
var codeExts = []string{".java", ".kt", ".kts", ".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".go", ".rb", ".php", ".cs"}

func countLines(files map[string]string) (int, error) {
	n := 0
	for rel, p := range files {
		if !slices.Contains(codeExts, path.Ext(rel)) {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return 0, err
		}
		n += bytes.Count(b, []byte("\n"))
	}
	return n, nil
}

// markdownCVE is the results as tables.
func markdownCVE(scores []*cveScore) string {
	var b strings.Builder
	b.WriteString("| Data set | CWE | CVEs | Found | Found, High or above | Right function, any CWE | Fixed versions | Still flagged | Recall | Precision |\n")
	b.WriteString("|---|---|--:|--:|--:|--:|--:|--:|--:|--:|\n")
	for _, s := range scores {
		all := cweSum{High: s.High, Place: s.Place}
		for _, cwe := range slices.Sorted(maps.Keys(s.CWEs)) {
			c := s.CWEs[cwe]
			all.TP, all.FN, all.FP, all.TN = all.TP+c.TP, all.FN+c.FN, all.FP+c.FP, all.TN+c.TN
			fmt.Fprintf(&b, "| %s | %d | %s\n", s.Name, cwe, c.cells())
		}
		fmt.Fprintf(&b, "| %s | all | %s\n", s.Name, all.cells())
	}
	for _, s := range scores {
		fmt.Fprintf(&b, "\n%s: %d CVEs, %d left out", s.Name, s.Total, s.Skipped)
		if s.Skipped > 0 {
			why := map[string]int{}
			for _, r := range s.Results {
				if r.Skip != "" {
					why[r.Skip]++
				}
			}
			var parts []string
			for _, k := range slices.Sorted(maps.Keys(why)) {
				parts = append(parts, fmt.Sprintf("%s: %d", k, why[k]))
			}
			b.WriteString(" (" + strings.Join(parts, "; ") + ")")
		}
		fmt.Fprintf(&b, ". %d of the scored ones have no fixed version.\n", s.NoFix)
		completed, hits, absent := 0, 0, 0
		for _, r := range s.Results {
			switch {
			case r.Skip != "":
			case r.Completed > 0:
				completed++
				if r.Vulnerable.Found {
					hits++
				}
			case r.Labels == 0:
				absent++
			}
		}
		if completed > 0 {
			fmt.Fprintf(&b, "%d have a label that names no function as written; it was matched by its last part, and %d of them were found.\n", completed, hits)
		}
		if absent > 0 {
			fmt.Fprintf(&b, "In %d the vulnerable version has none of the labelled functions, so no finding can count.\n", absent)
		}
		if v := wholeSummary(s); v != "" {
			b.WriteString("\n" + v + "\n")
		}
	}
	return b.String()
}

func (c cweSum) cells() string {
	m := toMetrics(c.tally)
	return fmt.Sprintf("%d | %d | %d | %d | %d | %d | %s | %s |", c.TP+c.FN, c.TP, c.High, c.Place, c.FP+c.TN, c.FP, show(m.Recall), show(m.Precision))
}

// wholeSummary sums up the scans of whole projects. The false discovery rate is
// the IRIS paper's: the mean over projects with at least one alert, where any
// alert outside the labelled functions counts as false.
func wholeSummary(s *cveScore) string {
	var n, failed, lines, high, alerts, found, changed, withAlerts, unanalyzed int
	fdr := 0.0
	for _, r := range s.Results {
		v := r.Full
		switch {
		case v == nil:
			continue
		case v.Error != "":
			failed++
			continue
		}
		n++
		lines, high, alerts, unanalyzed = lines+v.Lines, high+v.High, alerts+v.Alerts, unanalyzed+v.Unanalyzed
		if v.Found {
			found++
		}
		if v.Found != r.Vulnerable.Found {
			changed++
		}
		if v.Alerts > 0 {
			withAlerts++
			fdr += 1 - float64(v.Hits)/float64(v.Alerts)
		}
	}
	if n == 0 {
		return ""
	}
	out := fmt.Sprintf("Whole projects: %d scanned (%d failed), %d lines. %d CVEs found (%d differ from the scan of the labelled files), "+
		"%d alerts of the CVE's class; average false discovery rate %s over the %d projects with one. %d findings of High or above, %.1f per 10,000 lines.",
		n, failed, lines, found, changed, alerts, show(pct(ratioF(fdr, withAlerts))), withAlerts, high, 10_000*float64(high)/float64(max(1, lines)))
	if unanalyzed > 0 {
		out += fmt.Sprintf(" Opengrep left out %d files, so the counts are lower bounds.", unanalyzed)
	}
	return out
}

func ratioF(sum float64, n int) float64 {
	if n == 0 {
		return ratio(0, 0)
	}
	return sum / float64(n)
}

package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// metrics is a tally with its rates in percent; null when undefined.
type metrics struct {
	tally
	Recall    *float64 `json:"recall_pct"`
	FPR       *float64 `json:"fpr_pct"`
	Precision *float64 `json:"precision_pct"`
	Youden    *float64 `json:"youden_pct"`
}

func pct(v float64) *float64 {
	if math.IsNaN(v) {
		return nil
	}
	v = math.Round(v*1000) / 10
	return &v
}

func toMetrics(t tally) metrics {
	return metrics{t, pct(t.recall()), pct(t.fpr()), pct(t.precision()), pct(t.youden())}
}

type groupReport struct {
	Name        string             `json:"name"`
	Language    string             `json:"language"`
	Gated       bool               `json:"gated"`
	Total       metrics            `json:"total"`
	MacroYouden *float64           `json:"macro_youden_pct"`
	Classes     map[string]metrics `json:"classes"`
	Missed      []string           `json:"missed"`
	FalseAlarms []string           `json:"false_alarms"`
	Duplicates  int                `json:"duplicate_findings"`
	WrongCWE    int                `json:"wrong_cwe_findings"`
}

type report struct {
	Date     string   `json:"date"`
	Opengrep string   `json:"opengrep"`
	Command  []string `json:"command"`
	Rules    string   `json:"rules"`
	// RuleFiles tells the mirror's layout: some twenty files (one per language)
	// or over a thousand (one per rule). The ids and findings are the same; the
	// load time, about 0.16 CPU s a file, isn't.
	RuleFiles int                `json:"rule_files"`
	Corpora   map[string]string  `json:"corpora"` // name -> commit, for the fetched ones
	Seconds   map[string]float64 `json:"scan_seconds"`
	Findings  int                `json:"findings"`
	Outside   int                `json:"findings_outside_cases"`
	Notices   []notice           `json:"scanner_notices"`
	Groups    []groupReport      `json:"groups"`
	Failures  []string           `json:"regressions"`
	// Flow is Joern's part (-tools opengrep,joern).
	Flow *flowReport `json:"joern,omitempty"`
	// Detail is the per-CVE or per-project part of the other modes.
	Detail json.RawMessage `json:"detail,omitempty"`
}

// flowReport is what the report says of Joern.
type flowReport struct {
	Version string       `json:"version"`
	Image   string       `json:"image"`
	Command []string     `json:"command"`
	Cases   *flowCases   `json:"cases,omitempty"`
	CVE     []*flowScore `json:"cve,omitempty"`
}

func (f *flowReport) headline(date string) string {
	return fmt.Sprintf("%s, Joern %s, image %.19s, `%s`", date, cmp.Or(f.Version, "without a result"), f.Image, strings.Join(f.Command, " "))
}

func (r *report) addGroups(b *scoreboard) {
	r.Outside = b.Outside
	for _, g := range b.Groups {
		gr := groupReport{
			Name: g.Name, Language: g.Language, Gated: g.Gated, Total: toMetrics(g.Total),
			MacroYouden: pct(g.macroYouden()), Classes: map[string]metrics{},
			Missed: g.Missed, FalseAlarms: g.FalseAlarms, Duplicates: g.Duplicates, WrongCWE: g.WrongCWE,
		}
		for class, t := range g.Classes {
			gr.Classes[class] = toMetrics(*t)
		}
		r.Groups = append(r.Groups, gr)
	}
}

func show(p *float64) string {
	if p == nil {
		return "-"
	}
	return fmt.Sprintf("%.0f%%", *p)
}

// markdown is the results as tables, for the terminal, a CI summary and
// benchmarks/README.md.
func (r *report) markdown() string {
	var b strings.Builder
	b.WriteString(r.headline() + "\n\n")
	b.WriteString(r.noticeSummary() + "\n\n")
	b.WriteString("| Corpus | TP | FN | FP | TN | Recall | FPR | Precision | Youden | Youden, mean of classes |\n")
	b.WriteString("|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|\n")
	for _, g := range r.Groups {
		name := g.Name
		if !g.Gated {
			name += " (not gated)"
		}
		fmt.Fprintf(&b, "| %s %s %s |\n", name, cells(g.Total), show(g.MacroYouden))
	}
	b.WriteString("\n| Corpus | Class | TP | FN | FP | TN | Recall | FPR | Precision | Youden |\n")
	b.WriteString("|---|---|--:|--:|--:|--:|--:|--:|--:|--:|\n")
	for _, g := range r.Groups {
		if !strings.HasPrefix(g.Name, "owasp-") {
			continue // too few cases per class to mean much; the JSON has them
		}
		for _, class := range slices.Sorted(maps.Keys(g.Classes)) {
			fmt.Fprintf(&b, "| %s | %s %s\n", g.Name, class, cells(g.Classes[class]))
		}
	}
	return b.String()
}

func (r *report) flowMarkdown() string {
	return r.Flow.headline(r.Date) + "\n\n" + r.Flow.Cases.markdown()
}

// shownCommand is the command for the report: a program among its arguments
// (the Opengrep driver) by its name only.
func shownCommand(cmd []string) []string {
	out := slices.Clone(cmd)
	for i := range out {
		if strings.Contains(out[i], "\n") {
			out[i] = "<opengrep_driver.py>"
		}
	}
	return out
}

// unanalyzed fails a run on the benchmark cases that left some of them out. They
// are small files: nothing in them is a reason to run out of time.
func unanalyzed(scans []*scanResult) (failures []string) {
	for _, r := range scans {
		if n := r.Notes.Unanalyzed; n > 0 {
			failures = append(failures, fmt.Sprintf("%s: Opengrep didn't analyze %d files", r.Corpus, n))
		}
	}
	return failures
}

func (r *report) headline() string {
	return fmt.Sprintf("%s, Opengrep %s, rules %s in %d files, `%s`", r.Date, r.Opengrep, r.Rules, r.RuleFiles, strings.Join(r.Command, " "))
}

// noticeSummary says what Opengrep gave up on, next to the scores it affects.
func (r *report) noticeSummary() string {
	if len(r.Notices) == 0 {
		return "Opengrep reported no timeouts or errors."
	}
	counts := map[string]int{}
	for _, n := range r.Notices {
		counts[n.Corpus+": "+n.Kind]++
	}
	var parts []string
	for _, k := range slices.Sorted(maps.Keys(counts)) {
		parts = append(parts, fmt.Sprintf("%s ×%d", k, counts[k]))
	}
	s := "Opengrep reported: " + strings.Join(parts, "; ") + "."
	if len(lossyNotices(r.Notices)) > 0 {
		s += " **Some findings were lost to timeouts or errors of this run: the recall is a lower bound.**"
	}
	return s
}

func cells(m metrics) string {
	return fmt.Sprintf("| %d | %d | %d | %d | %s | %s | %s | %s |", m.TP, m.FN, m.FP, m.TN,
		show(m.Recall), show(m.FPR), show(m.Precision), show(m.Youden))
}

// bounds are the worst rates that pass, in percent.
type bounds struct {
	MinRecall int `json:"min_recall_pct"`
	MaxFPR    int `json:"max_fpr_pct"`
}

type groupBounds struct {
	bounds
	Classes map[string]bounds `json:"classes,omitempty"`
}

// thresholds is benchmarks/thresholds.json.
type thresholds map[string]groupBounds

// Margins, in points below the measured recall and above the measured FPR.
// Opengrep is deterministic, so they aren't for noise: they leave room for a
// change that trades a case or two in a large corpus. In Warden's own corpus a
// single lost case is more than 3 points of a language, and fails.
const (
	totalMargin = 3
	classMargin = 5
	// classMinCases: a class is gated on its own when it has this many
	// vulnerable and this many safe cases; below that one case swings it.
	classMinCases = 10
)

func boundsOf(t tally, margin int) bounds {
	r, f := t.recall(), t.fpr()
	b := bounds{MinRecall: 0, MaxFPR: 100}
	// The epsilon keeps 0.29*100 = 28.999… at 29.
	if !math.IsNaN(r) {
		b.MinRecall = max(0, int(math.Floor(r*100+1e-9))-margin)
	}
	if !math.IsNaN(f) {
		b.MaxFPR = min(100, int(math.Ceil(f*100-1e-9))+margin)
	}
	return b
}

// update sets the thresholds of every gated group of the board and keeps the
// others (a run may cover some corpora only).
func (t thresholds) update(b *scoreboard) {
	for _, g := range b.Groups {
		if !g.Gated {
			continue
		}
		gb := groupBounds{bounds: boundsOf(g.Total, totalMargin)}
		for class, c := range g.Classes {
			if c.TP+c.FN >= classMinCases && c.FP+c.TN >= classMinCases {
				if gb.Classes == nil {
					gb.Classes = map[string]bounds{}
				}
				gb.Classes[class] = boundsOf(*c, classMargin)
			}
		}
		t[g.Name] = gb
	}
}

// check returns every threshold the board misses. corpora are the ones that
// ran; a group or class with a threshold that such a corpus no longer has is a
// failure, and so is a gated group without one: deleting cases or a language
// must not pass quietly.
func (t thresholds) check(b *scoreboard, corpora []string) []string {
	var out []string
	one := func(name string, m tally, want bounds) {
		if r := m.recall() * 100; !(r >= float64(want.MinRecall)-1e-9) {
			out = append(out, fmt.Sprintf("%s: recall %.1f%% is below %d%%", name, r, want.MinRecall))
		}
		if f := m.fpr() * 100; !(f <= float64(want.MaxFPR)+1e-9) {
			out = append(out, fmt.Sprintf("%s: false positive rate %.1f%% is above %d%%", name, f, want.MaxFPR))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(t)) {
		corpus, _, _ := strings.Cut(name, "/")
		if !slices.Contains(corpora, corpus) {
			continue
		}
		g := b.group(name)
		if g == nil {
			out = append(out, name+": has a threshold but no cases")
			continue
		}
		one(name, g.Total, t[name].bounds)
		for _, class := range slices.Sorted(maps.Keys(t[name].Classes)) {
			c := g.Classes[class]
			if c == nil {
				out = append(out, name+" "+class+": has a threshold but no cases")
				continue
			}
			one(name+" "+class, *c, t[name].Classes[class])
		}
	}
	for _, g := range b.Groups {
		if _, ok := t[g.Name]; g.Gated && !ok {
			out = append(out, g.Name+": has no threshold; run with -update")
		}
	}
	return out
}

func countRuleFiles(dir string) (n int, err error) {
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if ext := filepath.Ext(p); err == nil && !d.IsDir() && (ext == ".yaml" || ext == ".yml") {
			n++
		}
		return err
	})
	if err == nil && n == 0 {
		err = fmt.Errorf("no rule files in %s", dir)
	}
	return n, err
}

func loadThresholds(p string) (thresholds, error) {
	raw, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return thresholds{}, nil
	}
	if err != nil {
		return nil, err
	}
	t := thresholds{}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&t); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	return t, nil
}

func writeJSON(p string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, append(b, '\n'), 0o644)
}

// updateReadme replaces a generated section of benchmarks/README.md: "results"
// for the cases, "cve-results" and "realworld-results" for the other modes.
func updateReadme(p, section, table string) error {
	begin, end := "<!-- "+section+":begin (written by warden-bench -update) -->", "<!-- "+section+":end -->"
	raw, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	before, rest, ok := strings.Cut(string(raw), begin)
	_, after, ok2 := strings.Cut(rest, end)
	if !ok || !ok2 {
		return fmt.Errorf("%s has no %s section", p, section)
	}
	return os.WriteFile(p, []byte(before+begin+"\n"+table+end+after), 0o644)
}

func today() string { return time.Now().UTC().Format(time.DateOnly) }

package main

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

// flowUnit is benchmark code as Joern gets it: one project of one language, in
// its own layout, because imports and packages have to resolve. Opengrep gets the
// cases alone, in directories of the corpus.
type flowUnit struct {
	Name     string            // "owasp-java", "warden/kotlin"
	Language string            //
	Files    map[string]string // path in the project -> file on disk
	Case     map[string]string // path in the project -> path in the corpus, of the files with cases
}

// flowUnits are the corpus's parts in languages that Joern has rules for. dir is
// the checkout of a fetched corpus.
func flowUnits(c *corpus, e external, dir string) ([]*flowUnit, error) {
	if c.Name == wardenCorpus {
		return wardenUnits(c), nil
	}
	if flowExt[e.Language] != e.Ext {
		return nil, nil
	}
	u := &flowUnit{Name: c.Name, Language: e.Language, Files: map[string]string{}, Case: map[string]string{}}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			if err == nil && d.Name() == ".git" {
				return filepath.SkipDir
			}
			return err
		}
		base, ok := strings.CutSuffix(d.Name(), e.Ext)
		if !ok || !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if path.Dir(rel) == e.Cases && owaspName.MatchString(base) {
			in := c.Name + "/" + d.Name()
			if c.Files[in] == "" {
				return nil // not in the sample
			}
			u.Case[rel] = in
		}
		// The rest is what the cases call: some flows go through its helpers.
		u.Files[rel] = p
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(u.Case) != len(c.Files) {
		return nil, fmt.Errorf("%s: %d of %d cases in %s", c.Name, len(u.Case), len(c.Files), dir)
	}
	return []*flowUnit{u}, nil
}

func wardenUnits(c *corpus) []*flowUnit {
	var out []*flowUnit
	for _, lang := range slices.Sorted(maps.Keys(flowExt)) {
		u := &flowUnit{Name: c.Name + "/" + lang, Language: lang, Files: map[string]string{}, Case: map[string]string{}}
		for rel, p := range c.Files {
			if in, ok := strings.CutPrefix(rel, u.Name+"/"); ok {
				u.Files[in], u.Case[in] = p, rel
			}
		}
		if len(u.Files) > 0 {
			out = append(out, u)
		}
	}
	return out
}

// flowCases is Joern's part of -mode cases.
type flowCases struct {
	Units  []feasibility            `json:"units"`
	Groups map[string][]groupReport `json:"groups"` // by flowRows
	boards map[string]*scoreboard
	failed []string // units without a complete result
}

// runFlowCases scans the units and scores the cases of their languages for
// Opengrep, Joern and both. Benchmark cases are small: a unit that Joern doesn't
// get through is a failure of the run.
func runFlowCases(ctx context.Context, s *flowScanner, units []*flowUnit, cases []testCase, opengrep []sarif.Finding) (*flowCases, error) {
	var jobs []flowJob
	covered := map[string]bool{} // corpus/language
	for _, u := range units {
		j, err := filesJob(u.Name, u.Files)
		if err != nil {
			return nil, err
		}
		jobs = append(jobs, j)
		covered[u.Name] = true
	}
	results, err := s.scanAll(ctx, jobs)
	if err != nil {
		return nil, err
	}
	out := &flowCases{Groups: map[string][]groupReport{}, boards: map[string]*scoreboard{}}
	var joern []sarif.Finding
	for i, u := range units {
		r := results[i]
		if r == nil || r.Status != flowOK {
			status := "not scanned"
			if r != nil {
				status = r.Status + " " + r.Error
			}
			out.failed = append(out.failed, u.Name+": Joern: "+strings.TrimSpace(status))
		}
		out.Units = append(out.Units, summarize(u.Name, []*flowResult{r}))
		if r != nil {
			joern = append(joern, moved(r.Findings, func(p string) (string, bool) { q, ok := u.Case[p]; return q, ok })...)
		}
	}
	mine := slices.DeleteFunc(slices.Clone(cases), func(c testCase) bool {
		corpus, _, _ := strings.Cut(c.Regions[0].File, "/")
		return !covered[corpus] && !covered[corpus+"/"+c.Language]
	})
	for row, fs := range map[string][]sarif.Finding{toolOpengrep: opengrep, toolJoern: joern, rowBoth: slices.Concat(opengrep, joern)} {
		b := score(mine, fs)
		out.boards[row] = b
		if row == rowBoth {
			for _, g := range b.Groups {
				// Flows across files are what Joern is for, so they have a threshold here.
				g.Name, g.Gated = withFlow(g.Name), true
			}
		}
		rep := &report{}
		rep.addGroups(b)
		out.Groups[row] = rep.Groups
	}
	return out, nil
}

// withFlow names a group of both tools: "warden/java" is "warden+joern/java".
func withFlow(name string) string {
	corpus, lang, ok := strings.Cut(name, "/")
	if !ok {
		return corpus + flowSuffix
	}
	return corpus + flowSuffix + "/" + lang
}

// flowCorpora are the names that limits.check knows the groups of these corpora by.
func flowCorpora(names []string) []string {
	var out []string
	for _, n := range names {
		out = append(out, n+flowSuffix)
		if n == wardenCorpus {
			out = append(out, n+"-"+kindInterfile+flowSuffix)
		}
	}
	return out
}

func (s *flowScanner) report() *flowReport {
	return &flowReport{Version: s.version, Image: s.image, Command: shownCommand(s.spec.Command)}
}

func (f *flowCases) markdown() string {
	var b strings.Builder
	b.WriteString("| Corpus | Tools | TP | FN | FP | TN | Recall | FPR | Precision | Youden |\n|---|---|--:|--:|--:|--:|--:|--:|--:|--:|\n")
	for i := range f.Groups[toolOpengrep] {
		for _, row := range flowRows {
			fmt.Fprintf(&b, "| %s | %s %s\n", f.Groups[toolOpengrep][i].Name, rowNames[row], cells(f.Groups[row][i].Total))
		}
	}
	return b.String() + "\n" + markdownFeasibility(f.Units)
}

// newFlowScanner is the scanner behind -tools …,joern.
func newFlowScanner(root, image, runtime, work string, max, parallel int, retry bool) (*flowScanner, error) {
	s := &flowScanner{spec: sandbox.Tools[toolJoern], runtime: runtime, work: work, cache: filepath.Join(root, ".cache/bench/flow"), run: sandbox.Run, max: max, parallel: parallel, retry: retry}
	var err error
	if s.image, err = resolveImage(root, toolJoern, image); err != nil {
		return nil, err
	}
	return s, os.MkdirAll(s.cache, 0o755)
}

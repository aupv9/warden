package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type realOptions struct {
	mode, root, only, cves, reportDir string
	update, whole                     bool
	parallel                          int
	flow                              *flowScanner
	flowOptions                       flowOptions
}

// runReal is -mode cve and -mode realworld: real code instead of benchmark
// cases, with the same rules, command, thresholds file and exit status. The
// report goes to <mode>.json and <mode>.md, next to the cases' results.
func runReal(ctx context.Context, s *scanner, rep *report, o realOptions) (bool, error) {
	var names, cves []string
	if o.cves != "" {
		cves = strings.Split(o.cves, ",")
	}
	if o.only != "" {
		names = strings.Split(o.only, ",")
	}
	var board *scoreboard
	var scans []*scanResult
	var detail any
	var table, flowTable string
	var flowScores []*flowScore
	switch o.mode {
	case modeCVE:
		sets, err := loadCVESets(o.root)
		if err != nil {
			return false, err
		}
		for _, n := range names {
			if _, ok := sets[n]; !ok {
				return false, fmt.Errorf("unknown data set %q (have %s)", n, strings.Join(slices.Sorted(maps.Keys(sets)), ", "))
			}
		}
		if names == nil {
			names = slices.Sorted(maps.Keys(sets))
		}
		runs, err := runCVE(ctx, s, o.root, names, sets, cves, o.whole)
		if err != nil {
			return false, err
		}
		scores := runs.scores
		board, scans = runs.board, runs.scans
		for _, n := range names {
			rep.Corpora[n] = cmp.Or(sets[n].Commit, sets[n].File)
		}
		misses, err := loadMisses(o.root)
		if err != nil {
			return false, err
		}
		detail, table = scores, markdownCVE(scores)+markdownMisses(scores, misses)
		if o.flow != nil {
			if flowScores, err = runFlowCVE(ctx, o.flow, runs.sets, o.flowOptions); err != nil {
				return false, err
			}
			rep.Flow = o.flow.report()
			rep.Flow.CVE = flowScores
			flowTable = rep.Flow.headline(rep.Date) + "\n\n" + markdownFlowCVE(flowScores, misses)
		}
	default:
		score, b, sc, err := runRealworld(ctx, s, o.root, names, o.parallel)
		if err != nil {
			return false, err
		}
		for _, p := range score.Projects {
			rep.Corpora[p.Repo] = p.Commit
		}
		board, scans, detail, table = b, sc, score, markdownRealworld(score, b)
	}
	for _, r := range scans {
		rep.Opengrep, rep.Findings = r.Version, rep.Findings+len(r.Findings)
		rep.Seconds[r.Corpus] = r.Duration.Round(100_000_000).Seconds()
		rep.Notices = append(rep.Notices, r.Notices...)
	}
	rep.addGroups(board)
	table = rep.headline() + "\n\n" + rep.noticeSummary() + "\n\n" + table

	limitsPath := filepath.Join(o.root, "benchmarks/thresholds.json")
	limits, err := loadThresholds(limitsPath)
	if err != nil {
		return false, err
	}
	// A part of a data set, or some of the labelled projects, has other rates than
	// the whole: it is neither compared nor accepted.
	gate := o.mode == modeCVE && cves == nil || o.mode == modeRealworld && o.only == ""
	// Unlike the cases' -update this accepts a run with timeouts: real code has
	// files that no rule gets through in time, and they stand in the report.
	// Joern's part has thresholds when it is there for (nearly) every version.
	flowBoard, flowNames, part := &scoreboard{}, []string{}, []string{}
	for _, f := range flowScores {
		if !f.whole() {
			part = append(part, f.Name)
			continue
		}
		flowBoard.Groups, flowNames = append(flowBoard.Groups, f.Boards[rowBoth]), append(flowNames, f.Name+flowSuffix)
	}
	if o.update {
		if !gate {
			return false, errors.New("-update needs a whole run, without -cve and without some projects only")
		}
		// A sample goes into the README, which says what it is, and has no thresholds.
		if o.flow != nil && o.flow.left > 0 {
			return false, fmt.Errorf("-update: Joern has %d scans left to make", o.flow.left)
		}
		if len(part) > 0 && !o.flowOptions.sample {
			return false, fmt.Errorf("-update: Joern hasn't scanned all of %s", strings.Join(part, ", "))
		}
		limits.update(board)
		limits.update(flowBoard)
		if err := writeJSON(limitsPath, limits); err != nil {
			return false, err
		}
		if o.only == "" {
			if err := updateReadme(filepath.Join(o.root, "benchmarks/README.md"), o.mode+"-results", table); err != nil {
				return false, err
			}
			if flowTable != "" {
				if err := updateReadme(filepath.Join(o.root, "benchmarks/README.md"), o.mode+"-joern-results", flowTable); err != nil {
					return false, err
				}
			}
		}
	}
	if gate {
		if o.mode == modeRealworld {
			names = []string{modeRealworld}
		}
		rep.Failures = limits.check(board, names)
		// The whole of a set with Joern takes a night, so its first thresholds come
		// after the code that needs them.
		for _, n := range flowNames {
			if _, ok := limits[n]; ok {
				rep.Failures = append(rep.Failures, limits.check(&scoreboard{Groups: []*groupScore{flowBoard.group(n)}}, []string{n})...)
			} else {
				part = append(part, strings.TrimSuffix(n, flowSuffix))
			}
		}
	}
	if flowTable != "" {
		table += "\n" + flowTable
		if len(part) > 0 {
			table += "\nWith Joern not compared with thresholds (only a part, or none set yet): " + strings.Join(part, ", ") + ".\n"
		}
	}
	for i, f := range rep.Failures {
		if i == 0 {
			table += "\n"
		}
		table += "- REGRESSION: " + f + "\n"
	}
	raw, err := json.Marshal(detail)
	if err != nil {
		return false, err
	}
	rep.Detail = raw
	if err := writeJSON(filepath.Join(o.reportDir, o.mode+".json"), rep); err != nil {
		return false, err
	}
	if err := os.WriteFile(filepath.Join(o.reportDir, o.mode+".md"), []byte(table), 0o644); err != nil {
		return false, err
	}
	fmt.Print(table)
	if len(rep.Failures) > 0 {
		fmt.Printf("\nFAIL: %d thresholds missed. If the trade is worth it, run with -update and explain it in the pull request.\n", len(rep.Failures))
		return false, nil
	}
	if !gate {
		fmt.Println("\nNot compared with the thresholds: this is only a part.")
		return true, nil
	}
	fmt.Println("\nPASS")
	return true, nil
}

// scanOnly is -tools joern: it makes scans and keeps them, for a later run that
// scores them with Opengrep's results, and says how they went.
func scanOnly(ctx context.Context, s *flowScanner, root, only, ids, reportDir string, o flowOptions) error {
	sets, err := loadCVESets(root)
	if err != nil {
		return err
	}
	names := slices.Sorted(maps.Keys(sets))
	if only != "" {
		names = strings.Split(only, ",")
	}
	var runs []*cveRun
	for _, n := range names {
		e, ok := sets[n]
		if !ok {
			return fmt.Errorf("unknown data set %q", n)
		}
		cves, err := e.load(root, n)
		if err != nil {
			return err
		}
		drawn := draw(n, cves)
		if ids != "" {
			cves = slices.DeleteFunc(cves, func(c *cve) bool { return !slices.Contains(strings.Split(ids, ","), c.CVE) })
		}
		runs = append(runs, &cveRun{name: n, language: e.Language, cves: cves, sample: drawn})
	}
	fs, err := scanFlowCVE(ctx, s, runs, o)
	if err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(reportDir, "joern-scans.json"), fs); err != nil {
		return err
	}
	fmt.Print(s.report().headline(today()) + "\n\n" + markdownFeasibility(fs))
	return nil
}

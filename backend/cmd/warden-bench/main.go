// warden-bench measures detection quality: it runs Opengrep exactly as a Warden
// scan does (command, sandbox and SARIF parsing are the worker's) over corpora
// with known answers, scores recall and false positives per language and bug
// class, and fails when a result is worse than benchmarks/thresholds.json.
//
//	scripts/bench.sh                     # fetch the corpora and rules, then run
//	go -C backend run ./cmd/warden-bench -mirror DIR
//	go -C backend run ./cmd/warden-bench -mirror DIR -local /path/to/opengrep   # no Docker
//	go -C backend run ./cmd/warden-bench -mirror DIR -update                    # accept the results
//
// benchmarks/README.md describes the corpora, the method and its limits.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/aupv9/warden/backend/internal/rulepack"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

const (
	modeCases     = "cases"
	modeCVE       = "cve"
	modeRealworld = "realworld"
	modeSelect    = "cve-select"
)

func main() {
	ok, err := run()
	if err != nil {
		fmt.Fprintln(os.Stderr, "warden-bench:", err)
		os.Exit(2)
	}
	if !ok {
		os.Exit(1)
	}
}

func run() (bool, error) {
	var root, mirror, image, runtime, local, extra, only, reportDir, rulesLabel string
	var mode, cves, osv string
	var tools, joernImage, shard string
	var update, rescore, whole, flowRetry, flowSampled bool
	var parallel, flowScans int
	flag.StringVar(&tools, "tools", toolOpengrep, "opengrep, or opengrep,joern to also measure Joern alone and with Opengrep; joern alone scans without scoring (-mode cve)")
	flag.StringVar(&joernImage, "joern-image", "", "local Joern scanner image (default: build scanners/joern/Dockerfile)")
	flag.BoolVar(&flowSampled, "flow-sample", false, "-mode cve: Joern on a fixed random sample of each data set, for all numbers with Joern; only a run on all CVEs is compared with the thresholds")
	flag.IntVar(&flowScans, "flow-scans", -1, "make at most so many new Joern scans (0: score the kept ones; below 0: no limit). Every scan is kept under .cache/bench/flow, and the next run goes on from there")
	flag.BoolVar(&flowRetry, "flow-retry", false, "scan again what Joern ran out of time or memory on, or failed on")
	flag.StringVar(&shard, "flow-shard", "", "-tools joern: i/n, the i-th of n parts of the scans, for several machines")
	flag.StringVar(&mode, "mode", modeCases, "what to measure: cases (benchmark code), cve (real vulnerabilities) or realworld (read findings in mature projects); cve-select measures nothing: it picks benchmarks/cve-fresh.json from -osv")
	flag.StringVar(&osv, "osv", "", "-mode cve-select: directory with OSV's Maven.zip and PyPI.zip")
	flag.StringVar(&root, "root", "", "repository root (default: git toplevel of the working directory)")
	flag.StringVar(&mirror, "mirror", "", "offline mirror whose opengrep/rules are measured (default ROOT/.cache/mirror)")
	flag.StringVar(&image, "image", "", "local Opengrep scanner image (default: build scanners/opengrep/Dockerfile)")
	flag.StringVar(&runtime, "runtime", "runc", "container runtime; runsc gives the same findings, slower")
	flag.StringVar(&local, "local", "", "run this opengrep binary instead of the image, without a sandbox")
	flag.StringVar(&extra, "extra-args", "", "more opengrep arguments, space-separated, to measure a flag Warden doesn't pass yet")
	flag.StringVar(&only, "corpus", "", "comma-separated corpora to run, or with -mode realworld owner/name projects (default: all)")
	flag.StringVar(&reportDir, "report", "", "where results.json, results.md and the SARIF files go (default ROOT/reports/bench)")
	flag.StringVar(&rulesLabel, "rules-label", "", "how the report names the rules (default: the mirror manifest's version)")
	flag.BoolVar(&update, "update", false, "accept the results: rewrite benchmarks/thresholds.json and the README's table")
	flag.BoolVar(&rescore, "rescore", false, "don't run Opengrep: score the SARIF an earlier run left in the report directory")
	flag.StringVar(&cves, "cve", "", "-mode cve: comma-separated CVE ids to measure (default: all, the only run that is compared with the thresholds)")
	flag.BoolVar(&whole, "whole-projects", false, "-mode cve: also scan each vulnerable project whole, for the number of alerts (hours)")
	flag.IntVar(&parallel, "parallel", 1, "corpora, or with -mode realworld and for Joern projects, scanned at a time; each uses two CPUs, and with Joern up to 4 GB")
	flag.Parse()
	if update && rescore {
		return false, errors.New("-update needs a fresh scan, not -rescore")
	}
	if !slices.Contains([]string{modeCases, modeCVE, modeRealworld, modeSelect}, mode) {
		return false, fmt.Errorf("unknown -mode %q", mode)
	}
	withJoern := tools != toolOpengrep
	flowOnly := tools == toolJoern
	o := flowOptions{sample: flowSampled, shard: 1, shards: 1}
	switch {
	case !slices.Contains([]string{toolOpengrep, toolOpengrep + "," + toolJoern, toolJoern}, tools):
		return false, fmt.Errorf("unknown -tools %q", tools)
	case withJoern && mode != modeCases && mode != modeCVE:
		return false, fmt.Errorf("-mode %s doesn't take joern", mode)
	case flowOnly && mode != modeCVE:
		return false, errors.New("-tools joern is for -mode cve: other results need Opengrep's")
	case flowOnly && update:
		return false, errors.New("-update needs -tools opengrep,joern")
	}
	if shard != "" {
		if n, err := fmt.Sscanf(shard, "%d/%d", &o.shard, &o.shards); n != 2 || err != nil || o.shard < 1 || o.shard > o.shards || o.shards > 100 || !flowOnly {
			return false, fmt.Errorf("-flow-shard %q: i/n, with -tools joern", shard)
		}
	}

	var err error
	if root == "" {
		out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
		if err != nil {
			return false, fmt.Errorf("no -root, and not in a git repository: %w", err)
		}
		root = strings.TrimSpace(string(out))
	}
	if root, err = filepath.Abs(root); err != nil {
		return false, err
	}
	if mode == modeSelect {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return true, runSelect(ctx, root, osv)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if reportDir == "" {
		reportDir = filepath.Join(root, "reports/bench")
	}
	if err := os.MkdirAll(reportDir, 0o755); err != nil {
		return false, err
	}
	base := filepath.Join(root, ".cache/bench")
	if err := os.MkdirAll(base, 0o755); err != nil {
		return false, err
	}
	var flow *flowScanner
	if withJoern {
		work, err := os.MkdirTemp(base, "warden-bench-")
		if err != nil {
			return false, err
		}
		defer os.RemoveAll(work)
		o.fetchCache = filepath.Join(work, "fetch")
		if flow, err = newFlowScanner(root, joernImage, runtime, work, flowScans, parallel, flowRetry); err != nil {
			return false, err
		}
	}
	if flowOnly {
		return true, scanOnly(ctx, flow, root, only, cves, reportDir, o)
	}
	if mirror == "" {
		mirror = filepath.Join(root, ".cache/mirror")
	}
	if mirror, err = filepath.Abs(mirror); err != nil {
		return false, err
	}
	if st, err := os.Stat(filepath.Join(mirror, "opengrep/rules")); err != nil || !st.IsDir() {
		return false, fmt.Errorf("no opengrep/rules in the mirror %s", mirror)
	}
	if rulesLabel == "" {
		rulesLabel = "without a manifest"
		if m, err := rulepack.Load(filepath.Join(mirror, "opengrep", rulepack.ManifestFile)); err == nil {
			rulesLabel = m.Version
		}
	}

	ruleFiles, err := countRuleFiles(filepath.Join(mirror, "opengrep/rules"))
	if err != nil {
		return false, err
	}
	rep := &report{Date: today(), Rules: rulesLabel, RuleFiles: ruleFiles, Notices: []notice{}, Corpora: map[string]string{}, Seconds: map[string]float64{}}
	s := &scanner{mirror: mirror, runtime: runtime, reports: reportDir, rescore: rescore}
	if s.spec, err = productionSpec(strings.Fields(extra)); err != nil {
		return false, err
	}
	rep.Command = shownCommand(s.spec.Command)
	if rescore {
		rep.Command = []string{"-rescore"}
	} else if local != "" {
		if s.local, err = filepath.Abs(local); err != nil {
			return false, err
		}
	} else if s.image, err = resolveImage(root, toolOpengrep, image); err != nil {
		return false, err
	}
	if s.local != "" {
		// Not under ROOT/.cache: Opengrep asks git for the files of a directory
		// inside a repository, and .cache is ignored. In the sandbox /src is in none.
		base = ""
	}
	if s.work, err = os.MkdirTemp(base, "warden-bench-"); err != nil {
		return false, err
	}
	defer os.RemoveAll(s.work)

	if mode != modeCases {
		return runReal(ctx, s, rep, realOptions{mode: mode, root: root, only: only, cves: cves, reportDir: reportDir, update: update, whole: whole, parallel: parallel, flow: flow, flowOptions: o})
	}

	externals, err := loadExternals(filepath.Join(root, "benchmarks/corpora.json"))
	if err != nil {
		return false, err
	}
	names := append(slices.Sorted(maps.Keys(externals)), wardenCorpus)
	if only != "" {
		for _, n := range strings.Split(only, ",") {
			if !slices.Contains(names, n) {
				return false, fmt.Errorf("unknown corpus %q (have %s)", n, strings.Join(names, ", "))
			}
		}
		names = strings.Split(only, ",")
	}
	var corpora []*corpus
	var units []*flowUnit
	var cases []testCase
	for _, n := range names {
		var c *corpus
		if n == wardenCorpus {
			c, err = loadWarden(filepath.Join(root, "benchmarks/corpus"))
		} else {
			e := externals[n]
			rep.Corpora[n] = e.Commit
			c, err = loadOWASP(n, e, filepath.Join(root, ".cache/bench/corpora", n+"-"+e.Commit))
		}
		if err != nil {
			return false, err
		}
		if flow != nil {
			u, err := flowUnits(c, externals[n], filepath.Join(root, ".cache/bench/corpora", n+"-"+externals[n].Commit))
			if err != nil {
				return false, err
			}
			units = append(units, u...)
		}
		corpora, cases = append(corpora, c), append(cases, c.Cases...)
	}

	results, errs := make([]*scanResult, len(corpora)), make([]error, len(corpora))
	slots := make(chan struct{}, max(1, parallel))
	var wg sync.WaitGroup
	for i, c := range corpora {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			results[i], errs[i] = s.scan(ctx, c)
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return false, err
	}
	var findings []sarif.Finding
	for i, r := range results {
		findings = append(findings, r.Findings...)
		rep.Opengrep, rep.Notices = r.Version, append(rep.Notices, r.Notices...)
		rep.Seconds[corpora[i].Name] = r.Duration.Round(100_000_000).Seconds()
		fmt.Fprintf(os.Stderr, "==> %s: %d cases, %d findings, %.0f s, %d scanner notices\n",
			corpora[i].Name, len(corpora[i].Cases), len(r.Findings), r.Duration.Seconds(), len(r.Notices))
	}
	rep.Findings = len(findings)

	board := score(cases, findings)
	rep.addGroups(board)
	if flow != nil {
		fc, err := runFlowCases(ctx, flow, units, cases, findings)
		if err != nil {
			return false, err
		}
		rep.Flow = flow.report()
		rep.Flow.Cases = fc
	}
	thresholdsPath := filepath.Join(root, "benchmarks/thresholds.json")
	limits, err := loadThresholds(thresholdsPath)
	if err != nil {
		return false, err
	}
	lossy := lossyNotices(rep.Notices)
	for i, n := range lossy {
		if i == 20 {
			fmt.Fprintf(os.Stderr, "    … and %d more\n", len(lossy)-i)
			break
		}
		fmt.Fprintf(os.Stderr, "    %s: %s\n", n.Corpus, n.Text)
	}
	if update {
		if len(lossy) > 0 {
			return false, fmt.Errorf("-update: Opengrep lost work to %d timeouts or errors, so the thresholds would be too low; run again on a quieter machine", len(lossy))
		}
		for i, r := range results {
			if len(r.Findings) == 0 {
				return false, fmt.Errorf("-update: no findings at all in %s; not a result to accept", corpora[i].Name)
			}
		}
		limits.update(board)
		if rep.Flow != nil {
			if f := rep.Flow.Cases.failed; len(f) > 0 {
				return false, fmt.Errorf("-update: %s", strings.Join(f, "; "))
			}
			limits.update(rep.Flow.Cases.boards[rowBoth])
		}
		if err := writeJSON(thresholdsPath, limits); err != nil {
			return false, err
		}
		if only == "" {
			if err := updateReadme(filepath.Join(root, "benchmarks/README.md"), "results", rep.markdown()); err != nil {
				return false, err
			}
			if rep.Flow != nil {
				if err := updateReadme(filepath.Join(root, "benchmarks/README.md"), "joern-results", rep.flowMarkdown()); err != nil {
					return false, err
				}
			}
		}
	}
	rep.Failures = append(limits.check(board, names), unanalyzed(results)...)
	if rep.Flow != nil {
		rep.Failures = append(rep.Failures, rep.Flow.Cases.failed...)
		rep.Failures = append(rep.Failures, limits.check(rep.Flow.Cases.boards[rowBoth], flowCorpora(names))...)
	}

	if err := writeJSON(filepath.Join(reportDir, "results.json"), rep); err != nil {
		return false, err
	}
	table := rep.markdown()
	if rep.Flow != nil {
		table += "\n" + rep.flowMarkdown()
	}
	for _, f := range rep.Failures {
		table += "\n- REGRESSION: " + f
	}
	if len(rep.Failures) > 0 {
		table += "\n"
	}
	if err := os.WriteFile(filepath.Join(reportDir, "results.md"), []byte(table), 0o644); err != nil {
		return false, err
	}
	fmt.Print(table)
	if len(rep.Failures) > 0 {
		if len(lossy) > 0 {
			fmt.Printf("\nOpengrep had %d timeouts or errors in this run, which may be the cause: run it again on a quieter machine first.\n", len(lossy))
		}
		fmt.Printf("\nFAIL: %d thresholds missed. If the trade is worth it, run with -update and explain it in the pull request.\n", len(rep.Failures))
		return false, nil
	}
	fmt.Println("\nPASS")
	return true, nil
}

package orchestrator

import (
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"

	"github.com/aupv9/warden/backend/internal/domain/coverage"
	"github.com/aupv9/warden/backend/internal/domain/fingerprint"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

// maxManifestTotal bounds the bytes of dependency manifests read per scan.
const maxManifestTotal = 256 << 20

// maxRuleTimeouts: once so many rules gave up on a file, none is assumed to
// have looked at it. From there on Opengrep skips the file's remaining rules,
// and doesn't say which.
const maxRuleTimeouts = sandbox.OpengrepTimeoutThreshold

// opengrepRun is what an Opengrep run with results says about itself; nil when
// Opengrep wasn't selected or left none.
type opengrepRun struct {
	notes  sarif.Notifications
	loaded map[string]bool // rule ids
}

// said is what a run with results says about itself besides them, for the tools
// whose report tells: Opengrep's or Joern's.
type said struct {
	opengrep *opengrepRun
	flow     *sarif.FlowReport
}

// incomplete: the tool didn't get to everything, by its own report.
func (s said) incomplete() bool {
	return s.opengrep != nil && s.opengrep.notes.Unanalyzed > 0 || s.flow != nil && s.flow.Incomplete
}

// sourceTree is a source scan's extracted upload. Everything in it is hostile:
// paths go through os.Root, which never leaves it, and reads are bounded.
// zipcheck capped the number of files and their total size.
type sourceTree struct {
	root *os.Root
}

func (t sourceTree) exists(rel string) bool {
	st, err := t.root.Lstat(filepath.FromSlash(rel))
	return err == nil && st.Mode().IsRegular()
}

// head returns at most n bytes of the file at rel; nil when it can't be read.
func (t sourceTree) head(rel string, n int64) []byte {
	if !t.exists(rel) {
		return nil
	}
	f, err := t.root.Open(filepath.FromSlash(rel))
	if err != nil {
		return nil
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, n))
	if err != nil {
		return nil
	}
	if b == nil {
		b = []byte{}
	}
	return b
}

// readNotifications reads what Opengrep's SARIF says besides its results. An
// error means that its results can't be used either.
func readNotifications(doc map[string]any, srcDir string) (*opengrepRun, error) {
	run := &opengrepRun{loaded: sarif.LoadedRules(doc, "opengrep")}
	exists := func(string) bool { return false }
	if root, err := os.OpenRoot(srcDir); err == nil {
		defer root.Close()
		exists = sourceTree{root}.exists
	}
	var err error
	run.notes, err = sarif.ParseNotifications(doc, exists)
	return run, err
}

// readFlow reads what Joern's SARIF says about its run, checked against the
// upload in srcDir. An error means that its results can't be used either.
func readFlow(doc map[string]any, srcDir string) (*sarif.FlowReport, error) {
	root, err := os.OpenRoot(srcDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	present := map[string]int{}
	err = fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if lang := sarif.FlowLanguageOf(rel); lang != "" {
				present[lang]++
			}
		}
		return err
	})
	if err != nil {
		return nil, err // files that nobody counted
	}
	rep, err := sarif.ParseFlow(doc, sourceTree{root}.exists, present)
	return &rep, err
}

// sourceCoverage describes what a source scan looked at. It must run before the
// upload is deleted. A tool that didn't succeed adds nothing here: the scan's
// tool runs say so. Languages carry rule counts only when Opengrep succeeded:
// without it none of the code got SAST, so every count is 0. They are left
// empty when the mirror has no usable rule manifest (job.RulePack nil), since
// nobody can tell then which code the rules cover.
//
// unscanned are the files (by finding path) that Opengrep dropped (nil), or on
// which these rules didn't finish: an issue of theirs there that wasn't found
// again isn't fixed.
func sourceCoverage(job Job, src *prepared, srcDir string, og *opengrepRun, flow *sarif.FlowReport, trivyOK bool) (rep *coverage.Report, unscanned map[string][]string) {
	var skips coverage.Collector
	for _, s := range src.skipped {
		for i, e := range s.Examples {
			s.Examples[i] = displayPath(e, src.rootDir)
		}
		skips.Merge([]coverage.Skip{s})
	}
	rep = &coverage.Report{Files: src.files, Languages: []coverage.Language{}}
	unscanned = map[string][]string{}
	giveUp := func(file string, rules []string) {
		got, seen := unscanned[file]
		if rules = append(got, rules...); len(rules) >= maxRuleTimeouts || seen && len(got) == 0 {
			rules = nil
		}
		unscanned[file] = rules
	}

	langs := map[langKey]int{}
	var rules map[string]int
	if og != nil {
		rules = languageRules(job.RulePack, job.OrgRules["opengrep"].Config, og.loaded)
		rep.RuleErrors = og.notes.RuleErrors
		for _, f := range og.notes.Files {
			skips.Add("opengrep", f.Reason, displayPath(f.Path, src.rootDir))
			if !f.Partial {
				giveUp(findingPath(f.Path, src.rootDir), f.Rules)
			}
		}
		for reason, n := range og.notes.Unlocated {
			skips.Merge([]coverage.Skip{{Tool: "opengrep", Reason: reason, Count: n}})
		}
		if job.RulePack != nil && len(rules) == 0 {
			slog.Warn("opengrep loaded none of the rules in the mirror's manifest", "scan_id", job.ScanID)
		}
	}

	if flow != nil {
		for _, f := range flow.Files {
			skips.Add(sarif.ToolJoern, f.Reason, displayPath(f.Path, src.rootDir))
		}
		if flow.Uncounted > 0 {
			skips.Merge([]coverage.Skip{{Tool: sarif.ToolJoern, Reason: coverage.ToolError, Count: flow.Uncounted}})
		}
	}

	root, err := os.OpenRoot(srcDir)
	if err != nil {
		slog.Warn("coverage: open the source tree", "scan_id", job.ScanID, "err", err)
		rep.Skipped = skips.Skips()
		return rep, unscanned
	}
	defer root.Close()
	tree := sourceTree{root}
	budget := int64(maxManifestTotal)
	deps := manifests{exists: tree.exists, read: func(rel string) []byte {
		b := tree.head(rel, min(maxManifestBytes, budget))
		budget -= int64(len(b))
		return b
	}}
	err = fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		st, err := d.Info()
		if err != nil {
			return err
		}
		lang, scanned := detectLanguage(rel, st.Mode()&0o111 != 0, func() []byte { return tree.head(rel, shebangBytes) })
		if lang != "" {
			langs[langKey{lang, scanned}]++
		}
		// Opengrep leaves files over its limit out without reporting them.
		// Only code it has rules for counts; a lockfile is Trivy's to read.
		if og != nil && scanned && st.Size() > sandbox.OpengrepMaxTargetBytes && lang != "json" &&
			(job.RulePack == nil || rules[lang] > 0) {
			skips.Add("opengrep", coverage.TooLarge, displayPath(rel, src.rootDir))
			giveUp(findingPath(rel, src.rootDir), nil)
		}
		if trivyOK && deps.unresolved(rel) {
			skips.Add("trivy", coverage.UnresolvedDependencies, displayPath(rel, src.rootDir))
		}
		return nil
	})
	if err != nil {
		slog.Warn("coverage: read the source tree", "scan_id", job.ScanID, "err", err)
	}
	if job.RulePack != nil {
		rep.Languages = languageReport(langs, rules)
		addFlowFiles(rep.Languages, flow)
	}
	rep.Skipped = skips.Skips()
	return rep, unscanned
}

// addFlowFiles tells how many files of each language Joern followed data
// through. The names are the same in both tables (sarif.FlowLanguageOf reads
// fewer names per language than Opengrep: no .kts or .pyi).
func addFlowFiles(langs []coverage.Language, flow *sarif.FlowReport) {
	if flow == nil {
		return
	}
	for _, f := range flow.Languages {
		if i := slices.IndexFunc(langs, func(l coverage.Language) bool { return l.Name == f.Name }); i >= 0 && f.Complete {
			langs[i].FlowFiles = min(f.Analyzed, langs[i].Files)
		}
	}
}

// findingPath is the file path a finding in the file at rel (relative to /src) has.
func findingPath(rel, rootDir string) string {
	return fingerprint.NormPath("/src/"+rel, rootDir, true)
}

// displayPath is rel without the upload's single top-level directory, like the
// paths of findings, but with the name as it is.
func displayPath(rel, rootDir string) string {
	if rootDir != "" && len(rel) > len(rootDir)+1 && rel[:len(rootDir)] == rootDir && rel[len(rootDir)] == '/' {
		return rel[len(rootDir)+1:]
	}
	return rel
}

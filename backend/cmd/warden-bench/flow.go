package main

import (
	"cmp"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

// Joern (-tools opengrep,joern) follows data through a whole project, so it is
// measured differently from Opengrep: one scan per project and version, with
// every file of the language, instead of one scan of all labelled files. That
// takes hours, so each scan's result is kept under .cache/bench/flow by what it
// depends on (the code, the image with the rules in it, the command and its
// limits), and a run that was stopped goes on where it was.

const (
	toolOpengrep = "opengrep"
	toolJoern    = sarif.ToolJoern
	// flowSuffix names the results of both tools together: "cve-java+joern" next
	// to Opengrep's own "cve-java", each with thresholds of its own.
	flowSuffix = "+joern"
)

// flowExt: the languages that Joern has rules for, and their files.
var flowExt = map[string]string{"java": ".java", "kotlin": ".kt", "python": ".py"}

// How a scan ended.
const (
	flowOK         = "ok"
	flowIncomplete = "incomplete" // a report, without some files or rules
	flowTimeout    = "timeout"
	flowMemory     = "out of memory"
	flowFailed     = "failed"
	flowTooLarge   = "too large" // not scanned: over the limits of a fetch, and of an upload
)

// flowLanguage is one language's entry in properties.warden.languages.
type flowLanguage struct {
	Name     string `json:"name"`
	Files    int    `json:"files"`
	Analyzed int    `json:"analyzed"`
	Complete bool   `json:"complete"`
}

// flowNotes is the SARIF's properties.warden. It may hold more than this.
type flowNotes struct {
	Languages       []flowLanguage `json:"languages"`
	Timeout         []string       `json:"timeout"`
	ParseError      []string       `json:"parse_error"`
	TooLarge        []string       `json:"too_large"`
	ToolError       []string       `json:"tool_error"`
	RulesIncomplete []string       `json:"rules_incomplete"`
}

func (n flowNotes) lost(file string) bool {
	return slices.ContainsFunc([][]string{n.Timeout, n.ParseError, n.TooLarge, n.ToolError}, func(l []string) bool { return slices.Contains(l, file) })
}

// flowMeta is what is kept of a scan, next to its SARIF.
type flowMeta struct {
	Code    string  `json:"code"` // what was scanned
	Image   string  `json:"image"`
	Date    string  `json:"date"`
	Status  string  `json:"status"`
	Error   string  `json:"error,omitempty"`
	Seconds float64 `json:"seconds"`
	Files   int     `json:"files"`
	Lines   int     `json:"lines"`
	Version string  `json:"version,omitempty"`
	// Of the container, sampled (usage.go); 0 where the machine doesn't say.
	PeakMB     float64   `json:"peak_mb,omitempty"`
	CPUSeconds float64   `json:"cpu_seconds,omitempty"`
	Notes      flowNotes `json:"notes"`
}

type flowResult struct {
	flowMeta
	Findings []sarif.Finding
}

// report: the scan has findings to count.
func (r *flowResult) report() bool { return r.Status == flowOK || r.Status == flowIncomplete }

// flowJob is one scan to make, or to find in the cache.
type flowJob struct {
	Name string // for the log
	Code string // names the code by its content: a commit, or a hash of the files
	// stage puts the code into the directory src, which it makes.
	stage func(ctx context.Context, src string) error
}

type flowScanner struct {
	spec    sandbox.ToolSpec
	image   string // the image's id: the engine and the rules are in it
	runtime string
	work    string
	cache   string
	// run is sandbox.Run, but for tests.
	run func(context.Context, sandbox.ToolSpec, sandbox.RunConfig) sandbox.ToolRun
	// max: this many new scans at most; below 0 there is no limit.
	max      int
	parallel int
	retry    bool // scan again what ran out of time or memory, or failed
	// version is Joern's, from the last result.
	version string
	made    int // scans of the last scanAll
	left    int // scans that max left for the next run
}

// key names a result by everything it depends on.
func (s *flowScanner) key(j flowJob) string {
	b, err := json.Marshal([]any{"warden-flow-1", j.Code, s.image, s.spec.Command, s.spec.CPUs, s.spec.Memory, s.spec.TmpfsSize, s.spec.Timeout})
	if err != nil {
		panic(err) // strings and numbers
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// load returns the kept result, or nil when there is none that can be used:
// anything unreadable is scanned again.
func (s *flowScanner) load(j flowJob) *flowResult {
	base := filepath.Join(s.cache, s.key(j))
	raw, err := os.ReadFile(base + ".json")
	if err != nil {
		return nil
	}
	r := &flowResult{}
	if json.Unmarshal(raw, &r.flowMeta) != nil || r.Code != j.Code || r.Image != s.image {
		return nil
	}
	if !r.report() {
		return r
	}
	f, err := os.Open(base + ".sarif.gz")
	if err != nil {
		return nil
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		return nil
	}
	v, err := sarif.Decode(z)
	if err != nil {
		return nil
	}
	doc, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	if r.Findings, err = sarif.Parse(doc, toolJoern, sarif.Options{}); err != nil {
		return nil
	}
	return r
}

// store keeps a result. The metadata comes last, and by a rename, so that a run
// stopped in between leaves nothing that looks finished.
func (s *flowScanner) store(j flowJob, m flowMeta, report string) error {
	if err := os.MkdirAll(s.cache, 0o755); err != nil {
		return err
	}
	base := filepath.Join(s.cache, s.key(j))
	write := func(name string, body func(io.Writer) error) error {
		f, err := os.CreateTemp(s.cache, ".part-")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		if err := errors.Join(body(f), f.Chmod(0o644), f.Close()); err != nil {
			return err
		}
		return os.Rename(f.Name(), name)
	}
	if report != "" {
		err := write(base+".sarif.gz", func(w io.Writer) error {
			in, err := os.Open(report)
			if err != nil {
				return err
			}
			defer in.Close()
			z := gzip.NewWriter(w)
			_, err = io.Copy(z, in)
			return errors.Join(err, z.Close())
		})
		if err != nil {
			return err
		}
	}
	return write(base+".json", func(w io.Writer) error { return json.NewEncoder(w).Encode(m) })
}

// errFetch: the code couldn't be had, which says nothing about Joern.
var errFetch = errors.New("the code can't be fetched")

// scanAll returns the result of each job, nil where there is none: not made
// (max) or not fetched. The next job's code is fetched during the
// scans, and deleted right after its own: the projects together are too large to keep.
func (s *flowScanner) scanAll(ctx context.Context, jobs []flowJob) ([]*flowResult, error) {
	out := make([]*flowResult, len(jobs))
	first := map[string]int{} // CVEs share versions of a project
	var todo []int
	s.left, s.made = 0, 0
	for i, j := range jobs {
		k := s.key(j)
		if _, ok := first[k]; ok {
			continue
		}
		first[k] = i
		if out[i] = s.load(j); out[i] != nil && (out[i].report() || !s.retry) {
			continue
		}
		if s.max < 0 || len(todo) < s.max {
			todo = append(todo, i)
		} else {
			s.left++
		}
	}
	fmt.Fprintf(os.Stderr, "==> joern: %d versions, %d to scan now, %d left for later\n", len(first), len(todo), s.left)
	s.made = len(todo)
	parent := ctx
	ctx, cancel := context.WithCancel(ctx)
	type staged struct {
		i   int
		dir string
		err error
	}
	ready := make(chan staged)
	defer func() {
		cancel()
		for range ready { // a fetch still at work would leave files behind
		}
	}()
	go func() {
		defer close(ready)
		for _, i := range todo {
			st := staged{i: i, dir: filepath.Join(s.work, fmt.Sprintf("flow-%d", i))}
			if st.err = os.MkdirAll(st.dir, 0o755); st.err == nil {
				st.err = jobs[i].stage(ctx, filepath.Join(st.dir, "src"))
			}
			select {
			case ready <- st:
			case <-ctx.Done():
				return
			}
		}
	}()
	one := func(st staged) error {
		defer os.RemoveAll(st.dir)
		j := jobs[st.i]
		if errors.Is(st.err, errTooLarge) {
			// A miss like a scan that failed, not a project to leave out.
			st.err = s.store(j, flowMeta{Code: j.Code, Image: s.image, Date: today(), Status: flowTooLarge, Error: st.err.Error()}, "")
			if out[st.i] = s.load(j); st.err == nil {
				fmt.Fprintf(os.Stderr, "    %s: %s\n", j.Name, flowTooLarge)
				return nil
			}
		}
		if st.err != nil {
			fmt.Fprintf(os.Stderr, "    %s: %v: %v\n", j.Name, errFetch, st.err)
			return nil
		}
		if err := s.scan(ctx, j, st.dir); err != nil {
			return fmt.Errorf("%s: %w", j.Name, err)
		}
		r := s.load(j)
		if r == nil {
			return fmt.Errorf("%s: joern's report can't be read", j.Name)
		}
		out[st.i] = r // no other scan has this index
		fmt.Fprintf(os.Stderr, "    %s: %s, %.0f s, %d files, %d findings\n", j.Name, r.Status, r.Seconds, r.Files, len(r.Findings))
		return nil
	}
	errs := make([]error, max(1, s.parallel))
	var wg sync.WaitGroup
	for w := range errs {
		wg.Go(func() {
			for st := range ready {
				if errs[w] = ctx.Err(); errs[w] == nil {
					errs[w] = one(st)
				}
				if errs[w] != nil {
					cancel()
					return
				}
			}
		})
	}
	wg.Wait()
	if err := parent.Err(); err != nil {
		return nil, err
	}
	// The one that failed says more than the others, which it stopped.
	for _, err := range errs {
		if err != nil && !errors.Is(err, context.Canceled) {
			return nil, err
		}
	}
	for i, j := range jobs {
		if out[i] = out[first[s.key(j)]]; out[i] != nil {
			s.version = cmp.Or(out[i].Version, s.version)
		}
	}
	return out, nil
}

// scan makes one scan and keeps it. An error is Docker's or this machine's, and
// nothing is kept then; how Joern itself ended is a result.
func (s *flowScanner) scan(ctx context.Context, j flowJob, dir string) error {
	tree := &corpus{Files: map[string]string{}}
	src := filepath.Join(dir, "src")
	if err := tree.addTree(src, ""); err != nil {
		return err
	}
	if err := readable(src); err != nil {
		return err
	}
	m := flowMeta{Code: j.Code, Image: s.image, Date: today(), Files: len(tree.Files)}
	var err error
	if m.Lines, err = countLines(tree.Files); err != nil {
		return err
	}
	id := fmt.Sprintf("bench-%d-%s", os.Getpid(), filepath.Base(dir))
	used := watch(ctx, sandbox.ContainerName(id, s.spec.Name))
	run := s.run(ctx, s.spec, sandbox.RunConfig{ScanID: id, ScanDir: dir, Image: s.image, Runtime: s.runtime})
	m.PeakMB, m.CPUSeconds = used()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	m.Seconds = float64(run.DurationMS) / 1000
	switch {
	case run.Status == sandbox.Succeeded:
		m.Status = flowOK
	case run.Partial:
		m.Status = flowIncomplete
	case run.Status == sandbox.Timeout:
		m.Status = flowTimeout
	case run.ExitCode >= 125 && run.ExitCode <= 127:
		return fmt.Errorf("docker: %s", strings.TrimSpace(run.Error))
	case run.ExitCode == 137 || run.ExitCode == 3: // the memory limit, or the JVM's own (ExitOnOutOfMemoryError)
		m.Status = flowMemory
	default:
		m.Status = flowFailed
	}
	if run.Sarif == "" {
		msg := strings.TrimSpace(run.Error)
		m.Error = msg[max(0, len(msg)-500):]
		return s.store(j, m, "")
	}
	var complete bool
	if m.Version, m.Notes, err = flowInfo(run.Sarif); err == nil {
		complete, err = acceptedByWorker(run.Sarif, src, tree.Files)
	}
	if err != nil {
		// The worker would fail the tool for it, and show none of its findings.
		m.Status, m.Error = flowFailed, fmt.Sprintf("unusable report: %.300s", err)
		return s.store(j, m, "")
	}
	if !complete {
		m.Status = flowIncomplete
	}
	return s.store(j, m, run.Sarif)
}

// acceptedByWorker reads a report as the worker does (orchestrator.flowCoverage),
// against the code it is about, and says whether it covers all of it.
func acceptedByWorker(file, src string, files map[string]string) (bool, error) {
	doc, err := sarif.Load(file)
	if err != nil {
		return false, err
	}
	present := map[string]int{}
	for rel := range files {
		if l := sarif.FlowLanguageOf(rel); l != "" {
			present[l]++
		}
	}
	rep, err := sarif.ParseFlow(doc, func(rel string) bool { return files[rel] != "" }, present)
	if err != nil {
		return false, err
	}
	_, err = sarif.Parse(doc, toolJoern, sarif.Options{SourceRoot: src})
	return !rep.Incomplete, err
}

func flowInfo(file string) (string, flowNotes, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return "", flowNotes{}, err
	}
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Version string `json:"version"`
				} `json:"driver"`
			} `json:"tool"`
			Properties struct {
				Warden flowNotes `json:"warden"`
			} `json:"properties"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", flowNotes{}, err
	}
	if len(doc.Runs) != 1 {
		return "", flowNotes{}, fmt.Errorf("%d runs", len(doc.Runs))
	}
	return doc.Runs[0].Tool.Driver.Version, doc.Runs[0].Properties.Warden, nil
}

// readable: the sandbox's user must be able to read src whatever the umask.
func readable(src string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.Chmod(p, 0o755)
		}
		return os.Chmod(p, 0o644)
	})
}

// projectJob is the scan of a whole project: every file of the language at the
// commit, by the same rules as every other fetch here.
func projectJob(name string, src source, ext, cache string) flowJob {
	src.Files, src.Ext = nil, ext
	src.ID = strings.NewReplacer("https://github.com/", "", "/", "__").Replace(src.Repo)
	return flowJob{
		Name: name, Code: src.Repo + "@" + src.Commit + " *" + ext,
		stage: func(ctx context.Context, to string) error {
			dir, err := src.fetch(ctx, cache)
			if err != nil {
				return err
			}
			return os.Rename(dir, to)
		},
	}
}

// filesJob is the scan of files on this disk, by their path in the project.
func filesJob(name string, files map[string]string) (flowJob, error) {
	h := sha256.New()
	for _, rel := range slices.Sorted(func(yield func(string) bool) {
		for k := range files {
			if !yield(k) {
				return
			}
		}
	}) {
		b, err := os.ReadFile(files[rel])
		if err != nil {
			return flowJob{}, err
		}
		fmt.Fprintf(h, "%q %x\n", rel, sha256.Sum256(b))
	}
	return flowJob{
		Name: name, Code: "files " + hex.EncodeToString(h.Sum(nil)),
		stage: func(_ context.Context, to string) error { return (&corpus{Files: files}).stage(to) },
	}, nil
}

// moved returns the findings with every path rewritten; one whose own path has no
// new name is left out, and so are such steps of a flow.
func moved(in []sarif.Finding, to func(string) (string, bool)) []sarif.Finding {
	var out []sarif.Finding
	for _, f := range in {
		p, ok := to(f.FilePath)
		if !ok {
			continue
		}
		f.FilePath = p
		var steps []sarif.FlowStep
		for _, st := range f.DataFlow {
			if st.FilePath, ok = to(st.FilePath); ok {
				steps = append(steps, st)
			}
		}
		f.DataFlow = steps
		out = append(out, f)
	}
	return out
}

// feasibility sums up how the scans of one data set went: whether Joern gets
// through real projects at all, and what of them it reads.
type feasibility struct {
	Name    string         `json:"name"`
	Scans   int            `json:"scans"`
	Status  map[string]int `json:"status"`
	Files   int            `json:"files"`          // of the scans with a report
	InGraph int            `json:"files_in_graph"` // of those
	Lines   int            `json:"lines"`          // of all scans
	Median  float64        `json:"median_seconds"`
	P90     float64        `json:"p90_seconds"`
	Max     float64        `json:"max_seconds"`
	PeakMB  float64        `json:"median_peak_mb"`
	Total   float64        `json:"total_seconds"`
	CPU     float64        `json:"median_cpu_seconds"`
	Cut     int            `json:"scans_with_unfinished_rules"`
	Found   int            `json:"findings"`
	High    int            `json:"findings_high"`
	OKLines int            `json:"lines_with_a_report"`
}

func summarize(name string, results []*flowResult) feasibility {
	f := feasibility{Name: name, Status: map[string]int{}}
	var secs, peaks, cpu []float64
	seen := map[*flowResult]bool{}
	for _, r := range results {
		if r == nil || seen[r] {
			continue
		}
		seen[r] = true
		f.Scans++
		f.Status[r.Status]++
		f.Lines += r.Lines
		if r.Status == flowTooLarge {
			continue
		}
		f.Total += r.Seconds
		secs = append(secs, r.Seconds)
		if !r.report() {
			continue
		}
		f.OKLines += r.Lines
		for _, l := range r.Notes.Languages {
			f.Files, f.InGraph = f.Files+l.Files, f.InGraph+l.Analyzed
		}
		if len(r.Notes.RulesIncomplete) > 0 {
			f.Cut++
		}
		if r.CPUSeconds > 0 {
			cpu = append(cpu, r.CPUSeconds)
		}
		if r.PeakMB > 0 {
			peaks = append(peaks, r.PeakMB)
		}
		for _, x := range r.Findings {
			f.Found++
			if isHigh(x) {
				f.High++
			}
		}
	}
	f.Median, f.P90, f.Max, f.PeakMB = quantile(secs, 0.5), quantile(secs, 0.9), quantile(secs, 1), quantile(peaks, 0.5)
	f.CPU = quantile(cpu, 0.5)
	return f
}

// quantile is the nearest rank: a value that was measured.
func quantile(v []float64, q float64) float64 {
	if len(v) == 0 {
		return 0
	}
	v = slices.Sorted(slices.Values(v))
	i := int(q*float64(len(v))+0.999999) - 1
	return v[min(max(i, 0), len(v)-1)]
}

func markdownFeasibility(fs []feasibility) string {
	var b strings.Builder
	b.WriteString("| Joern on | Versions scanned | Finished | Incomplete | Out of time | Out of memory | Failed | Too large | Files in the graph | Median | 90% within | Longest | Memory, median | Findings | High or above | per 10,000 lines |\n")
	b.WriteString("|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|\n")
	for _, f := range fs {
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d | %d | %d | %s | %.0f s | %.0f s | %.0f s | %.1f GB | %d | %d | %.1f |\n", f.Name, f.Scans,
			f.Status[flowOK], f.Status[flowIncomplete], f.Status[flowTimeout], f.Status[flowMemory], f.Status[flowFailed], f.Status[flowTooLarge],
			show(pct(ratio(f.InGraph, f.Files))), f.Median, f.P90, f.Max, f.PeakMB/1024, f.Found, f.High, 10_000*float64(f.Found)/float64(max(1, f.OKLines)))
	}
	return b.String()
}

// flowSample is how many CVEs of each data set -flow-sample takes: all of them
// have 621 versions, one or two days of scans on one machine. Which ones follows
// from their ids alone (byHash), so nobody chose them, and it was fixed on
// 2026-12-31, before there was a result with real rules. A larger sample holds
// the smaller one.
var flowSample = map[string]int{"cve-java": 20, "cve-python": 20, "fresh-java": 10, "fresh-python": 10}

// byHash puts things in an order that has nothing to do with what they are, so
// that the first ones are a fair sample and a run that is stopped has one.
func byHash(a, b string) int {
	h := func(s string) string { x := sha256.Sum256([]byte("warden-flow " + s)); return string(x[:]) }
	return cmp.Compare(h(a), h(b))
}

package main

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aupv9/warden/backend/internal/domain/codecontext"
)

// CVEs that nobody has worked on (-mode cve-select): benchmarks/README.md has
// the rules by which they are picked from OSV's dumps and labelled, without a
// look at any of them. The list they give is committed as cve-fresh.json, which
// -mode cve reads like the other data sets. The dumps, the repositories they
// name and the committed list are hostile input.

const (
	freshSeed        = "warden-fresh-1"
	freshFrom        = "2024-01-01" // first published on or after this day
	freshUntil       = "2026-12-31" // and before this one, so a later dump gives much the same list
	freshPerLanguage = 60
	freshMaxFiles    = 10 // a commit that changes more isn't only a fix
	freshTries       = 3

	maxOSVFile    = 1 << 30
	maxOSVEntries = 1_000_000
	maxOSVEntry   = 8 << 20
)

// freshLang is one of the sets: an ecosystem of OSV and its language.
type freshLang struct{ set, ecosystem, language, ext string }

var freshLangs = []freshLang{
	{"fresh-java", "Maven", "java", ".java"},
	{"fresh-python", "PyPI", "python", ".py"},
}

// freshFile is benchmarks/cve-fresh.json: ids, repositories, commits, files and
// function names, never code.
type freshFile struct {
	Source struct {
		Name    string            `json:"name"`
		License string            `json:"license"`
		Fetched string            `json:"fetched"`
		SHA256  map[string]string `json:"sha256"` // of each ecosystem's dump
		Seed    string            `json:"seed"`
	} `json:"source"`
	Funnel map[string][]funnelStep `json:"funnel"`
	Sets   map[string][]freshCVE   `json:"sets"`
}

// funnelStep is how many CVEs a rule left, or dropped.
type funnelStep struct {
	Step string `json:"step"`
	CVEs int    `json:"cves"`
}

type freshCVE struct {
	CVE        string       `json:"cve"`
	CWE        int          `json:"cwe"`
	Repo       string       `json:"repo"`
	Vulnerable string       `json:"vulnerable"`
	Patched    string       `json:"patched"`
	Labels     []freshLabel `json:"labels"`
}

type freshLabel struct {
	File  string `json:"file"`
	Class string `json:"class,omitempty"` // Java: "" is an anonymous class
	Func  string `json:"func"`
}

var (
	fullCVE = regexp.MustCompile(`^CVE-\d{4}-\d{4,7}$`)
	// freshName is a function or class as the source writes it, dotted in Python.
	freshName = regexp.MustCompile(`^[\p{L}_$][\p{L}\p{N}_$]*(?:\.[\p{L}_$][\p{L}\p{N}_$]*)*$`)
	// commitLink also takes a shortened id: it may be one more commit.
	commitLink = regexp.MustCompile(`^(https://github\.com/[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9_-][A-Za-z0-9_.-]*)/commit/([0-9a-f]{7,40})(?:$|[^0-9a-zA-Z])`)
)

const maxFreshName = 500

func (l freshLabel) check(ext string) error {
	switch {
	case !safePath(l.File) || !strings.HasSuffix(l.File, ext):
		return fmt.Errorf("unusable path %.200q", l.File)
	case len(l.Func) > maxFreshName || !freshName.MatchString(l.Func):
		return fmt.Errorf("unusable function %.80q", l.Func)
	case l.Class != "" && (ext != ".java" || len(l.Class) > maxFreshName || !freshName.MatchString(l.Class)):
		return fmt.Errorf("unusable class %.80q", l.Class)
	}
	return nil
}

// cve checks an entry and turns it into what -mode cve measures.
func (f freshCVE) cve(ext string) (*cve, error) {
	if !fullCVE.MatchString(f.CVE) {
		return nil, fmt.Errorf("unusable CVE %.40q", f.CVE)
	}
	c := &cve{ID: f.CVE, CVE: f.CVE, CWE: f.CWE, Class: cweClass[f.CWE]}
	if c.Class == "" {
		return nil, fmt.Errorf("%s: CWE %d has no class here", f.CVE, f.CWE)
	}
	if len(f.Labels) == 0 {
		return nil, fmt.Errorf("%s: no labels", f.CVE)
	}
	for _, l := range f.Labels {
		if err := l.check(ext); err != nil {
			return nil, fmt.Errorf("%s: %w", f.CVE, err)
		}
		if err := c.addLabel(label{l.File, l.Class, l.Func}); err != nil {
			return nil, err
		}
	}
	c.Vulnerable = source{ID: f.CVE, Repo: f.Repo, Commit: f.Vulnerable, Files: c.files()}
	fixed := c.Vulnerable
	fixed.Commit = f.Patched
	c.Patched = &fixed
	if err := cmp.Or(c.Vulnerable.check(), fixed.check()); err != nil {
		return nil, err
	}
	if f.Vulnerable == f.Patched {
		return nil, fmt.Errorf("%s: the fixed version is the vulnerable one", f.CVE)
	}
	return c, nil
}

// loadFresh reads one set of benchmarks/cve-fresh.json.
func loadFresh(raw []byte, name string) ([]*cve, error) {
	i := slices.IndexFunc(freshLangs, func(l freshLang) bool { return l.set == name })
	if i < 0 {
		return nil, fmt.Errorf("unknown set %q", name)
	}
	var f freshFile
	if len(raw) > maxDatasetBytes {
		return nil, errors.New("the file is too large")
	}
	if err := decodeStrict(raw, &f); err != nil {
		return nil, err
	}
	var out []*cve
	for _, e := range f.Sets[name] {
		c, err := e.cve(freshLangs[i].ext)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// candidate is a CVE that the advisories alone don't rule out.
type candidate struct {
	CVE          string
	CWE          int
	Repo, Commit string
}

// repoName is what repositories are compared by: a fork or a moved repository
// keeps its name.
func repoName(repo string) string {
	name := repo[strings.LastIndexByte(repo, '/')+1:]
	return strings.TrimSuffix(strings.ToLower(name), ".git")
}

type osvAdvisory struct {
	ID         string   `json:"id"`
	Published  string   `json:"published"`
	Withdrawn  string   `json:"withdrawn"`
	Aliases    []string `json:"aliases"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
	// Each source of advisories has its own shape here.
	Specific json.RawMessage `json:"database_specific"`
}

func (a osvAdvisory) cwes() []string {
	var s struct {
		CWEs []string `json:"cwe_ids"`
	}
	if json.Unmarshal(a.Specific, &s) != nil {
		return nil
	}
	return s.CWEs
}

// readAdvisories reads a dump in memory; nothing is extracted. An advisory that
// can't be read is left out: the dump has tens of thousands.
func readAdvisories(r io.ReaderAt, size int64) ([]osvAdvisory, error) {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, err
	}
	if len(zr.File) > maxOSVEntries {
		return nil, fmt.Errorf("more than %d entries", maxOSVEntries)
	}
	var out []osvAdvisory
	for _, f := range zr.File {
		if !strings.HasSuffix(f.Name, ".json") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(rc, maxOSVEntry+1))
		rc.Close()
		var a osvAdvisory
		if err != nil || len(b) > maxOSVEntry || json.Unmarshal(b, &a) != nil {
			continue
		}
		out = append(out, a)
	}
	if len(out) == 0 {
		return nil, errors.New("no advisory in the dump")
	}
	return out, nil
}

// candidates applies the rules that need only the advisories, and puts what is
// left in its random order. known says which CVEs and repository names are out.
func candidates(advisories []osvAdvisory, known map[string]bool) ([]candidate, []funnelStep) {
	slices.SortStableFunc(advisories, func(a, b osvAdvisory) int { return cmp.Compare(a.ID, b.ID) })
	type merged struct {
		published time.Time
		cwe       int
		commits   map[string]string // lower-case repository and id → the link's repository
	}
	from, _ := time.Parse(time.DateOnly, freshFrom)
	until, _ := time.Parse(time.DateOnly, freshUntil)
	byCVE := map[string]*merged{}
	for _, a := range advisories {
		var ids []string
		for _, id := range append([]string{a.ID}, a.Aliases...) {
			if strings.HasPrefix(id, "CVE-") && !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
		published, err := time.Parse(time.RFC3339, a.Published)
		if a.Withdrawn != "" || len(ids) != 1 || !fullCVE.MatchString(ids[0]) || err != nil {
			continue
		}
		m := byCVE[ids[0]]
		if m == nil {
			m = &merged{published: published, commits: map[string]string{}}
			byCVE[ids[0]] = m
		}
		if published.Before(m.published) {
			m.published = published
		}
		for _, w := range a.cwes() {
			if n, err := parseCWE(w); err == nil && m.cwe == 0 {
				m.cwe = n
			}
		}
		for _, r := range a.References {
			if l := commitLink.FindStringSubmatch(r.URL); l != nil {
				m.commits[strings.TrimSuffix(strings.ToLower(l[1]), ".git")+" "+l[2]] = strings.TrimSuffix(l[1], ".git")
			}
		}
	}
	var dated, classed, single int
	var out []candidate
	for id, m := range byCVE {
		if m.published.Before(from) || !m.published.Before(until) {
			continue
		}
		dated++
		if m.cwe == 0 {
			continue
		}
		classed++
		if len(m.commits) != 1 {
			continue
		}
		c := candidate{CVE: id, CWE: m.cwe}
		for k, repo := range m.commits {
			c.Repo, c.Commit = repo, k[strings.LastIndexByte(k, ' ')+1:]
		}
		if (source{ID: id, Repo: c.Repo, Commit: c.Commit}).check() != nil {
			continue
		}
		single++
		if known[id] || known[repoName(c.Repo)] {
			continue
		}
		out = append(out, c)
	}
	order := func(c candidate) string {
		h := sha256.Sum256([]byte(freshSeed + " " + c.CVE))
		return string(h[:])
	}
	slices.SortFunc(out, func(a, b candidate) int { return cmp.Compare(order(a), order(b)) })
	return out, []funnelStep{
		{"CVEs with an advisory that isn't withdrawn and names only this CVE", len(byCVE)},
		{"first published from " + freshFrom + " and before " + freshUntil, dated},
		{"with a CWE that the tool scores", classed},
		{"with exactly one commit on github.com, by its full id", single},
		{"not in the older sets, nor in a repository of theirs or of the excluded ones", len(out)},
	}
}

// change is a file that a commit changed; an all-zero oid is a missing side.
type change struct {
	path     string
	old, new string // the blob, "" when that side isn't a regular file
}

// parseDiff reads `git diff-tree -r -z --no-renames A B`.
func parseDiff(raw []byte) ([]change, error) {
	var out []change
	parts := bytes.Split(bytes.TrimSuffix(raw, []byte{0}), []byte{0})
	if len(raw) == 0 {
		return nil, nil
	}
	if len(parts)%2 != 0 {
		return nil, errors.New("unexpected diff")
	}
	for i := 0; i < len(parts); i += 2 {
		f := strings.Fields(string(parts[i]))
		if len(f) != 5 || !strings.HasPrefix(f[0], ":") || !commitID.MatchString(f[2]) || !commitID.MatchString(f[3]) {
			return nil, fmt.Errorf("unexpected diff entry %.120q", parts[i])
		}
		c := change{path: string(parts[i+1])}
		if f[0] == ":100644" || f[0] == ":100755" {
			c.old = f[2]
		}
		if f[1] == "100644" || f[1] == "100755" {
			c.new = f[3]
		}
		if !safePath(c.path) || c.old == "" && c.new == "" {
			continue
		}
		if out = append(out, c); len(out) > maxFetchFiles {
			return nil, fmt.Errorf("more than %d files", maxFetchFiles)
		}
	}
	return out, nil
}

// functionLines gives the lines with code of each function, without their
// indentation. A line belongs to the innermost class or function around it;
// functions of one name (overloads) are one. The order is that of the file.
func functionLines(file string, src []byte) ([]label, map[label][]string) {
	spans := spansOf(file, src)
	var order []label
	out := map[label][]string{}
	var all, classes []span // open at the line, the innermost last
	next, n := 0, 0
	for line := range strings.SplitSeq(string(src), "\n") {
		n++
		for ; next < len(spans) && spans[next].Start <= n; next++ {
			all = append(all, spans[next])
			if spans[next].Class {
				classes = append(classes, spans[next])
			}
		}
		for len(all) > 0 && all[len(all)-1].End < n {
			all = all[:len(all)-1]
		}
		for len(classes) > 0 && classes[len(classes)-1].End < n {
			classes = classes[:len(classes)-1]
		}
		if len(all) == 0 || all[len(all)-1].Class {
			continue
		}
		l := label{File: file, Func: all[len(all)-1].Name}
		if strings.HasSuffix(file, ".java") && len(classes) > 0 {
			l.Class = classes[len(classes)-1].Name
		}
		if _, ok := out[l]; !ok {
			order, out[l] = append(order, l), nil
		}
		line = strings.TrimSpace(line)
		if line == "" || comment(file, line) {
			continue
		}
		out[l] = append(out[l], line)
	}
	return order, out
}

func comment(file, line string) bool {
	if strings.HasSuffix(file, ".py") {
		return strings.HasPrefix(line, "#")
	}
	return strings.HasPrefix(line, "//") || strings.HasPrefix(line, "/*") || strings.HasPrefix(line, "*")
}

// changedFunctions are the functions of the old version whose lines aren't the
// same in the new one, or that it no longer has. A function that only the new
// version has is no label: nothing can be found there before the fix.
func changedFunctions(file string, before, after []byte) []freshLabel {
	order, was := functionLines(file, before)
	_, is := functionLines(file, after)
	var out []freshLabel
	for _, l := range order {
		if now, ok := is[l]; ok && slices.Equal(was[l], now) {
			continue
		}
		f := freshLabel{File: l.File, Class: l.Class, Func: l.Func}
		if f.check(filepath.Ext(file)) == nil && len(out) < maxLabels {
			out = append(out, f)
		}
	}
	return out
}

// Why a candidate drops out once its commit is there.
const (
	dropRepo     = "its repository is already in the set"
	dropFetch    = "the commit can't be fetched"
	dropParents  = "the commit is a merge or has no parent"
	dropNoSource = "no source file of the language changed outside tests, vendored and generated code"
	dropMany     = "more than 10 such files changed"
	dropNoFunc   = "no function of the parent changed"
)

var drops = []string{dropRepo, dropFetch, dropParents, dropNoSource, dropMany, dropNoFunc}

// inspect fetches a candidate's commit with its parent, as data, and labels it.
// It returns why the candidate is out, or "".
func (c candidate) inspect(ctx context.Context, ext string) (freshCVE, string, error) {
	out := freshCVE{CVE: c.CVE, CWE: c.CWE, Repo: c.Repo, Patched: c.Commit}
	var why string
	var err error
	for try := range freshTries {
		if why, err = c.label(ctx, ext, &out); err == nil || ctx.Err() != nil {
			return out, why, ctx.Err()
		}
		fmt.Fprintf(os.Stderr, "    try %d: %v\n", try+1, err)
		out.Labels = nil
	}
	return out, dropFetch, nil
}

func (c candidate) label(ctx context.Context, ext string, out *freshCVE) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	tmp, err := os.MkdirTemp("", "warden-fresh-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	repo, err := source{ID: c.CVE, Repo: c.Repo, Commit: c.Commit}.clone(ctx, tmp, 2)
	if err != nil {
		return "", err
	}
	raw, err := gitOutput(ctx, repo, "rev-list", "--parents", "-n", "1", c.Commit)
	if err != nil {
		return "", err
	}
	ids := strings.Fields(string(raw))
	if len(ids) == 0 || ids[0] != c.Commit {
		return "", fmt.Errorf("%s: unexpected commit %.120q", c.CVE, raw)
	}
	if len(ids) != 2 || !commitID.MatchString(ids[1]) {
		return dropParents, nil
	}
	out.Vulnerable = ids[1]
	if raw, err = gitOutput(ctx, repo, "diff-tree", "-r", "-z", "--no-renames", out.Vulnerable, c.Commit); err != nil {
		return "", err
	}
	changes, err := parseDiff(raw)
	if err != nil {
		return "", fmt.Errorf("%s: %w", c.CVE, err)
	}
	changes = slices.DeleteFunc(changes, func(f change) bool {
		return !strings.HasSuffix(f.path, ext) || codecontext.Path(f.path) != codecontext.App
	})
	if len(changes) == 0 {
		return dropNoSource, nil
	}
	if len(changes) > freshMaxFiles {
		return dropMany, nil
	}
	var blobs []blob
	for _, f := range changes {
		if f.old == "" {
			continue // a new file has no function that was vulnerable
		}
		blobs = append(blobs, blob{f.old, "old/" + f.path})
		if f.new != "" {
			blobs = append(blobs, blob{f.new, "new/" + f.path})
		}
	}
	if len(blobs) == 0 {
		return dropNoFunc, nil
	}
	tree := filepath.Join(tmp, "tree")
	if err := takeBlobs(ctx, repo, blobs, tree); err != nil {
		return "", fmt.Errorf("%s: %w", c.CVE, err)
	}
	read := func(side, file string) ([]byte, error) {
		b, err := os.ReadFile(filepath.Join(tree, side, filepath.FromSlash(file)))
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil // gone in this version, or too large to be scanned
		}
		return b, err
	}
	for _, f := range changes {
		before, err := read("old", f.path)
		if err != nil {
			return "", err
		}
		after, err := read("new", f.path)
		if err != nil {
			return "", err
		}
		if before != nil && !codecontext.IsGenerated(f.path, before) {
			out.Labels = append(out.Labels, changedFunctions(f.path, before, after)...)
		}
	}
	if len(out.Labels) == 0 {
		return dropNoFunc, nil
	}
	if len(out.Labels) > maxLabels {
		out.Labels = out.Labels[:maxLabels]
	}
	return "", nil
}

// pick walks down the candidates until the set is full. Several are looked at
// at a time; the order alone decides which are taken.
func pick(ctx context.Context, cands []candidate, seen map[string]bool, want int,
	inspect func(context.Context, candidate) (freshCVE, string, error)) ([]freshCVE, []funnelStep, error) {
	const batch = 8
	set := []freshCVE{}
	looked, dropped := 0, map[string]int{}
	for start := 0; start < len(cands) && len(set) < want; start += batch {
		part := cands[start:min(start+batch, len(cands))]
		got, why, errs := make([]freshCVE, len(part)), make([]string, len(part)), make([]error, len(part))
		var wg sync.WaitGroup
		for i, c := range part {
			if seen[repoName(c.Repo)] {
				continue // seen only grows, so this stays true below
			}
			wg.Go(func() { got[i], why[i], errs[i] = inspect(ctx, c) })
		}
		wg.Wait()
		if err := errors.Join(errs...); err != nil {
			return nil, nil, err
		}
		for i, c := range part {
			if len(set) == want {
				break
			}
			looked++
			switch name := repoName(c.Repo); {
			case seen[name]:
				dropped[dropRepo]++
			case why[i] != "":
				dropped[why[i]]++
			default:
				seen[name] = true
				set = append(set, got[i])
			}
		}
		fmt.Fprintf(os.Stderr, "    %d looked at, %d taken\n", looked, len(set))
	}
	steps := []funnelStep{{"looked at, in random order", looked}}
	for _, d := range drops {
		steps = append(steps, funnelStep{"passed over: " + d, dropped[d]})
	}
	return set, append(steps, funnelStep{"in the set", len(set)}), nil
}

// knownNames are the CVEs of the older data sets, and the names of their
// repositories and of the excluded ones.
func knownNames(root string) (map[string]bool, error) {
	known := map[string]bool{}
	sets, err := loadCVESets(root)
	if err != nil {
		return nil, err
	}
	for name, e := range sets {
		if e.File != "" {
			continue // the one that is being made
		}
		cves, err := e.load(root, name)
		if err != nil {
			return nil, err
		}
		for _, c := range cves {
			known[c.CVE], known[repoName(c.Vulnerable.Repo)] = true, true
		}
	}
	raw, err := os.ReadFile(filepath.Join(root, "benchmarks/cve-fresh-exclude.json"))
	if err != nil {
		return nil, err
	}
	excluded := map[string][]string{}
	if err := decodeStrict(raw, &excluded); err != nil {
		return nil, fmt.Errorf("cve-fresh-exclude.json: %w", err)
	}
	for _, repos := range excluded {
		for _, r := range repos {
			if !rwRepo.MatchString(r) {
				return nil, fmt.Errorf("cve-fresh-exclude.json: unusable repository %.80q", r)
			}
			known[repoName(r)] = true
		}
	}
	return known, nil
}

// runSelect is -mode cve-select: dumps is a directory with <ecosystem>.zip.
func runSelect(ctx context.Context, root, dumps string) error {
	known, err := knownNames(root)
	if err != nil {
		return err
	}
	out := freshFile{Funnel: map[string][]funnelStep{}, Sets: map[string][]freshCVE{}}
	out.Source.Name, out.Source.License, out.Source.Seed = "OSV, https://osv.dev", "CC BY 4.0", freshSeed
	out.Source.Fetched, out.Source.SHA256 = today(), map[string]string{}
	seen := maps.Clone(known)
	for _, l := range freshLangs {
		raw, err := readCappedAt(filepath.Join(dumps, l.ecosystem+".zip"), maxOSVFile)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		out.Source.SHA256[l.ecosystem] = hex.EncodeToString(sum[:])
		advisories, err := readAdvisories(bytes.NewReader(raw), int64(len(raw)))
		if err != nil {
			return fmt.Errorf("%s: %w", l.ecosystem, err)
		}
		cands, steps := candidates(advisories, known)
		fmt.Fprintf(os.Stderr, "==> %s: %d candidates\n", l.set, len(cands))
		set, more, err := pick(ctx, cands, seen, freshPerLanguage, func(ctx context.Context, c candidate) (freshCVE, string, error) {
			return c.inspect(ctx, l.ext)
		})
		if err != nil {
			return err
		}
		out.Sets[l.set], out.Funnel[l.set] = set, append(steps, more...)
		fmt.Printf("| %s | CVEs |\n|---|--:|\n", l.set)
		for _, s := range out.Funnel[l.set] {
			fmt.Printf("| %s | %d |\n", s.Step, s.CVEs)
		}
		fmt.Println()
	}
	return writeJSON(filepath.Join(root, "benchmarks/cve-fresh.json"), out)
}

func readCappedAt(p string, limit int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = fmt.Errorf("%s: more than %d bytes", p, limit)
	}
	return b, err
}

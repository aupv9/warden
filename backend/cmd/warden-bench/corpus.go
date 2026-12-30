package main

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// kindInterfile marks a flow whose source and sink are in different files.
const kindInterfile = "interfile"

var caseKinds = []string{"direct", "helper", "sanitized", kindInterfile}

// wardenCorpus is the name of Warden's own corpus (benchmarks/corpus).
const wardenCorpus = "warden"

// corpus is a set of cases and the files to scan, by their path in the scan.
type corpus struct {
	Name  string
	Cases []testCase
	Files map[string]string // path under /src -> file on disk
}

// external is an entry of benchmarks/corpora.json: a corpus that is fetched at
// a pinned commit and never committed here (OWASP Benchmark is GPL).
type external struct {
	Language string `json:"language"`
	Repo     string `json:"repo"`
	Commit   string `json:"commit"`
	Expected string `json:"expected"`
	Cases    string `json:"cases"`
	Ext      string `json:"ext"`
	// Sample: score every Nth case of each category, by name, to keep the run short.
	Sample int `json:"sample"`
}

func loadExternals(p string) (map[string]external, error) {
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var out map[string]external
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	return out, nil
}

var owaspName = regexp.MustCompile(`^BenchmarkTest\d{5}$`)

// loadOWASP reads an OWASP Benchmark checkout: one case per file, labelled by
// its expected-results CSV (name, category, vulnerable, cwe).
func loadOWASP(name string, e external, dir string) (*corpus, error) {
	raw, err := os.ReadFile(filepath.Join(dir, e.Expected))
	if err != nil {
		return nil, fmt.Errorf("%s: %w (run scripts/bench.sh, which fetches it)", name, err)
	}
	r := csv.NewReader(bytes.NewReader(raw))
	r.Comment, r.FieldsPerRecord, r.TrimLeadingSpace = '#', -1, true
	rows, err := r.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	slices.SortFunc(rows, func(a, b []string) int { return strings.Compare(a[0], b[0]) })
	c := &corpus{Name: name, Files: map[string]string{}}
	seen := map[string]int{}
	for _, row := range rows {
		if len(row) < 4 || !owaspName.MatchString(row[0]) || (row[2] != "true" && row[2] != "false") {
			return nil, fmt.Errorf("%s: unexpected row %q in %s", name, row, e.Expected)
		}
		class := row[1]
		if accepted[class] == nil {
			return nil, fmt.Errorf("%s: unknown category %q", name, class)
		}
		// Per category and label, so that a sample keeps the balance.
		key := class + row[2]
		seen[key]++
		if e.Sample > 1 && (seen[key]-1)%e.Sample != 0 {
			continue
		}
		file := name + "/" + row[0] + e.Ext
		src := filepath.Join(dir, filepath.FromSlash(e.Cases), row[0]+e.Ext)
		if st, err := os.Lstat(src); err != nil || !st.Mode().IsRegular() {
			return nil, fmt.Errorf("%s: %s is missing or not a regular file", name, src)
		}
		c.Files[file] = src
		c.Cases = append(c.Cases, testCase{
			Group: name, Language: e.Language, ID: row[0], Class: class,
			Vulnerable: row[2] == "true", Regions: []region{{File: file}},
		})
	}
	if len(c.Cases) == 0 {
		return nil, fmt.Errorf("%s: no cases", name)
	}
	return c, nil
}

// manifest is benchmarks/corpus/<language>/manifest.json.
type manifest struct {
	Language string         `json:"language"`
	Cases    []manifestCase `json:"cases"`
}

type manifestCase struct {
	ID         string `json:"id"`
	Class      string `json:"class"`
	CWE        int    `json:"cwe"`
	Vulnerable bool   `json:"vulnerable"`
	Kind       string `json:"kind"`
}

// loadWarden reads Warden's own corpus. The sources end in .txt so that no
// scanner reads them as code in the repository (Warden scans itself); the
// suffix is dropped in the scan. "bench:begin <id>" and "bench:end <id>"
// comments delimit a case, and the manifest holds the label.
func loadWarden(dir string) (*corpus, error) {
	manifests, err := filepath.Glob(filepath.Join(dir, "*", "manifest.json"))
	if err != nil {
		return nil, err
	}
	if len(manifests) == 0 {
		return nil, fmt.Errorf("no manifest.json under %s", dir)
	}
	c := &corpus{Name: wardenCorpus, Files: map[string]string{}}
	for _, p := range manifests {
		if err := c.loadLanguage(filepath.Dir(p)); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Dir(p), err)
		}
	}
	return c, nil
}

func (c *corpus) loadLanguage(dir string) error {
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return err
	}
	var m manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return err
	}
	if m.Language == "" {
		return errors.New("manifest without a language")
	}
	regions := map[string][]region{}
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() == "manifest.json" {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		name, ok := strings.CutSuffix(filepath.ToSlash(rel), ".txt")
		if !ok || !d.Type().IsRegular() {
			return fmt.Errorf("%s: sources must be regular files named *.txt", rel)
		}
		file := path.Join(wardenCorpus, m.Language, name)
		src, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := markers(file, src, regions); err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
		c.Files[file] = p
		return nil
	})
	if err != nil {
		return err
	}
	labels := map[string]bool{} // class+label, to require pairs
	for _, mc := range m.Cases {
		rs := regions[mc.ID]
		delete(regions, mc.ID) // also refuses a repeated id
		switch {
		case len(rs) == 0:
			return fmt.Errorf("case %q has no bench:begin marker, or is listed twice", mc.ID)
		case !slices.Contains(accepted[mc.Class], mc.CWE):
			return fmt.Errorf("case %q: CWE-%d is not of class %q", mc.ID, mc.CWE, mc.Class)
		case !slices.Contains(caseKinds, mc.Kind):
			return fmt.Errorf("case %q: unknown kind %q", mc.ID, mc.Kind)
		}
		group := wardenCorpus + "/" + m.Language
		if mc.Kind == kindInterfile {
			group = wardenCorpus + "-" + kindInterfile + "/" + m.Language
		}
		labels[fmt.Sprint(group, mc.Class, mc.Vulnerable)] = true
		c.Cases = append(c.Cases, testCase{
			Group: group, Language: m.Language, ID: mc.ID, Class: mc.Class,
			Vulnerable: mc.Vulnerable, Kind: mc.Kind, Regions: rs,
		})
	}
	for id := range regions {
		return fmt.Errorf("case %q is not in the manifest", id)
	}
	// A class with vulnerable code only would reward a rule that flags everything.
	for _, tc := range c.Cases {
		if tc.Language == m.Language && !labels[fmt.Sprint(tc.Group, tc.Class, !tc.Vulnerable)] {
			return fmt.Errorf("class %q of %s has no counterpart to case %q", tc.Class, tc.Group, tc.ID)
		}
	}
	return nil
}

var markerRe = regexp.MustCompile(`bench:(begin|end) ([a-z0-9-]+)\s*$`)

// markers adds the regions of src, a file of the scan, to regions by case id.
func markers(file string, src []byte, regions map[string][]region) error {
	sc := bufio.NewScanner(bytes.NewReader(src))
	open, start := "", 0
	for n := 1; sc.Scan(); n++ {
		m := markerRe.FindStringSubmatch(sc.Text())
		switch {
		case m == nil:
			if strings.Contains(sc.Text(), "bench:") {
				return fmt.Errorf("line %d: malformed marker", n)
			}
		case m[1] == "begin" && open == "":
			open, start = m[2], n
		case m[1] == "end" && open == m[2]:
			regions[open] = append(regions[open], region{File: file, Start: start, End: n})
			open = ""
		default:
			return fmt.Errorf("line %d: %s doesn't match the open case %q", n, m[0], open)
		}
	}
	if open != "" {
		return fmt.Errorf("case %q isn't closed", open)
	}
	return sc.Err()
}

// stage copies the corpus's files into src, which becomes the scan's /src.
func (c *corpus) stage(src string) error {
	for rel, from := range c.Files {
		to := filepath.Join(src, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
			return err
		}
		b, err := os.ReadFile(from)
		if err != nil {
			return err
		}
		if err := os.WriteFile(to, b, 0o644); err != nil {
			return err
		}
	}
	// The sandbox user must be able to read it whatever the umask.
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

package rulepack

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/aupv9/warden/backend/internal/domain/severity"
)

// Limits of a rule tree. Upstream has about 3,900 files in the directories
// that are read, its deepest at 6 levels.
const (
	maxTreeEntries = 50_000
	maxTreeDepth   = 12
	maxTreeBytes   = 64 << 20
	maxPathPart    = 128
)

// PackPrefix is the directory, and the first part of every id, of the rules
// Warden writes itself.
const PackPrefix = "wdn"

// dirRe: Opengrep builds ids from directory names, dropping what the id
// pattern doesn't allow; with these characters there is nothing to drop, and
// no dot to make two directories look like one id.
var dirRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// Pack is a built rule set.
type Pack struct {
	Manifest *Manifest
	// Files of the rules directory, by path: java/rules.yaml holds every rule
	// from below java/, wdn/java/rules.yaml Warden's own for Java. Opengrep
	// names a rule after the directories of its file, so a rule from
	// java/lang/security is called lang.security.<id> in there and comes out
	// as before. Opengrep starts a process to validate each config file:
	// upstream's one file per rule costs minutes per scan (measured: 121 files
	// 22 CPU s, the same rules in one file 4).
	Files map[string][]byte
	// Dropped upstream rules: count by reason.
	Dropped map[string]int
	// SharedIDs: rules kept under the id of another, different one (see add).
	SharedIDs int
	// Notes for the operator: what was left out for a reason worth a look.
	Notes []string
}

type builder struct {
	pack  Pack
	items map[string][]item // by directory of the merged file
	texts map[string]string // full id → the first rule's text, to see repeats
	used  map[string]bool   // policy entries that matched
}

type item struct {
	id, text string
	want     *yaml.Node
}

// Build reads upstream's tree (untrusted: the content of a downloaded
// tarball) and Warden's own pack, which must be flawless.
func Build(upstream, own string) (*Pack, error) {
	b := &builder{
		pack: Pack{
			Manifest: &Manifest{Languages: map[string]int{}, Rules: map[string]Rule{}},
			Files:    map[string][]byte{},
			Dropped:  map[string]int{},
		},
		items: map[string][]item{}, texts: map[string]string{}, used: map[string]bool{},
	}
	if err := b.upstream(upstream); err != nil {
		return nil, fmt.Errorf("upstream rules: %w", err)
	}
	if len(b.items) == 0 {
		return nil, fmt.Errorf("upstream rules: none found in %s", upstream)
	}
	if err := b.own(own); err != nil {
		return nil, fmt.Errorf("Warden's rules: %w", err)
	}
	if err := b.assemble(); err != nil {
		return nil, err
	}
	return &b.pack, nil
}

func (b *builder) note(format string, args ...any) {
	b.pack.Notes = append(b.pack.Notes, fmt.Sprintf(format, args...))
}

func (b *builder) upstream(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") && !slices.Contains(upstreamDirs, e.Name()) && skippedDirs[e.Name()] == "" {
			b.note("directory %q is new upstream and not taken (internal/rulepack/policy.go)", clip(e.Name()))
		}
	}
	w := walker{root: root, skip: func(p, why string) error { b.note("%q: %s", clip(p), why); return nil }}
	for _, top := range upstreamDirs {
		if st, err := root.Lstat(top); err != nil || !st.IsDir() {
			b.note("directory %q is gone from upstream", top)
			continue
		}
		if err := w.walk(top, func(file string, data []byte) error {
			rules, bad, err := parseRules(data)
			if errors.Is(err, errNoRules) {
				return nil // a test's input
			}
			if err != nil {
				b.pack.Dropped[unusableRule]++
				b.note("%s: %v", file, err)
				return nil
			}
			for i, r := range rules {
				id := fullID(file, r.id)
				if bad[i] == nil {
					if why := skipUpstream(file, id, r); why != "" {
						b.pack.Dropped[why]++
						b.used[id] = true
						continue
					}
				}
				if err := cmp.Or(bad[i], b.add(file, id, r)); err != nil {
					if errors.Is(err, errRepeated) {
						b.pack.Dropped[repeatedRule]++
						continue
					}
					b.pack.Dropped[unusableRule]++
					b.note("%s: rule %q: %v", file, clip(r.id), err)
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	for _, m := range []map[string]string{checkovRules, noisyRules} {
		for _, id := range sortedKeys(m) {
			if !b.used[id] {
				b.note("policy entry %s matches no rule: remove it", id)
			}
		}
	}
	return nil
}

// own reads Warden's pack. Anything wrong in it is an error: these rules are
// reviewed with the code, and one that doesn't load is a hole nobody sees.
func (b *builder) own(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	switch st, err := root.Lstat(PackPrefix); {
	case errors.Is(err, fs.ErrNotExist):
		b.note("%s holds no %s directory: no rules of Warden's own", dir, PackPrefix)
		return nil
	case err != nil:
		return err
	case !st.IsDir():
		return fmt.Errorf("%s is not a directory", PackPrefix)
	}
	var errs []error
	fail := func(file string, err error) { errs = append(errs, fmt.Errorf("%s: %w", file, err)) }
	w := walker{root: root, skip: func(p, why string) error { fail(p, errors.New(why)); return nil }}
	seen := map[string]string{}
	err = w.walk(PackPrefix, func(file string, data []byte) error {
		rules, bad, err := parseRules(data)
		if err != nil {
			fail(file, err)
			return nil
		}
		if strings.Count(file, "/") < 2 {
			fail(file, fmt.Errorf("must be in %s/<language>/", PackPrefix))
			return nil
		}
		for i, r := range rules {
			id := fullID(file, r.id)
			err := bad[i]
			switch {
			case err != nil:
			case seen[id] != "":
				err = fmt.Errorf("id %s is taken by %s", id, seen[id])
			case statesSecret(r):
				err = errors.New("finds secrets: only Gitleaks may (its output alone is redacted)")
			default:
				seen[id] = file
				err = b.add(file, id, r)
			}
			if err != nil {
				fail(file, fmt.Errorf("rule %q: %w", clip(r.id), err))
			}
		}
		return nil
	})
	return errors.Join(append(errs, err)...)
}

func fullID(file, id string) string {
	return strings.ReplaceAll(path.Dir(file), "/", ".") + "." + id
}

// mergedDir is the directory whose rules.yaml gets the rules of file.
func mergedDir(file string) string {
	parts := strings.Split(file, "/")
	if parts[0] == PackPrefix {
		return path.Join(parts[:2]...)
	}
	return parts[0]
}

var errRepeated = errors.New("same rule twice")

// add renders a rule and puts it in the pack. Upstream has rules that share an
// id on purpose (csharp's ssrf: one file per HTTP client). Opengrep runs all of
// them under the one id, merged or not, so they are all kept (dropping three of
// the four would lose findings); only an exact repeat goes.
func (b *builder) add(file, id string, r *rule) error {
	if len(id) > maxRuleID {
		return fmt.Errorf("full id longer than %d characters", maxRuleID)
	}
	score := ""
	if s, ok := severity.RuleScore(r.metaOne("impact"), r.metaOne("likelihood"), r.metaOne("confidence")); ok {
		score = strconv.FormatFloat(s, 'f', 1, 64)
	}
	dir := mergedDir(file)
	text, want, err := r.render(strings.TrimPrefix(id, strings.ReplaceAll(dir, "/", ".")+"."), score)
	if err != nil {
		return err
	}
	if t, ok := b.texts[id]; ok {
		if t == text {
			return errRepeated
		}
		b.pack.SharedIDs++
	}
	b.texts[id] = text
	b.items[dir] = append(b.items[dir], item{id, text, want})

	m := b.pack.Manifest
	have, ok := m.Rules[id]
	if !ok {
		have = Rule{Confidence: r.confidence()}
	}
	for _, l := range r.langs {
		if !slices.Contains(have.Languages, l) {
			have.Languages = append(have.Languages, l)
			m.Languages[l]++
		}
	}
	slices.Sort(have.Languages)
	m.Rules[id] = have
	return nil
}

// assemble merges the rules of each directory into one file and reads it back:
// the rules in it must be exactly those that were rendered one by one.
func (b *builder) assemble() error {
	h := sha256.New()
	for _, dir := range sortedKeys(b.items) {
		name := dir + "/rules.yaml"
		var list strings.Builder
		for _, it := range b.items[dir] {
			list.WriteString(it.text)
		}
		got, err := decodeList(list.String())
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if len(got) != len(b.items[dir]) {
			return fmt.Errorf("%s: %d rules read back, %d written", name, len(got), len(b.items[dir]))
		}
		for i, it := range b.items[dir] {
			if !sameTree(got[i], it.want) {
				return fmt.Errorf("%s: rule %s reads back differently", name, it.id)
			}
		}
		data := []byte("# Built by warden-rulepack; changes are lost at the next mirror sync.\nrules:\n" + list.String())
		b.pack.Files[name] = data
		fmt.Fprintf(h, "%s\x00%d\x00", name, len(data))
		h.Write(data)
	}
	b.pack.Manifest.Version = hex.EncodeToString(h.Sum(nil))
	return nil
}

// walker reads the rule files of an untrusted tree: regular files with plain
// names, through os.Root, within the limits. Links are never followed.
type walker struct {
	root    *os.Root
	skip    func(path, why string) error
	entries int
	bytes   int64
}

func (w *walker) walk(top string, f func(file string, data []byte) error) error {
	return fs.WalkDir(w.root.FS(), top, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if w.entries++; w.entries > maxTreeEntries {
			return fmt.Errorf("more than %d files and directories", maxTreeEntries)
		}
		name := d.Name()
		if d.IsDir() {
			switch {
			case name == "fixtures":
				return fs.SkipDir
			case !dirRe.MatchString(name) || len(name) > maxPathPart:
				return cmp.Or(w.skip(p, "directory name not allowed"), fs.SkipDir)
			case strings.Count(p, "/") >= maxTreeDepth:
				return cmp.Or(w.skip(p, "nested too deep"), fs.SkipDir)
			}
			return nil
		}
		ext := path.Ext(name)
		base := strings.TrimSuffix(name, ext)
		if ext != ".yaml" && ext != ".yml" || strings.HasSuffix(base, ".test") || strings.HasPrefix(name, ".") {
			return nil
		}
		if !d.Type().IsRegular() {
			return w.skip(p, "not a regular file")
		}
		if len(name) > maxPathPart || !ruleIDRe.MatchString(name) {
			return w.skip(p, "file name not allowed")
		}
		data, err := w.read(p)
		if err != nil {
			return err
		}
		return f(p, data)
	})
}

// read returns up to one byte more than a rule file may hold.
func (w *walker) read(p string) ([]byte, error) {
	f, err := w.root.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, errors.Join(err, fmt.Errorf("%s: not a regular file", p))
	}
	data, err := io.ReadAll(io.LimitReader(f, maxRuleFile+1))
	if err != nil {
		return nil, err
	}
	if w.bytes += int64(len(data)); w.bytes > maxTreeBytes {
		return nil, fmt.Errorf("more than %d bytes of rules", maxTreeBytes)
	}
	return data, nil
}

// Write puts the pack at out/rules and out/manifest.json, replacing what is
// there. A scan starting meanwhile sees the old rules or the new ones, never a
// part (see swapDirs for the one exception).
func (p *Pack) Write(out string) error {
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(out, ".rules-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp) // the old rules, after the swap
	for _, name := range sortedKeys(p.Files) {
		file := filepath.Join(tmp, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(file, p.Files[name], 0o644); err != nil {
			return err
		}
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	manifest, err := json.Marshal(p.Manifest)
	if err != nil {
		return err
	}
	if len(manifest) > maxManifest {
		return errors.New("rule manifest too large")
	}
	mtmp := filepath.Join(out, filepath.Base(tmp)+".json")
	if err := os.WriteFile(mtmp, append(manifest, '\n'), 0o644); err != nil {
		return err
	}
	defer os.Remove(mtmp)
	if err := swapDirs(tmp, filepath.Join(out, "rules")); err != nil {
		return err
	}
	return os.Rename(mtmp, filepath.Join(out, ManifestFile))
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

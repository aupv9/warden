package reach

import (
	"go/parser"
	"go/token"
	"path"
	"strconv"
	"strings"
)

// goFile reads a Go file's imports with the standard library's parser, which
// stops after them. A file it can't read may hide imports, but Go is never
// said to be not imported anyway.
func (s *scan) goFile(b []byte, over []*manifest) {
	f, _ := parser.ParseFile(token.NewFileSet(), "", b, parser.ImportsOnly|parser.SkipObjectResolution)
	if f == nil {
		return
	}
	for _, i := range f.Imports {
		p, err := strconv.Unquote(i.Path.Value)
		if err != nil {
			continue
		}
		for _, m := range over {
			// The module with the longest path that the import starts with has
			// the package: cloud.google.com/go/storage/x is in
			// cloud.google.com/go/storage, not in cloud.google.com/go.
			owner := ""
			prefixes(p, '/', func(prefix string) {
				if reported, ok := m.modules[prefix]; ok {
					owner = reported
				}
			})
			if _, ok := s.wanted[golang][owner]; ok {
				m.imported[owner] = true
			}
		}
	}
}

// readGoMod finds the modules that m's go.mod replaces: Trivy reports the
// replacement, the code imports the original. Without it (unreadable, or gone)
// such a module just stays unknown.
func (s *scan) readGoMod(m *manifest) {
	b, ok, err := s.read(path.Join(s.rootDir, m.path))
	if err != nil || !ok {
		return
	}
	for line := range strings.Lines(string(b)) {
		line, _, _ = strings.Cut(line, "//")
		old, replacement, ok := strings.Cut(line, "=>")
		if !ok {
			continue
		}
		o, r := strings.Fields(old), strings.Fields(replacement)
		if len(o) > 0 && o[0] == "replace" {
			o = o[1:]
		}
		if len(o) == 0 || len(r) == 0 {
			continue
		}
		from, to := strings.Trim(o[0], "\"`"), strings.Trim(r[0], "\"`")
		if reported, ok := m.modules[to]; ok && from != "" {
			m.modules[from] = reported
		}
	}
}

// Package coverage describes what a scan looked at and what it left out
// (scan.coverage), so that "no findings" can be told apart from "not scanned".
// Paths and languages come from the upload: every list and string is capped.
package coverage

import (
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Reason says why files weren't (fully) scanned. Stable: the API and the web
// UI name them.
type Reason string

const (
	// The upload check left these out of the scanned tree.
	ExcludedDir   Reason = "excluded_dir"   // a dependency or build directory (zipcheck)
	NotRegular    Reason = "not_regular"    // a symlink, device, …
	NestedArchive Reason = "nested_archive" // kept, but its content isn't read
	Duplicate     Reason = "duplicate"      // a second entry of the same name
	LargeBinary   Reason = "large_binary"
	// A scanner did.
	TooLarge   Reason = "too_large"   // over the scanner's file size limit
	ParseError Reason = "parse_error" // only partly analyzed
	Timeout    Reason = "timeout"     // a rule ran out of time on the file
	ToolError  Reason = "tool_error"  // any other error the scanner reported for the file
	// Limited: a minified, bundled, very large or very slow file, which got a
	// shorter analysis so that it can't use up the scan's time.
	Limited Reason = "limited"
	// UnresolvedDependencies: a manifest without a lockfile, so transitive
	// dependencies are unknown to the offline SCA scan.
	UnresolvedDependencies Reason = "unresolved_dependencies"
)

// Reasons is every reason, in the order reports list them.
var Reasons = []Reason{ExcludedDir, NotRegular, NestedArchive, Duplicate, LargeBinary, TooLarge, ParseError, Timeout, ToolError, Limited, UnresolvedDependencies}

const (
	// MaxExamples paths are kept per skip; the count is complete.
	MaxExamples = 5
	// MaxPath bounds an example path, in runes.
	MaxPath = 512
	// MaxLanguages bounds the language list.
	MaxLanguages = 64
)

// Skip is one reason a tool ("" = the upload check, before any scanner) left
// files out, with how many and a few examples.
type Skip struct {
	Tool     string   `json:"tool"`
	Reason   Reason   `json:"reason"`
	Count    int      `json:"count"`
	Examples []string `json:"examples"`
}

// Language is how many files of a language the upload holds, and how many of
// Opengrep's rules cover it: 0 means that code got no SAST.
type Language struct {
	Name  string `json:"name"`
	Files int    `json:"files"`
	Rules int    `json:"rules"`
	// FlowFiles are those of Files that Joern followed data through, across
	// files. None when it wasn't asked, doesn't know the language or didn't get
	// to the end of it.
	FlowFiles int `json:"flow_files,omitempty"`
}

// Report is scan.coverage.
type Report struct {
	// Files that were scanned (kept by the upload check).
	Files     int        `json:"files"`
	Skipped   []Skip     `json:"skipped"`
	Languages []Language `json:"languages"`
	// RuleErrors: rules a scanner couldn't load.
	RuleErrors int `json:"rule_errors"`
}

// Collector gathers skips by tool and reason. The zero value is ready to use.
type Collector struct {
	skips []Skip
}

// Add counts one file tool left out for reason; p may be hostile.
func (c *Collector) Add(tool string, reason Reason, p string) {
	i := slices.IndexFunc(c.skips, func(s Skip) bool { return s.Tool == tool && s.Reason == reason })
	if i < 0 {
		c.skips = append(c.skips, Skip{Tool: tool, Reason: reason, Examples: []string{}})
		i = len(c.skips) - 1
	}
	s := &c.skips[i]
	s.Count++
	if p = CleanPath(p); p != "" && len(s.Examples) < MaxExamples && !slices.Contains(s.Examples, p) {
		s.Examples = append(s.Examples, p)
	}
}

// Merge adds other's skips to c.
func (c *Collector) Merge(skips []Skip) {
	for _, s := range skips {
		i := slices.IndexFunc(c.skips, func(x Skip) bool { return x.Tool == s.Tool && x.Reason == s.Reason })
		if i < 0 {
			c.skips = append(c.skips, Skip{Tool: s.Tool, Reason: s.Reason, Examples: []string{}})
			i = len(c.skips) - 1
		}
		d := &c.skips[i]
		d.Count += s.Count
		for _, e := range s.Examples {
			if e = CleanPath(e); e != "" && len(d.Examples) < MaxExamples && !slices.Contains(d.Examples, e) {
				d.Examples = append(d.Examples, e)
			}
		}
	}
}

// Skips returns what was collected, by tool and then in Reasons' order. Never nil.
func (c *Collector) Skips() []Skip {
	out := make([]Skip, len(c.skips))
	copy(out, c.skips)
	slices.SortStableFunc(out, func(a, b Skip) int {
		if d := strings.Compare(a.Tool, b.Tool); d != 0 {
			return d
		}
		return slices.Index(Reasons, a.Reason) - slices.Index(Reasons, b.Reason)
	})
	return out
}

// CleanPath makes a path from the upload safe to store and show: valid UTF-8,
// no control or invisible formatting characters, bounded.
func CleanPath(p string) string {
	p = strings.ToValidUTF8(p, "\uFFFD")
	p = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return -1
		}
		return r
	}, p)
	if p == "" {
		return ""
	}
	p = strings.TrimPrefix(path.Clean("/"+p), "/")
	if utf8.RuneCountInString(p) > MaxPath {
		p = string([]rune(p)[:MaxPath])
	}
	return p
}

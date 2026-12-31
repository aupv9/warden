package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/aupv9/warden/backend/internal/domain/codecontext"
	"github.com/aupv9/warden/backend/internal/domain/coverage"
)

// What a scan didn't look at: the tools that didn't finish, the files left
// out and the languages without rules. Every name comes from the server (and
// some from the upload), so it is cleaned before it is printed.

const (
	// maxListed languages or tools are named in one line; the rest are counted.
	maxListed = 10
	maxName   = 40
)

type toolRun struct {
	Tool   string `json:"tool"`
	Status string `json:"status"`
}

var reasonLabels = map[coverage.Reason]string{
	coverage.ExcludedDir:            "in dependency or build directories",
	coverage.NotRegular:             "not regular files",
	coverage.NestedArchive:          "archives not opened",
	coverage.Duplicate:              "duplicate names",
	coverage.LargeBinary:            "large binaries",
	coverage.TooLarge:               "too large",
	coverage.ParseError:             "only partly parsed",
	coverage.Timeout:                "timed out",
	coverage.ToolError:              "failed in the scanner",
	coverage.UnresolvedDependencies: "manifests without a lockfile",
	"limited":                       "minified, generated or very slow files that got a shorter analysis",
}

// settle fills in the gate's completeness from the scan. A server from before
// fail_on_incomplete ignores the parameter and passes a partial scan, so for
// one that doesn't say `complete`, the CLI applies the same rule itself: what
// --allow-incomplete means doesn't depend on the server's version.
func (g *gate) settle(s scanResp, allowIncomplete bool) {
	if g.Complete == nil {
		complete := s.Status == "completed"
		g.Complete = &complete
		if !complete {
			for _, r := range s.ToolRuns {
				if r.Status != "succeeded" {
					g.IncompleteTools = append(g.IncompleteTools, r.Tool)
				}
			}
			g.Pass = g.Pass && allowIncomplete
		}
	}
	g.runs = s.ToolRuns
	if s.Coverage != nil && ranOpengrep(s) {
		for _, l := range s.Coverage.Languages {
			if l.Rules == 0 && l.Files > 0 {
				g.noRules = append(g.noRules, l)
			}
		}
	}
}

// ranOpengrep: only then does a language without rules mean anything.
func ranOpengrep(s scanResp) bool {
	return slices.Contains(s.Tools, "opengrep") ||
		slices.ContainsFunc(s.ToolRuns, func(r toolRun) bool { return r.Tool == "opengrep" })
}

// ignoredContext is what the gate left out for one of --ignore-context's
// values, as the server counted it.
type ignoredContext struct {
	Context string         `json:"code_context"`
	Counts  map[string]int `json:"counts"`
	KEV     int            `json:"kev"`
}

// contextNames are the values the CLI prints; a server can't make it say more.
var contextNames = map[string]string{codecontext.Test: "test code", codecontext.Vendored: "vendored code", codecontext.Generated: "generated code"}

// notCounted says, for each context that the gate ignored, what is in it. A
// gate never ignores anything silently: an empty context is named too.
func (g gate) notCounted(count func(severity string, n int) string, sep string) []string {
	var out []string
	for _, i := range g.Ignored {
		name, ok := contextNames[i.Context]
		if !ok {
			continue
		}
		var n []string
		for _, s := range []string{"critical", "high", "medium", "low"} {
			n = append(n, count(s, i.Counts[s]))
		}
		if i.KEV > 0 {
			n = append(n, fmt.Sprintf("known exploited %d", i.KEV))
		}
		out = append(out, name+" ("+strings.Join(n, sep)+")")
	}
	return out
}

// scope is " outside test code and vendored code" for a gate that ignores them.
func (g gate) scope() string {
	var names []string
	for _, i := range g.Ignored {
		if n, ok := contextNames[i.Context]; ok {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return ""
	}
	return " outside " + strings.Join(names, " and ")
}

// printIgnored says what --ignore-context left out. A server from before it
// ignores the parameter and counts everything, which is the safe way round but
// not what was asked for.
func (c client) printIgnored(g gate) {
	if len(c.o.ignoreContext) > 0 && g.IgnoreContext == nil {
		c.printf("==> warning: this server doesn't know --ignore-context; every issue counts\n")
		return
	}
	if n := g.notCounted(func(s string, n int) string { return fmt.Sprintf("%s %d", s, n) }, ", "); len(n) > 0 {
		c.printf("==> not counted (--ignore-context): %s\n", strings.Join(n, "; "))
	}
}

func (g gate) incomplete() bool { return g.Complete != nil && !*g.Complete }

// unfinished names the tools that didn't finish, with how they ended.
func (g gate) unfinished() []string {
	var out []string
	for _, t := range g.IncompleteTools {
		name := t
		if i := slices.IndexFunc(g.runs, func(r toolRun) bool { return r.Tool == t && r.Status != "" }); i >= 0 {
			name += " (" + g.runs[i].Status + ")"
		}
		out = append(out, name)
	}
	return out
}

// list joins the first maxListed names, each through show, and counts the rest.
func list(names []string, show func(string) string) string {
	n := min(len(names), maxListed)
	out := make([]string, n)
	for i, s := range names[:n] {
		out[i] = show(s)
	}
	s := strings.Join(out, ", ")
	if len(names) > n {
		s += fmt.Sprintf(" and %d more", len(names)-n)
	}
	return s
}

func plain(s string) string { return clean(truncate(s, maxName)) }

// printCoverage says what the scan looked at; nothing for a server or a scan
// without coverage.
func (c client) printCoverage(cov *coverage.Report) {
	if cov == nil {
		return
	}
	c.printf("==> coverage: %d files scanned\n", cov.Files)
	var skips []string
	for _, s := range cov.Skipped {
		if s.Count <= 0 {
			continue
		}
		label, ok := reasonLabels[s.Reason]
		if !ok { // a newer server's reason
			label = plain(string(s.Reason))
		}
		if s.Tool != "" {
			label += " (" + plain(s.Tool) + ")"
		}
		skips = append(skips, fmt.Sprintf("%d %s", s.Count, label))
	}
	if len(skips) > 0 {
		c.printf("==> not fully scanned: %s\n", strings.Join(skips, ", "))
	}
	if cov.RuleErrors > 0 {
		c.printf("==> warning: %d rule(s) couldn't be loaded\n", cov.RuleErrors)
	}
}

// printGaps warns about tools that didn't finish and languages without rules.
func (c client) printGaps(g gate) {
	if g.incomplete() {
		what := "a scanner"
		if u := g.unfinished(); len(u) > 0 {
			what = list(u, plain)
		}
		c.printf("==> warning: the scan is incomplete: %s didn't finish\n", what)
	}
	if len(g.noRules) > 0 {
		c.printf("==> warning: no code analysis rules for %s: that code was not analyzed\n", list(languageNames(g.noRules), clean))
	}
}

func languageNames(ls []coverage.Language) []string {
	out := make([]string, len(ls))
	for i, l := range ls {
		out[i] = fmt.Sprintf("%s (%d files)", truncate(l.Name, maxName), l.Files)
	}
	return out
}

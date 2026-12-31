// Package flaw finds the findings that report one flaw: different Opengrep
// rules that match the same place for the same weakness, and Joern's rule that
// follows data to it from another file. Results processing and the self-scan
// gate both use it, so they count alike.
//
// Merging must not hide a flaw, so whenever it is unclear whether two findings
// are one flaw, they stay two. Every rule of a merged finding is named in it,
// and the issue made of it is only fixed once none of them reports it.
package flaw

import (
	"cmp"
	"slices"

	"github.com/aupv9/warden/backend/internal/domain/fingerprint"
	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

// Member is a finding with its own fingerprint, the one it has without merging.
type Member = fingerprint.Fingerprinted[sarif.Finding]

const (
	// maxLines: a match longer than this is about a function or a block, which
	// may hold other flaws than the smaller match inside it.
	maxLines = 10
	// maxMembers rules at most agree on one place; more is not a coincidence
	// worth merging, and a hostile file could make it so.
	maxMembers = 20
	// maxPerFile: a file with more findings of one weakness than this is left
	// alone, since comparing them takes quadratic time. Real files, minified
	// bundles included, stay far below.
	maxPerFile = 3000
)

// Group splits findings into groups of one flaw, each led by the finding whose
// rule names it (compare). Every finding is in exactly one group. The groups
// don't depend on the order of findings; they come in the order of their first
// one.
//
// Each tool's findings are grouped as if the other had none, and then a group of
// Joern's may be paired with one of Opengrep's (pairTools). So turning Joern on
// or off never changes which of Opengrep's findings are one issue: Joern may add
// issues, but a wide match of its can't tie two of Opengrep's together.
func Group(findings []Member) [][]Member {
	type key struct{ file, family, tool string }
	files := map[key][]int{}
	for i, m := range findings {
		if fam := family(m.Finding); fam != "" {
			k := key{m.Finding.FilePath, fam, m.Finding.Tool}
			files[k] = append(files[k], i)
		}
	}
	group := make([]int, len(findings)) // the first index of each finding's group
	for i := range group {
		group[i] = i
	}
	one := func(g []int) {
		first := slices.Min(g)
		for _, i := range g {
			group[i] = first
		}
	}
	placed := map[key][][]int{}
	for k, idx := range files {
		if len(idx) > maxPerFile {
			continue
		}
		placed[k] = groupPlace(findings, idx)
		for _, g := range placed[k] {
			one(g)
		}
	}
	for k, flows := range placed {
		if k.tool != sarif.ToolJoern {
			continue
		}
		k.tool = "opengrep"
		for _, p := range pairTools(findings, placed[k], flows) {
			one(slices.Concat(p[0], p[1]))
		}
	}
	at := map[int]int{}
	var out [][]Member
	for i, m := range findings {
		n, ok := at[group[i]]
		if !ok {
			n = len(out)
			at[group[i]] = n
			out = append(out, nil)
		}
		out[n] = append(out[n], m)
	}
	for _, g := range out {
		slices.SortFunc(g, compare)
	}
	return out
}

// groupPlace groups findings idx, which are in one file and of one weakness.
//
// Each finding hangs on the smallest larger match of another rule that overlaps
// it: an argument on the call it is in, that call on a rule that matched the
// whole statement. A tree of such findings is one flaw if oneFlaw says so. If it
// isn't, its root, the widest match, stays alone, and the trees below it are
// looked at in turn: a rule that matched a whole function doesn't tie the two
// queries in it together.
func groupPlace(findings []Member, idx []int) [][]int {
	idx = slices.Clone(idx)
	slices.SortFunc(idx, func(a, b int) int { return compareSize(findings[a], findings[b]) })
	children := make([][]int, len(idx))
	var roots []int
	for i := range idx {
		f := findings[idx[i]].Finding
		parent := -1
		for j := i + 1; j < len(idx); j++ {
			if g := findings[idx[j]].Finding; g.RuleID != f.RuleID && overlap(*f.Place, *g.Place) {
				parent = j
				break
			}
		}
		if parent < 0 {
			roots = append(roots, i)
		} else {
			children[parent] = append(children[parent], i)
		}
	}
	var out [][]int
	for len(roots) > 0 {
		root := roots[len(roots)-1]
		roots = roots[:len(roots)-1]
		tree := []int{root}
		for k := 0; k < len(tree) && len(tree) <= maxMembers; k++ {
			tree = append(tree, children[tree[k]]...)
		}
		members := make([]int, len(tree))
		for k, t := range tree {
			members[k] = idx[t]
		}
		if oneFlaw(findings, members) {
			out = append(out, members)
			continue
		}
		out = append(out, members[:1])
		roots = append(roots, children[root]...)
	}
	return out
}

// pairTools pairs groups of Joern's with the group of Opengrep's that is the same
// flaw, both of one file and weakness. A group is in at most one pair.
//
// Joern reports the dangerous call. Opengrep's rules report that call, the
// statement it is in or an argument of it, so a pair overlaps. First come those
// that name the very same place; of the rest, only two that overlap nothing else
// are a pair. Where one call holds another and both tools found something, it
// isn't clear which belongs to which, and they stay apart.
func pairTools(findings []Member, ogs, flows [][]int) [][2][]int {
	var out [][2][]int
	paired := func(match func(p, q sarif.Place) bool) {
		of := make([][]int, len(flows)) // the groups of ogs each matches
		by := make([]int, len(ogs))     // how many of flows match each
		for i, f := range flows {
			for j, o := range ogs {
				if f != nil && o != nil && anyPlace(findings, o, f, match) {
					of[i] = append(of[i], j)
					by[j]++
				}
			}
		}
		for i, js := range of {
			if len(js) == 1 && by[js[0]] == 1 {
				out = append(out, [2][]int{ogs[js[0]], flows[i]})
				ogs[js[0]], flows[i] = nil, nil
			}
		}
	}
	ogs, flows = slices.Clone(ogs), slices.Clone(flows)
	paired(func(p, q sarif.Place) bool { return p == q })
	paired(func(p, q sarif.Place) bool {
		return overlap(p, q) && p.EndLine-p.Line < maxLines && q.EndLine-q.Line < maxLines
	})
	return out
}

func anyPlace(findings []Member, a, b []int, match func(p, q sarif.Place) bool) bool {
	return slices.ContainsFunc(a, func(i int) bool {
		return slices.ContainsFunc(b, func(j int) bool { return match(*findings[i].Finding.Place, *findings[j].Finding.Place) })
	})
}

// oneFlaw reports whether a tree of overlapping findings, its widest match
// first, is one flaw.
func oneFlaw(findings []Member, members []int) bool {
	if len(members) == 1 {
		return true
	}
	if len(members) > maxMembers {
		return false
	}
	wide, same := *findings[members[0]].Finding.Place, true
	rules := map[string]bool{}
	for _, i := range members {
		f := findings[i].Finding
		// One rule that matches twice says that there are two.
		if rules[f.RuleID] {
			return false
		}
		rules[f.RuleID] = true
		same = same && *f.Place == wide
	}
	if !same && wide.EndLine-wide.Line >= maxLines {
		return false
	}
	// Two arguments of one call are one flaw (shell=True, and the command
	// built from input). Two matches on different lines that only a wider one
	// ties together may be two statements.
	for a, i := range members {
		for _, j := range members[a+1:] {
			p, q := *findings[i].Finding.Place, *findings[j].Finding.Place
			if !overlap(p, q) && p.Line != q.Line {
				return false
			}
		}
	}
	return true
}

// overlap: the ranges share at least one character, or are the same.
func overlap(p, q sarif.Place) bool {
	before := func(aLine, aCol, bLine, bCol int) bool { return aLine < bLine || aLine == bLine && aCol < bCol }
	return p == q || before(p.Line, p.Col, q.EndLine, q.EndCol) && before(q.Line, q.Col, p.EndLine, p.EndCol)
}

// compareSize orders matches from the smallest: by lines, then columns, then a
// fixed order for matches of one size.
func compareSize(a, b Member) int {
	p, q := *a.Finding.Place, *b.Finding.Place
	return cmp.Or(
		cmp.Compare(p.EndLine-p.Line, q.EndLine-q.Line),
		cmp.Compare(p.EndCol-p.Col, q.EndCol-q.Col),
		cmp.Compare(p.Line, q.Line), cmp.Compare(p.Col, q.Col),
		compare(a, b))
}

// compare orders the findings of one flaw: the first names the issue. Opengrep's
// come before Joern's: every scan runs Opengrep, but Joern only where a project
// chose it, so the issue keeps its name in scans without it. Then Warden's own
// rules lead, whose text says how to fix it, then the most severe, then one
// that shows the data flow, then the surest. The rule id and the place settle
// the rest, so the order never depends on the scanner's.
func compare(a, b Member) int {
	first := func(x, y bool) int {
		switch {
		case x == y:
			return 0
		case x:
			return -1
		}
		return 1
	}
	f, g := a.Finding, b.Finding
	return cmp.Or(
		first(f.Tool != sarif.ToolJoern, g.Tool != sarif.ToolJoern),
		first(own(f), own(g)),
		cmp.Compare(severity.Rank(f.Severity), severity.Rank(g.Severity)),
		first(len(f.DataFlow) > 0, len(g.DataFlow) > 0),
		cmp.Compare(confidenceRank(f.Confidence), confidenceRank(g.Confidence)),
		cmp.Compare(f.RuleID, g.RuleID),
		cmp.Compare(f.Line(), g.Line()),
		cmp.Compare(a.Fingerprint, b.Fingerprint))
}

func confidenceRank(c string) int {
	return slices.Index([]string{"high", "medium", "low", ""}, c)
}

// Merge returns the finding that stands for members, all of one flaw: the one
// of rule lead ("" for the first) with the highest severity and confidence of
// all, every CWE, a data flow if one of them has one, and the other rules in
// AlsoRules, sorted.
func Merge(members []Member, lead string) sarif.Finding {
	i := max(0, slices.IndexFunc(members, func(m Member) bool { return m.Finding.RuleID == lead }))
	out := members[i].Finding
	if len(members) == 1 {
		return out
	}
	out.CWE = slices.Clone(out.CWE)
	out.AlsoRules = nil
	for j, m := range members {
		f := m.Finding
		if severity.Rank(f.Severity) < severity.Rank(out.Severity) {
			out.Severity = f.Severity
		}
		if confidenceRank(f.Confidence) < confidenceRank(out.Confidence) {
			out.Confidence = f.Confidence
		}
		if len(out.DataFlow) == 0 {
			out.DataFlow = f.DataFlow
		}
		out.CWE = append(out.CWE, f.CWE...)
		if j != i {
			out.AlsoRules = append(out.AlsoRules, f.RuleID)
		}
	}
	slices.Sort(out.CWE)
	out.CWE = slices.Compact(out.CWE)
	slices.Sort(out.AlsoRules)
	return out
}

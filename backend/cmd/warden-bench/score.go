package main

import (
	"cmp"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

// accepted: the CWEs a finding may carry to count for a bug class. A finding
// inside a case with any other CWE is counted as wrongCWE and scores nothing:
// flagging a line for the wrong reason is not detecting the bug. Each set
// holds the class's CWE, its children and the ids rule authors use for the
// same flaw, never a neighbouring flaw: HttpOnly (1004) is not Secure (614),
// a static IV (329) is not a weak cipher, a weak hash (328) is not a weak
// cipher either, and NoSQL injection (943) is not SQL injection.
var accepted = map[string][]int{
	"sqli":            {89, 564},
	"cmdi":            {77, 78, 88},
	"pathtraver":      {22, 23, 36, 73},
	"ssrf":            {918},
	"xss":             {79, 80, 83, 87, 116},
	"xxe":             {611, 827},
	"deserialization": {502},
	"redirect":        {601},
	"codeinj":         {94, 95, 96, 470, 1336},
	"crypto":          {326, 327},
	"hash":            {327, 328, 916},
	"weakrand":        {330, 331, 338},
	"ldapi":           {90},
	"xpathi":          {643},
	"trustbound":      {501},
	"securecookie":    {614},
}

// region is a case's code: lines Start to End of File, or all of it when End is 0.
type region struct {
	File       string
	Start, End int
}

func (r region) contains(line int) bool {
	return r.End == 0 || (line >= r.Start && line <= r.End)
}

// testCase is one labelled piece of code.
type testCase struct {
	Group      string // what it is scored under: "owasp-java", "warden/go"
	Language   string
	ID         string
	Class      string // a key of accepted
	Vulnerable bool
	Kind       string // direct, helper, sanitized or interfile; "" for OWASP
	Regions    []region
}

// tally is a confusion matrix over cases (never over findings: a case that
// three rules flag is one true positive).
type tally struct {
	TP int `json:"tp"`
	FN int `json:"fn"`
	FP int `json:"fp"`
	TN int `json:"tn"`
}

func (t *tally) add(vulnerable, hit bool) {
	switch {
	case vulnerable && hit:
		t.TP++
	case vulnerable:
		t.FN++
	case hit:
		t.FP++
	default:
		t.TN++
	}
}

func (t *tally) sum(o tally) { t.TP += o.TP; t.FN += o.FN; t.FP += o.FP; t.TN += o.TN }

// ratio is NaN when there is nothing to divide by, which prints as "-" and
// never passes a threshold.
func ratio(a, b int) float64 {
	if b == 0 {
		return math.NaN()
	}
	return float64(a) / float64(b)
}

func (t tally) recall() float64    { return ratio(t.TP, t.TP+t.FN) }
func (t tally) fpr() float64       { return ratio(t.FP, t.FP+t.TN) }
func (t tally) precision() float64 { return ratio(t.TP, t.TP+t.FP) }

// youden is recall - FPR: 0 for a tool that guesses, 1 for a perfect one.
func (t tally) youden() float64 { return t.recall() - t.fpr() }

// groupScore is one corpus and language.
type groupScore struct {
	Name     string
	Language string
	// Gated groups have thresholds. Flows across files don't: Opengrep's taint
	// analysis stops at the file, so they show the limit, not a regression.
	Gated       bool
	Total       tally
	Classes     map[string]*tally
	Missed      []string // vulnerable cases without a hit
	FalseAlarms []string // safe cases with one
	Duplicates  int      // findings beyond the first that hit a case
	WrongCWE    int      // findings inside a case with no CWE of its class
}

// macroYouden is the mean over classes, the score OWASP publishes. Unlike the
// total it doesn't let a class with many cases hide one with few.
func (g *groupScore) macroYouden() float64 {
	sum, n := 0.0, 0
	for _, t := range g.Classes {
		if y := t.youden(); !math.IsNaN(y) {
			sum += y
			n++
		}
	}
	if n == 0 {
		return math.NaN()
	}
	return sum / float64(n)
}

type scoreboard struct {
	Groups []*groupScore // by name
	// Outside: findings in no case (shared code, imports, files that aren't
	// cases). They score nothing.
	Outside int
}

func (s *scoreboard) group(name string) *groupScore {
	for _, g := range s.Groups {
		if g.Name == name {
			return g
		}
	}
	return nil
}

// score matches findings to cases by file, line and CWE.
func score(cases []testCase, findings []sarif.Finding) *scoreboard {
	type place struct {
		r region
		i int
	}
	byFile := map[string][]place{}
	for i, c := range cases {
		for _, r := range c.Regions {
			byFile[r.File] = append(byFile[r.File], place{r, i})
		}
	}
	board := &scoreboard{}
	groups := map[string]*groupScore{}
	for _, c := range cases {
		if groups[c.Group] == nil {
			g := &groupScore{Name: c.Group, Language: c.Language, Gated: c.Kind != kindInterfile, Classes: map[string]*tally{},
				Missed: []string{}, FalseAlarms: []string{}} // [] in the JSON, not null
			groups[c.Group] = g
			board.Groups = append(board.Groups, g)
		}
	}
	slices.SortFunc(board.Groups, func(a, b *groupScore) int { return cmp.Compare(a.Name, b.Name) })

	hits := make([]int, len(cases))
	for _, f := range findings {
		inside := false
		for _, p := range byFile[f.FilePath] {
			line := 0
			if f.StartLine != nil {
				line = *f.StartLine
			}
			if !p.r.contains(line) {
				continue
			}
			inside = true
			c := cases[p.i]
			switch {
			case !anyCWE(f.CWE, accepted[c.Class]):
				groups[c.Group].WrongCWE++
			case hits[p.i] > 0:
				groups[c.Group].Duplicates++
				hits[p.i]++
			default:
				hits[p.i]++
			}
		}
		if !inside {
			board.Outside++
		}
	}
	for i, c := range cases {
		g, hit := groups[c.Group], hits[i] > 0
		if g.Classes[c.Class] == nil {
			g.Classes[c.Class] = &tally{}
		}
		g.Classes[c.Class].add(c.Vulnerable, hit)
		g.Total.add(c.Vulnerable, hit)
		switch {
		case c.Vulnerable && !hit:
			g.Missed = append(g.Missed, c.ID)
		case !c.Vulnerable && hit:
			g.FalseAlarms = append(g.FalseAlarms, c.ID)
		}
	}
	return board
}

// anyCWE: does a finding ("CWE-89", …) carry one of the wanted ids?
func anyCWE(have []string, want []int) bool {
	for _, h := range have {
		n, err := strconv.Atoi(strings.TrimPrefix(h, "CWE-"))
		if err == nil && slices.Contains(want, n) {
			return true
		}
	}
	return false
}

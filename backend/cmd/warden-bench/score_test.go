package main

import (
	"math"
	"reflect"
	"slices"
	"testing"

	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

func at(file string, line int, cwe ...string) sarif.Finding {
	return sarif.Finding{Tool: "opengrep", RuleID: "r", FilePath: file, StartLine: &line, CWE: cwe}
}

// Two cases of one file, a vulnerable and a safe one, a whole-file case, and a
// flow across two files.
func sampleCases() []testCase {
	return []testCase{
		{Group: "warden/go", Language: "go", ID: "sqli-1", Class: "sqli", Vulnerable: true, Kind: "direct",
			Regions: []region{{File: "warden/go/a.go", Start: 10, End: 20}}},
		{Group: "warden/go", Language: "go", ID: "sqli-2", Class: "sqli", Vulnerable: false, Kind: "sanitized",
			Regions: []region{{File: "warden/go/a.go", Start: 22, End: 30}}},
		{Group: "owasp-java", Language: "java", ID: "BenchmarkTest00001", Class: "hash", Vulnerable: true,
			Regions: []region{{File: "owasp-java/BenchmarkTest00001.java"}}},
		{Group: "warden-interfile/go", Language: "go", ID: "x-sqli-1", Class: "sqli", Vulnerable: true, Kind: kindInterfile,
			Regions: []region{{File: "warden/go/h.go", Start: 1, End: 9}, {File: "warden/go/s.go", Start: 1, End: 9}}},
	}
}

func TestScore(t *testing.T) {
	const a, owasp = "warden/go/a.go", "owasp-java/BenchmarkTest00001.java"
	for _, tc := range []struct {
		name       string
		findings   []sarif.Finding
		goTotal    tally
		javaTotal  tally
		interfile  tally
		duplicates int // of warden/go
		wrongCWE   int
		outside    int
	}{
		{"nothing found", nil, tally{FN: 1, TN: 1}, tally{FN: 1}, tally{FN: 1}, 0, 0, 0},
		{"a hit on the first line of the region", []sarif.Finding{at(a, 10, "CWE-89")},
			tally{TP: 1, TN: 1}, tally{FN: 1}, tally{FN: 1}, 0, 0, 0},
		{"a hit on the last line of the region", []sarif.Finding{at(a, 20, "CWE-89")},
			tally{TP: 1, TN: 1}, tally{FN: 1}, tally{FN: 1}, 0, 0, 0},
		{"the safe twin flagged", []sarif.Finding{at(a, 25, "CWE-89")},
			tally{FN: 1, FP: 1}, tally{FN: 1}, tally{FN: 1}, 0, 0, 0},
		{"the wrong CWE is neither a detection nor a false alarm",
			[]sarif.Finding{at(a, 12, "CWE-79"), at(a, 25, "CWE-798"), at(a, 25), at(owasp, 3, "CWE-1004")},
			tally{FN: 1, TN: 1}, tally{FN: 1}, tally{FN: 1}, 0, 3, 0},
		{"CWE-8 and CWE-890 are not CWE-89", []sarif.Finding{at(a, 12, "CWE-8", "CWE-890", "89x")},
			tally{FN: 1, TN: 1}, tally{FN: 1}, tally{FN: 1}, 0, 1, 0},
		{"one of several CWEs is enough", []sarif.Finding{at(a, 12, "CWE-20", "CWE-564")},
			tally{TP: 1, TN: 1}, tally{FN: 1}, tally{FN: 1}, 0, 0, 0},
		{"duplicates count once", []sarif.Finding{at(a, 12, "CWE-89"), at(a, 12, "CWE-89"), at(a, 15, "CWE-89")},
			tally{TP: 1, TN: 1}, tally{FN: 1}, tally{FN: 1}, 2, 0, 0},
		{"outside every case",
			[]sarif.Finding{at(a, 9, "CWE-89"), at(a, 21, "CWE-89"), at("warden/go/other.go", 12, "CWE-89"), at("", 12, "CWE-89")},
			tally{FN: 1, TN: 1}, tally{FN: 1}, tally{FN: 1}, 0, 0, 4},
		{"a finding without a line is outside a region but inside a whole file",
			[]sarif.Finding{{FilePath: a, CWE: []string{"CWE-89"}}, {FilePath: owasp, CWE: []string{"CWE-328"}}},
			tally{FN: 1, TN: 1}, tally{TP: 1}, tally{FN: 1}, 0, 0, 1},
		{"either end of a flow across files", []sarif.Finding{at("warden/go/s.go", 5, "CWE-89")},
			tally{FN: 1, TN: 1}, tally{FN: 1}, tally{TP: 1}, 0, 0, 0},
		{"both ends are one detection", []sarif.Finding{at("warden/go/s.go", 5, "CWE-89"), at("warden/go/h.go", 5, "CWE-89")},
			tally{FN: 1, TN: 1}, tally{FN: 1}, tally{TP: 1}, 0, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := score(sampleCases(), tc.findings)
			g := b.group("warden/go")
			if g.Total != tc.goTotal || b.group("owasp-java").Total != tc.javaTotal || b.group("warden-interfile/go").Total != tc.interfile {
				t.Errorf("totals: go %+v, java %+v, interfile %+v", g.Total, b.group("owasp-java").Total, b.group("warden-interfile/go").Total)
			}
			if *g.Classes["sqli"] != tc.goTotal {
				t.Errorf("class %+v, want %+v", *g.Classes["sqli"], tc.goTotal)
			}
			if wrong := g.WrongCWE + b.group("owasp-java").WrongCWE; g.Duplicates != tc.duplicates || b.Outside != tc.outside ||
				(tc.wrongCWE != 0) != (wrong != 0) || (tc.wrongCWE != 0 && g.WrongCWE != tc.wrongCWE) {
				t.Errorf("duplicates %d, wrong CWE %d, outside %d", g.Duplicates, g.WrongCWE, b.Outside)
			}
			// Whatever the findings, every case is counted exactly once.
			n := 0
			for _, g := range b.Groups {
				n += g.Total.TP + g.Total.FN + g.Total.FP + g.Total.TN
			}
			if n != len(sampleCases()) {
				t.Errorf("%d cases counted, want %d", n, len(sampleCases()))
			}
		})
	}
	b := score(sampleCases(), []sarif.Finding{at(a, 25, "CWE-89")})
	g := b.group("warden/go")
	if !slices.Equal(g.Missed, []string{"sqli-1"}) || !slices.Equal(g.FalseAlarms, []string{"sqli-2"}) {
		t.Errorf("missed %v, false alarms %v", g.Missed, g.FalseAlarms)
	}
	if !g.Gated || b.group("warden-interfile/go").Gated {
		t.Error("only flows across files are ungated")
	}
}

func TestRates(t *testing.T) {
	m := tally{TP: 9, FN: 1, FP: 2, TN: 6}
	if m.recall() != 0.9 || m.fpr() != 0.25 || m.precision() != 9.0/11 || math.Abs(m.youden()-0.65) > 1e-9 {
		t.Errorf("recall %v, fpr %v, precision %v, youden %v", m.recall(), m.fpr(), m.precision(), m.youden())
	}
	if !math.IsNaN(tally{}.recall()) || !math.IsNaN(tally{TP: 1}.youden()) {
		t.Error("a rate over no cases must be undefined, not 0")
	}
	g := groupScore{Classes: map[string]*tally{"a": {TP: 100, TN: 100}, "b": {FN: 1, TN: 1}, "c": {TP: 1}}}
	if g.macroYouden() != 0.5 {
		t.Errorf("mean of classes %v, want 0.5: a small class counts as much as a large one", g.macroYouden())
	}
}

func TestThresholds(t *testing.T) {
	board := func(total tally, class tally) *scoreboard {
		return &scoreboard{Groups: []*groupScore{
			{Name: "owasp-java", Gated: true, Total: total, Classes: map[string]*tally{"sqli": &class, "xss": {TP: 1, TN: 1}}},
			{Name: "warden-interfile/go", Total: tally{FN: 2, FP: 2}},
		}}
	}
	base := board(tally{TP: 90, FN: 10, FP: 20, TN: 80}, tally{TP: 18, FN: 2, FP: 4, TN: 16})
	th := thresholds{"owasp-python": {bounds: bounds{MinRecall: 50, MaxFPR: 10}}}
	th.update(base)
	want := thresholds{
		"owasp-python": {bounds: bounds{MinRecall: 50, MaxFPR: 10}}, // not measured: kept
		"owasp-java": {bounds: bounds{MinRecall: 87, MaxFPR: 23}, // interfile has none
			Classes: map[string]bounds{"sqli": {MinRecall: 85, MaxFPR: 25}}}, // xss is too small
	}
	if !reflect.DeepEqual(th, want) {
		t.Fatalf("thresholds %+v, want %+v", th, want)
	}
	java := []string{"owasp-java"}
	if f := th.check(base, java); len(f) != 0 {
		t.Errorf("the measured board misses its own thresholds: %v", f)
	}
	for name, tc := range map[string]struct {
		b    *scoreboard
		want int
	}{
		"at the limit":                   {board(tally{TP: 87, FN: 13, FP: 23, TN: 77}, tally{TP: 17, FN: 3, FP: 5, TN: 15}), 0},
		"recall below":                   {board(tally{TP: 86, FN: 14, FP: 20, TN: 80}, tally{TP: 18, FN: 2, FP: 4, TN: 16}), 1},
		"false positives above":          {board(tally{TP: 90, FN: 10, FP: 24, TN: 76}, tally{TP: 18, FN: 2, FP: 4, TN: 16}), 1},
		"a class alone":                  {board(tally{TP: 90, FN: 10, FP: 20, TN: 80}, tally{TP: 10, FN: 10, FP: 10, TN: 10}), 2},
		"no vulnerable cases":            {board(tally{FP: 0, TN: 80}, tally{TP: 18, FN: 2, FP: 4, TN: 16}), 1},
		"nothing found passes no recall": {board(tally{FN: 100, TN: 100}, tally{FN: 20, TN: 20}), 2},
	} {
		if f := th.check(tc.b, java); len(f) != tc.want {
			t.Errorf("%s: %d failures %v, want %d", name, len(f), f, tc.want)
		}
	}
	if f := th.check(&scoreboard{}, java); len(f) != 1 {
		t.Errorf("a corpus without its cases: %v", f)
	}
	gone := board(tally{TP: 90, FN: 10, FP: 20, TN: 80}, tally{})
	delete(gone.Groups[0].Classes, "sqli")
	if f := th.check(gone, java); len(f) != 1 {
		t.Errorf("a class without its cases: %v", f)
	}
	if f := (thresholds{}).check(base, java); len(f) != 1 {
		t.Errorf("a gated group without a threshold: %v", f)
	}
}

// With up to 25 vulnerable cases, which every language of Warden's own corpus
// has, losing a single one fails however the bound rounds.
func TestOneLostCaseFails(t *testing.T) {
	board := func(tp, n int) *scoreboard {
		return &scoreboard{Groups: []*groupScore{{Name: "warden/go", Gated: true, Total: tally{TP: tp, FN: n - tp, TN: 5}}}}
	}
	for n := 1; n <= 25; n++ {
		for tp := 1; tp <= n; tp++ {
			th := thresholds{}
			th.update(board(tp, n))
			if len(th.check(board(tp-1, n), []string{"warden"})) == 0 {
				t.Errorf("%d of %d: losing a case passes %+v", tp, n, th)
			}
		}
	}
}

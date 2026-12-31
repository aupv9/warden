package flaw

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aupv9/warden/backend/internal/domain/fingerprint"
	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

// at builds an Opengrep finding of rule in f.py at "line:col-endLine:endCol".
func at(rule, cwe, place string) sarif.Finding {
	var p sarif.Place
	if _, err := fmt.Sscanf(place, "%d:%d-%d:%d", &p.Line, &p.Col, &p.EndLine, &p.EndCol); err != nil {
		panic(err)
	}
	return sarif.Finding{Tool: "opengrep", RuleID: rule, FilePath: "f.py", Severity: severity.Medium, CWE: strings.Fields(cwe),
		StartLine: &p.Line, EndLine: &p.EndLine, Place: &p, ContentKey: place}
}

func assign(fs []sarif.Finding) []Member {
	return fingerprint.Assign(fs, sarif.Finding.Key, sarif.Finding.Line)
}

// show renders groups as "a+b c", rules sorted within and between groups.
func show(groups [][]Member) string {
	var out []string
	for _, g := range groups {
		var rules []string
		for _, m := range g {
			rules = append(rules, m.Finding.RuleID)
		}
		slices.Sort(rules)
		out = append(out, strings.Join(rules, "+"))
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func TestGroup(t *testing.T) {
	with := func(f sarif.Finding, change func(*sarif.Finding)) sarif.Finding { change(&f); return f }
	const call = "10:5-10:60"
	for _, c := range []struct {
		name string
		in   []sarif.Finding
		want string
	}{
		{"three rules on one call", []sarif.Finding{at("wdn.cmd", "CWE-78", "10:20-10:30"), at("flask", "CWE-77", call), at("audit", "CWE-88", call)}, "audit+flask+wdn.cmd"},
		{"two arguments of a call a third rule matched", []sarif.Finding{at("arg", "CWE-78", "10:20-10:30"), at("shell", "CWE-78", "10:40-10:44"), at("call", "CWE-78", call)}, "arg+call+shell"},
		{"two arguments and nothing that ties them", []sarif.Finding{at("arg", "CWE-78", "10:20-10:30"), at("shell", "CWE-78", "10:40-10:44")}, "arg shell"},
		{"two weaknesses at one place", []sarif.Finding{at("a", "CWE-79", call), at("b", "CWE-89", call)}, "a b"},
		{"one line, two places", []sarif.Finding{at("a", "CWE-79", "10:1-10:10"), at("b", "CWE-79", "10:10-10:20")}, "a b"},
		{"minified: one line, far apart", []sarif.Finding{at("a", "CWE-79", "1:100-1:200"), at("b", "CWE-79", "1:9000-1:9100")}, "a b"},
		{"no CWE", []sarif.Finding{at("a", "", call), at("b", "", call)}, "a b"},
		{"a CWE of no family, twice", []sarif.Finding{at("a", "CWE-732", call), at("b", "CWE-732", call)}, "a b"},
		{"a rule about two weaknesses", []sarif.Finding{at("a", "CWE-78 CWE-94", call), at("b", "CWE-78", call)}, "a b"},
		{"a rule with a CWE of no family", []sarif.Finding{at("a", "CWE-78 CWE-20", call), at("b", "CWE-78", call)}, "a b"},
		{"two CWEs of one family", []sarif.Finding{at("a", "CWE-94 CWE-917", call), at("b", "CWE-95", call)}, "a+b"},
		{"org rule", []sarif.Finding{at("org.a", "CWE-78", call), at("b", "CWE-78", call)}, "b org.a"},
		{"other tool", []sarif.Finding{with(at("a", "CWE-78", call), func(f *sarif.Finding) { f.Tool = "checkov" }), at("b", "CWE-78", call)}, "a b"},
		{"import", []sarif.Finding{with(at("a", "CWE-78", call), func(f *sarif.Finding) { f.Tool = sarif.ToolExternal }), at("b", "CWE-78", call)}, "a b"},
		{"place not exact", []sarif.Finding{with(at("a", "CWE-78", call), func(f *sarif.Finding) { f.Place = nil }), at("b", "CWE-78", call)}, "a b"},
		{"two files", []sarif.Finding{with(at("a", "CWE-78", call), func(f *sarif.Finding) { f.FilePath = "g.py" }), at("b", "CWE-78", call)}, "a b"},
		// What must not hide: one rule that found two flaws.
		{"a wide match around two of one rule", []sarif.Finding{at("sql", "CWE-89", "11:1-11:9"), at("sql", "CWE-89", "12:1-12:9"), at("wide", "CWE-89", "10:1-13:2")}, "sql sql wide"},
		{"a wide match around two statements", []sarif.Finding{at("a", "CWE-89", "11:1-11:9"), at("b", "CWE-89", "12:1-12:9"), at("wide", "CWE-89", "10:1-13:2")}, "a b wide"},
		{"nested calls", []sarif.Finding{at("arg", "CWE-89", "10:8-10:20"), at("inner", "CWE-89", "10:45-10:50"),
			at("call", "CWE-89", "10:40-10:60"), at("call", "CWE-89", "10:1-10:70")}, "arg+call call+inner"},
		{"a function and a line in it", []sarif.Finding{at("a", "CWE-89", "30:1-30:9"), at("wide", "CWE-89", "10:1-90:2")}, "a wide"},
		{"two rules on one function", []sarif.Finding{at("a", "CWE-89", "10:1-90:2"), at("b", "CWE-89", "10:1-90:2")}, "a+b"},
		{"below a function that isn't merged", []sarif.Finding{at("a", "CWE-89", "30:1-30:9"), at("b", "CWE-89", "30:2-30:8"), at("wide", "CWE-89", "10:1-90:2")}, "a+b wide"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ms := assign(c.in)
			want := Group(ms)
			if got := show(want); got != c.want {
				t.Fatalf("%s, want %s", got, c.want)
			}
			for range 10 {
				rand.Shuffle(len(ms), func(i, j int) { ms[i], ms[j] = ms[j], ms[i] })
				got := Group(ms)
				if show(got) != c.want {
					t.Fatalf("another order: %s", show(got))
				}
				lead := func(gs [][]Member) (out []string) {
					for _, g := range gs {
						out = append(out, g[0].Fingerprint)
					}
					slices.Sort(out)
					return
				}
				if !slices.Equal(lead(got), lead(want)) {
					t.Fatal("another order, another leading rule")
				}
			}
		})
	}
}

// flow is a finding of Joern's at place.
func flow(rule, cwe, place string) sarif.Finding {
	f := at(sarif.FlowRulePrefix+"python."+rule, cwe, place)
	f.Tool = sarif.ToolJoern
	f.DataFlow = []sarif.FlowStep{{Kind: "source", FilePath: "web.py", Line: 1}, {Kind: "sink", FilePath: "f.py", Line: f.Place.Line}}
	return f
}

// Joern's findings join Opengrep's one to one, and never change which of
// Opengrep's are one.
func TestGroupPairsTheTwoTools(t *testing.T) {
	const call, lines = "10:5-10:60", "10:1-10:2147483647" // a whole line: Joern doesn't know the columns
	for _, c := range []struct {
		name string
		in   []sarif.Finding
		want string
	}{
		{"one call", []sarif.Finding{at("og", "CWE-78", call), flow("cmd", "CWE-78", call)}, "og+J.cmd"},
		{"a call and its argument", []sarif.Finding{at("og", "CWE-78", "10:20-10:30"), flow("cmd", "CWE-77", call)}, "og+J.cmd"},
		{"a statement around the call", []sarif.Finding{at("og", "CWE-78", "9:1-11:2"), flow("cmd", "CWE-78", call)}, "og+J.cmd"},
		{"two of Opengrep's rules at once", []sarif.Finding{at("a", "CWE-78", call), at("b", "CWE-78", call), flow("cmd", "CWE-78", call)}, "a+b+J.cmd"},
		{"no columns", []sarif.Finding{at("og", "CWE-78", call), flow("cmd", "CWE-78", lines)}, "og+J.cmd"},
		{"no columns, two calls on the line", []sarif.Finding{at("og", "CWE-78", "10:1-10:9"), at("og", "CWE-78", "10:12-10:20"), flow("cmd", "CWE-78", lines)}, "og og J.cmd"},
		{"another weakness", []sarif.Finding{at("og", "CWE-89", call), flow("cmd", "CWE-78", call)}, "og J.cmd"},
		{"another line", []sarif.Finding{at("og", "CWE-78", "11:5-11:60"), flow("cmd", "CWE-78", call)}, "og J.cmd"},
		{"next to it", []sarif.Finding{at("og", "CWE-78", "10:60-10:70"), flow("cmd", "CWE-78", call)}, "og J.cmd"},
		{"a function around the call", []sarif.Finding{at("og", "CWE-78", "1:1-90:2"), flow("cmd", "CWE-78", call)}, "og J.cmd"},
		{"an org rule", []sarif.Finding{at("org.a", "CWE-78", call), flow("cmd", "CWE-78", call)}, "J.cmd org.a"},
		// Joern's match holds two of Opengrep's: it could be either's.
		{"a call around two others", []sarif.Finding{at("a", "CWE-78", "10:10-10:20"), at("a", "CWE-78", "10:30-10:40"), flow("cmd", "CWE-78", call)}, "J.cmd a a"},
		{"nested calls, both found by both", []sarif.Finding{at("a", "CWE-78", call), at("a", "CWE-78", "10:20-10:30"),
			flow("cmd", "CWE-78", call), flow("cmd", "CWE-78", "10:20-10:30")}, "J.cmd+a J.cmd+a"},
		{"nested calls, the outer one by Joern", []sarif.Finding{at("a", "CWE-78", call), at("a", "CWE-78", "10:20-10:30"), flow("cmd", "CWE-78", call)}, "J.cmd+a a"},
		{"two of Joern's in one of Opengrep's", []sarif.Finding{at("a", "CWE-78", call), flow("cmd", "CWE-78", "10:10-10:20"), flow("cmd", "CWE-78", "10:30-10:40")}, "J.cmd J.cmd a"},
	} {
		for range 2 {
			norm := func(s string) string {
				gs := strings.Fields(strings.ReplaceAll(s, sarif.FlowRulePrefix+"python.", "J."))
				for i, g := range gs {
					rs := strings.Split(g, "+")
					slices.Sort(rs)
					gs[i] = strings.Join(rs, "+")
				}
				slices.Sort(gs)
				return strings.Join(gs, " ")
			}
			groups := Group(assign(c.in))
			if got := norm(show(groups)); got != norm(c.want) {
				t.Errorf("%s: %q, want %q", c.name, got, c.want)
			}
			for _, g := range groups {
				if m := Merge(g, ""); len(g) > 1 && (m.Tool != "opengrep" || len(m.DataFlow) != 2) {
					t.Errorf("%s: named by %s, %d steps", c.name, m.RuleID, len(m.DataFlow))
				}
			}
			slices.Reverse(c.in)
		}
	}
	// Opengrep's own flow stays: it is what its rule matched.
	og := at("og", "CWE-78", call)
	og.DataFlow = []sarif.FlowStep{{Kind: "source", FilePath: "f.py", Line: 7}, {Kind: "step", FilePath: "f.py", Line: 8}, {Kind: "sink", FilePath: "f.py", Line: 10}}
	worse := flow("cmd", "CWE-78", call)
	worse.Severity = severity.High
	if m := Merge(Group(assign([]sarif.Finding{worse, og}))[0], ""); m.RuleID != "og" || len(m.DataFlow) != 3 || m.Severity != severity.High {
		t.Errorf("%+v", m)
	}
}

func TestMerge(t *testing.T) {
	own := at("wdn.python.command-injection", "CWE-78", "10:20-10:30")
	own.Confidence, own.Title = "medium", "Our text"
	up := at("python.audit", "CWE-88", "10:5-10:60")
	up.Severity, up.Confidence, up.DataFlow = severity.High, "low", []sarif.FlowStep{{Kind: "source"}, {Kind: "sink"}}
	low := at("a.low", "CWE-78", "10:5-10:60")
	low.Severity, low.Confidence = severity.Low, "high"
	g := Group(assign([]sarif.Finding{low, up, own}))
	if len(g) != 1 {
		t.Fatal(show(g))
	}
	f := Merge(g[0], "")
	if f.RuleID != own.RuleID || f.Title != "Our text" || f.Severity != severity.High || f.Confidence != "high" || len(f.DataFlow) != 2 ||
		!slices.Equal(f.CWE, []string{"CWE-78", "CWE-88"}) || !slices.Equal(f.AlsoRules, []string{"a.low", "python.audit"}) {
		t.Fatalf("%+v", f)
	}
	if f := Merge(g[0], "a.low"); f.RuleID != "a.low" || f.Severity != severity.High || !slices.Equal(f.AlsoRules, []string{"python.audit", "wdn.python.command-injection"}) {
		t.Fatalf("%+v", f)
	}
	if len(own.CWE) != 1 || len(up.CWE) != 1 {
		t.Fatal("a member was changed")
	}
	if f := Merge(g[0][:1], "gone"); f.RuleID != own.RuleID || f.AlsoRules != nil {
		t.Fatalf("%+v", f)
	}
}

// Files made to be slow: 50,000 findings on top of each other.
func TestGroupIsBounded(t *testing.T) {
	var fs []sarif.Finding
	for i := range sarif.MaxResultsPerTool {
		f := at("r"+strconv.Itoa(i%700), "CWE-79", fmt.Sprintf("1:%d-1:%d", 1+i%1000, 2_000_000-i))
		f.FilePath = strconv.Itoa(i / maxPerFile)
		fs = append(fs, f)
	}
	ms := assign(fs)
	start := time.Now()
	n := 0
	for _, g := range Group(ms) {
		n += len(g)
		if len(g) > maxMembers {
			t.Fatal(len(g))
		}
	}
	if n != len(ms) {
		t.Fatal(n, len(ms))
	}
	if d := time.Since(start); d > 30*time.Second {
		t.Error(d)
	}
}

// Whatever is found, no finding is lost or counted twice, a group is one tool,
// file and weakness, one rule is never merged with itself, and the order of
// the findings doesn't matter.
func FuzzGroup(f *testing.F) {
	f.Add([]byte{1, 0, 1, 1, 1, 9, 2, 0, 1, 2, 1, 5, 3, 1, 1, 1, 1, 9}, uint64(1))
	f.Add([]byte{0, 0, 1, 1, 3, 9, 0, 0, 1, 2, 1, 5, 1, 0, 1, 1, 1, 9, 6, 0, 1, 1, 1, 9}, uint64(7))
	f.Add([]byte{1, 0, 1, 1, 0, 60, 130, 0, 1, 1, 0, 60, 2, 0, 1, 20, 0, 9, 131, 0, 1, 20, 0, 9}, uint64(3))
	f.Add([]byte{1, 0, 1, 1, 0, 9, 2, 0, 1, 12, 0, 9, 131, 0, 1, 1, 0, 90}, uint64(5))
	cwes := []string{"CWE-78", "CWE-77", "CWE-79", "CWE-89 CWE-79", "CWE-732", ""}
	f.Fuzz(func(t *testing.T, b []byte, seed uint64) {
		var fs []sarif.Finding
		for ; len(b) >= 6 && len(fs) < 200; b = b[6:] {
			rule := "r" + strconv.Itoa(int(b[0]%8))
			if b[0]%8 == 6 {
				rule = "org.x"
			}
			x := at(rule, cwes[int(b[1])%len(cwes)], fmt.Sprintf("%d:%d-%d:%d", b[2], b[3], int(b[2])+int(b[4]%16), int(b[3])+int(b[5])))
			x.FilePath = strconv.Itoa(int(b[1] >> 7))
			if b[0] >= 128 {
				x.Tool, x.RuleID = sarif.ToolJoern, sarif.FlowRulePrefix+"python."+rule
			}
			fs = append(fs, x)
		}
		ms := assign(fs)
		groups := Group(ms)
		seen := map[string]int{}
		for _, g := range groups {
			rules := map[string]bool{}
			for _, m := range g {
				seen[m.Fingerprint]++
				if rules[m.Finding.RuleID] || len(g) > 1 && (family(m.Finding) == "" || family(m.Finding) != family(g[0].Finding) || m.Finding.FilePath != g[0].Finding.FilePath) {
					t.Fatalf("%s: %+v", show(groups), g)
				}
				rules[m.Finding.RuleID] = true
				merged := Merge(g, "")
				if severity.Rank(merged.Severity) > severity.Rank(m.Finding.Severity) || m.Finding.RuleID != merged.RuleID && !slices.Contains(merged.AlsoRules, m.Finding.RuleID) {
					t.Fatalf("%+v hides %+v", merged, m)
				}
			}
		}
		if len(seen) != len(ms) {
			t.Fatal("lost a finding")
		}
		for fp, n := range seen {
			if n != 1 {
				t.Fatal(fp, n)
			}
		}
		fps := func(gs [][]Member) (out []string) {
			for _, g := range gs {
				s := ""
				for _, m := range g {
					s += m.Fingerprint
				}
				out = append(out, s)
			}
			slices.Sort(out)
			return
		}
		want := fps(groups)
		// Neither tool changes which of the other's findings are one issue.
		for _, tool := range []string{"opengrep", sarif.ToolJoern} {
			of := func(ms []Member) []Member {
				return slices.DeleteFunc(slices.Clone(ms), func(m Member) bool { return m.Finding.Tool != tool })
			}
			var both [][]Member
			for _, g := range groups {
				if g = of(g); len(g) > 0 {
					both = append(both, g)
				}
			}
			if !slices.Equal(fps(both), fps(Group(of(ms)))) {
				t.Fatalf("%s's groups: %s with the other tool, %s alone", tool, show(both), show(Group(of(ms))))
			}
		}
		r := rand.New(rand.NewPCG(seed, 0))
		r.Shuffle(len(ms), func(i, j int) { ms[i], ms[j] = ms[j], ms[i] })
		if !slices.Equal(fps(Group(ms)), want) {
			t.Fatal("the order of the findings changed the groups")
		}
	})
}

package sarif_test

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/aupv9/warden/backend/internal/domain/coverage"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
	st "github.com/aupv9/warden/backend/internal/scan/scantest"
)

func inTree(paths ...string) func(string) bool {
	return func(p string) bool { return slices.Contains(paths, p) }
}

// What Opengrep 1.30.2 really wrote for a tree of files it can't cope with,
// some with names made to confuse whoever reads the messages.
func TestParseRealNotifications(t *testing.T) {
	doc, err := sarif.Load("testdata/opengrep-notifications.sarif")
	if err != nil {
		t.Fatal(err)
	}
	tree := inTree("proj/slow.py", "proj/a on b.py", "proj/x:3:\n q.py", "proj/a:1:\n `x.java", "proj/ünï on /src/proj/bad.java",
		"proj/many.py", "proj/bad.json", "proj/bad.yaml", "proj/c.yaml", "proj/deep.java", "proj/m.go")
	got := sarif.ParseNotifications(doc, tree)
	if len(got.Unlocated) != 0 || got.RuleErrors != 1 { // the rule for go, yaml and generic
		t.Fatalf("%+v", got)
	}
	want := map[string]bool{}
	for reason, ps := range map[coverage.Reason][]string{
		coverage.Timeout: {"proj/slow.py"},
		coverage.ParseError: {"proj/a:1:\n `x.java", "proj/bad.json", "proj/bad.yaml", "proj/c.yaml",
			"proj/ünï on /src/proj/bad.java"},
		coverage.ToolError: {"proj/many.py", "proj/slow.py", "proj/a on b.py", "proj/x:3:\n q.py"}, // too many matches, out of memory
	} {
		for _, p := range ps {
			want[string(reason)+" "+p] = true
		}
	}
	have := map[string]bool{}
	for _, f := range got.Files {
		have[string(f.Reason)+" "+f.Path] = true
		switch wantRule := map[string]string{"proj/many.py": "x.os-system"}[f.Path]; {
		case f.Reason == coverage.ParseError && f.Rules != nil,
			f.Reason != coverage.ParseError && !slices.Equal(f.Rules, []string{cmp.Or(wantRule, "x.slow")}):
			t.Errorf("%+v", f)
		}
		if f.Partial != slices.Contains([]string{"proj/a:1:\n `x.java", "proj/bad.json", "proj/ünï on /src/proj/bad.java"}, f.Path) {
			t.Errorf("%+v", f)
		}
	}
	if len(have) != len(got.Files) || !maps.Equal(have, want) {
		t.Fatalf("got  %+v\nwant %+v", have, want)
	}

	// Every rule that loaded is listed, found something or not; the broken one isn't.
	loaded := sarif.LoadedRules(doc, "opengrep")
	if len(loaded) != 6 || !loaded["x.slow"] || !loaded["mixed.aftermixed"] || loaded["mixed.mixed"] {
		t.Fatalf("%v", loaded)
	}
}

func note(kind, level, text string) st.M {
	return st.M{"descriptor": st.M{"id": kind}, "level": level, "message": st.M{"text": text}}
}

func notesDoc(ns ...any) st.M {
	return st.RoundTrip(st.M{"runs": []any{st.M{"results": []any{}, "invocations": []any{st.M{"toolExecutionNotifications": ns}}}}})
}

func TestNotificationsAreHostile(t *testing.T) {
	tree := inTree("a.py", "b.py", "dir/c.java")
	for name, c := range map[string]struct {
		n         any
		files     string // reason:path
		unlocated int
		ruleErrs  int
	}{
		"file not in the upload":  {n: note("Timeout", "warning", "Timeout when running r on /src/../../etc/passwd:\n x"), unlocated: 1},
		"outside /src":            {n: note("Timeout", "warning", "Timeout when running r on /etc/a.py:\n x"), unlocated: 1},
		"no path at all":          {n: note("Fatal error", "error", "a.py"), unlocated: 1},
		"path only in the quote":  {n: note("Syntax error", "warning", "Syntax error at line /src/gone.py:3:\n `at line /src/a.py:1:\n`"), unlocated: 1},
		"line number not digits":  {n: note("Syntax error", "warning", "Syntax error at line /src/a.py:x:\n"), unlocated: 1},
		"kind and text disagree":  {n: note("Timeout", "warning", "Syntax error at line /src/a.py:1:\n"), unlocated: 1},
		"unknown kind":            {n: note("Brand new error", "warning", "Brand new error when running r on /src/a.py:\n"), files: "tool_error:a.py"},
		"notes aren't errors":     {n: note("SemgrepMatchFound", "note", "SemgrepMatchFound when running r on /src/a.py:\n")},
		"rule error":              {n: note("Pattern parse error", "error", "Pattern parse error in rule x:\n /src/a.py:1:\n"), ruleErrs: 1},
		"wrong types":             {n: st.M{"descriptor": 3, "level": []any{}, "message": "x"}, unlocated: 1},
		"not an object":           {n: "Timeout", unlocated: 1},
		"no newline after a path": {n: note("Timeout", "warning", "Timeout when running r on /src/a.py:"), unlocated: 1},
	} {
		got := sarif.ParseNotifications(notesDoc(c.n), tree)
		files := ""
		for _, f := range got.Files {
			files += string(f.Reason) + ":" + f.Path
		}
		n := 0
		for _, u := range got.Unlocated {
			n += u
		}
		if files != c.files || n != c.unlocated || got.RuleErrors != c.ruleErrs {
			t.Errorf("%s: %+v", name, got)
		}
	}

	// One file however many rules timed out on it; one rule however often reported.
	got := sarif.ParseNotifications(notesDoc(
		note("Timeout", "warning", "Timeout when running r1 on /src/a.py:\n "), note("Timeout", "warning", "Timeout when running r2 on /src/a.py:\n "),
		note("Other syntax error", "warning", "Other syntax error at line /src/a.py:1:\n "),
		note("Rule parse error", "error", "Rule parse error in rule x:\n 1"), note("Rule parse error", "error", "Rule parse error in rule x:\n 2"),
	), tree)
	if fmt.Sprint(got.Files) != "[{a.py timeout [r1 r2] false} {a.py parse_error [] false}]" || got.RuleErrors != 1 {
		t.Fatalf("%+v", got)
	}
	// Parsing itself ran out of time (a real message): the whole file is lost.
	got = sarif.ParseNotifications(notesDoc(
		note("Syntax error", "warning", "Syntax error at line /src/b.py:1:\n `x` was unexpected"),
		note("Other syntax error", "warning", "Other syntax error at line /src/a.py:1:\n Memprof_limits.Limit_reached: token set")), tree)
	if fmt.Sprint(got.Files) != "[{b.py parse_error [] true} {a.py timeout [] false}]" {
		t.Fatalf("%+v", got)
	}
	// Endless candidates for where the name ends are given up on.
	if got := sarif.ParseNotifications(notesDoc(note("Timeout", "warning", "Timeout when running r on /src/x"+strings.Repeat(":\n", 8000))), tree); got.Unlocated[coverage.Timeout] != 1 {
		t.Fatalf("%+v", got)
	}
}

func FuzzParseNotifications(f *testing.F) {
	f.Add("Timeout", "Timeout when running r on /src/a.py:\n ")
	f.Add("Timeout", "Timeout when running r on /src/a:1:\n b.py:\n x")
	f.Add("Syntax error", "Syntax error at line /src/a:1:\n b.py:22:\n `password=hunter2` was unexpected")
	f.Add("Too many matches", "Too many matches when running r on /src/dir/x on y.go:\n ")
	f.Add("Rule parse error", "Rule parse error in rule r:\n x")
	tree := []string{"a.py", "a", "a:1:\n b.py", "dir/x on y.go"}
	f.Fuzz(func(t *testing.T, kind, text string) {
		doc := st.M{"runs": []any{st.M{"invocations": []any{st.M{"toolExecutionNotifications": []any{note(kind, "warning", text)}}},
			"tool": st.M{"driver": st.M{"rules": []any{st.M{"id": text}}}}}}}
		b, err := json.Marshal(doc)
		if err != nil {
			t.Skip()
		}
		v, _ := sarif.Decode(strings.NewReader(string(b)))
		got := sarif.ParseNotifications(v.(map[string]any), inTree(tree...))
		// Exactly one thing is reported, and nothing of the message but the name
		// of a file that is in the upload.
		n := got.RuleErrors + len(got.Files)
		for _, u := range got.Unlocated {
			n += u
		}
		if n != 1 {
			t.Fatalf("%d reports: %+v", n, got)
		}
		for _, f := range got.Files {
			if !slices.Contains(tree, f.Path) || !strings.Contains(text, "src/"+f.Path) || !slices.Contains(coverage.Reasons, f.Reason) {
				t.Fatalf("%+v from %q", f, text)
			}
		}
		for id := range sarif.LoadedRules(v.(map[string]any), "opengrep") {
			if id == "" || runes(id) > 256 {
				t.Fatalf("rule id %q", id)
			}
		}
	})
}

// One broken function among good ones, as the scanner image reports it: the
// file is partly parsed (its other functions had findings). A rule that failed
// to load is no file, though Opengrep's stderr counts it as one.
func TestPartlyParsedFilesAreCounted(t *testing.T) {
	got := sarif.ParseNotifications(notesDoc(
		note("Syntax error", "warning", "Syntax error at line /src/One.java:3:\n `]` was unexpected"),
		note("Syntax error", "warning", "Syntax error at line /src/one.py:5:\n `foo(2) ))` was unexpected"),
		note("Rule parse error", "error", "Rule parse error in rule data.rules.badpat:\n Invalid pattern for Python: Stdlib.Parsing.Parse_error\n")),
		func(p string) bool { return p == "One.java" || p == "one.py" })
	if fmt.Sprint(got.Files) != "[{One.java parse_error [] true} {one.py parse_error [] true}]" || got.RuleErrors != 1 || len(got.Unlocated) != 0 {
		t.Fatalf("%+v", got)
	}
}

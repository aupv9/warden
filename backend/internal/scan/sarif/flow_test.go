package sarif_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
	st "github.com/aupv9/warden/backend/internal/scan/scantest"
)

const pyRule, javaRule = "wdn.flow.python.command-injection", "wdn.flow.java.sql-injection"

// flowFiles is the upload the joern tests scan: a real top-level src/, names
// that mean something in a URI, and a link out of it (ln.py).
var flowFiles = map[string]string{
	"src/web.py": "a = request.args['q']\nrun(a)\n", "src/run.py": "import os\ndef run(a):\n    os.system(a)\n", "web.py": "other = 1\n",
	"src/a%2fb.py": "x = 1\n", "src/A.java": "class A {}\n", "src/K.kt": "", "src/notes.txt": "n\n",
}

var flowPresent = map[string]int{"python": 4, "java": 1, "kotlin": 1}

func flowTree(tb testing.TB) string {
	tb.Helper()
	root := tb.TempDir()
	for name, body := range flowFiles {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			tb.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			tb.Fatal(err)
		}
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(root, "ln.py")); err != nil {
		tb.Fatal(err)
	}
	return root
}

func inFlowTree(rel string) bool { _, ok := flowFiles[rel]; return ok }

func at4(uri string, line, col, endLine, endCol int) st.M {
	return st.M{"physicalLocation": st.M{"artifactLocation": st.M{"uri": uri},
		"region": st.M{"startLine": line, "startColumn": col, "endLine": endLine, "endColumn": endCol}}}
}

func flowStepAt(uri string, line int) st.M {
	return st.M{"location": st.M{"physicalLocation": st.M{"artifactLocation": st.M{"uri": uri},
		"region": st.M{"startLine": line, "snippet": st.M{"text": "LEAK"}}}, "message": st.M{"text": "LEAK"}}}
}

// joernDoc is a sound report: one flow from src/web.py to src/run.py. Everything
// of the result that may hold code says LEAK.
func joernDoc() st.M {
	lang := func(n string, files int) st.M {
		return st.M{"name": n, "files": files, "analyzed": files, "complete": true}
	}
	loc := at4("src/run.py", 3, 5, 3, 17)
	loc["physicalLocation"].(st.M)["region"].(st.M)["snippet"] = st.M{"text": "LEAK"}
	rule := func(id string) st.M {
		return st.M{"id": id, "shortDescription": st.M{"text": "Data reaches a command"}, "fullDescription": st.M{"text": "Why it matters"},
			"help": st.M{"text": "Do this"}, "defaultConfiguration": st.M{"level": "warning"},
			"properties": st.M{"tags": []any{"CWE-78", "HIGH CONFIDENCE"}, "security-severity": "8.8"}}
	}
	return st.M{"version": "2.1.0", "runs": []any{st.M{
		"tool": st.M{"driver": st.M{"name": "warden-flow", "rules": []any{rule(pyRule), rule(javaRule)}}},
		"results": []any{st.M{"ruleId": pyRule, "level": "error", "message": st.M{"text": "LEAK"}, "locations": []any{loc}, "LEAK": "LEAK",
			"codeFlows": []any{st.M{"threadFlows": []any{st.M{"locations": []any{flowStepAt("src/web.py", 1), flowStepAt("src/web.py", 2), flowStepAt("src/run.py", 3)}}}}}}},
		"properties": st.M{"warden": st.M{"languages": []any{lang("java", 1), lang("kotlin", 1), lang("python", 4)}}},
	}}}
}

func result0(doc st.M) st.M {
	return doc["runs"].([]any)[0].(st.M)["results"].([]any)[0].(st.M)
}

func saidOf(doc st.M) st.M {
	return doc["runs"].([]any)[0].(st.M)["properties"].(st.M)["warden"].(st.M)
}

func parseJoern(doc st.M, root string) ([]sarif.Finding, error) {
	return sarif.Parse(st.RoundTrip(doc), "joern", sarif.Options{RootDir: "src", SourceRoot: root})
}

func TestJoernFinding(t *testing.T) {
	root := flowTree(t)
	doc := st.RoundTrip(joernDoc())
	for range 2 { // reading it twice gives the same
		fs, err := sarif.Parse(doc, "joern", sarif.Options{RootDir: "src", SourceRoot: root})
		if err != nil || len(fs) != 1 {
			t.Fatal(fs, err)
		}
		f := fs[0]
		// src/ is the upload's own directory here, not the mount's.
		if f.FilePath != "run.py" || f.RuleID != pyRule || f.Severity != severity.High || f.Confidence != "high" || !slices.Equal(f.CWE, []string{"CWE-78"}) ||
			*f.StartLine != 3 || *f.Place != (sarif.Place{Line: 3, Col: 5, EndLine: 3, EndCol: 17}) || f.Title != "Data reaches a command" ||
			f.Description != "Why it matters" || f.Remediation != "Do this" || !strings.Contains(f.Snippet, "os.system(a)") {
			t.Fatalf("%+v %+v", f, f.Place)
		}
		if got := render(f.DataFlow); got != "source web.py:1, step web.py:2, sink run.py:3" {
			t.Fatal(got)
		}
		if b, _ := json.Marshal(f); strings.Contains(string(b), "LEAK") {
			t.Fatalf("text of the report's: %s", b)
		}
	}
	// Without the upload's root directory (more than one top-level entry), the
	// path keeps its src/: another file is called web.py.
	fs, err := sarif.Parse(doc, "joern", sarif.Options{SourceRoot: root})
	if err != nil || len(fs) != 1 || fs[0].FilePath != "src/run.py" || fs[0].DataFlow[0].FilePath != "src/web.py" {
		t.Fatal(fs, err)
	}
}

func TestJoernPlaces(t *testing.T) {
	root := flowTree(t)
	for name, c := range map[string]struct {
		region st.M
		want   string // Place, or "" for a refused report
	}{
		"no columns":       {st.M{"startLine": 3}, "{3 1 3 2147483647}"},
		"lines only":       {st.M{"startLine": 2, "endLine": 3}, "{2 1 3 2147483647}"},
		"one column":       {st.M{"startLine": 3, "startColumn": 5}, ""},
		"column 0":         {st.M{"startLine": 3, "startColumn": 0, "endColumn": 4}, ""},
		"ends before":      {st.M{"startLine": 3, "endLine": 2}, ""},
		"ends before, col": {st.M{"startLine": 3, "startColumn": 9, "endColumn": 4}, ""},
		"line 0":           {st.M{"startLine": 0}, ""},
		"no line":          {st.M{}, ""},
		"huge":             {st.M{"startLine": 3, "endLine": 1e18}, ""},
		"a string":         {st.M{"startLine": "3"}, ""},
	} {
		doc := joernDoc()
		result0(doc)["locations"].([]any)[0].(st.M)["physicalLocation"].(st.M)["region"] = c.region
		fs, err := parseJoern(doc, root)
		got := ""
		if err == nil {
			got = fmt.Sprint(*fs[0].Place)
		} else if !errors.Is(err, sarif.ErrSARIF) {
			t.Fatal(err)
		}
		if got != c.want {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	// One finding per match, the one with the first flow; with and without columns.
	for _, columns := range []bool{true, false} {
		doc := joernDoc()
		if !columns {
			result0(doc)["locations"] = []any{st.M{"physicalLocation": st.M{"artifactLocation": st.M{"uri": "src/run.py"}, "region": st.M{"startLine": 3}}}}
		}
		run := doc["runs"].([]any)[0].(st.M)
		run["results"] = []any{result0(doc), result0(doc)}
		if fs, err := parseJoern(doc, root); err != nil || len(fs) != 1 {
			t.Errorf("columns %v: %d findings, %v", columns, len(fs), err)
		}
	}
}

// Paths come from a process that read hostile code.
func TestJoernPathsAreFilesOfTheUpload(t *testing.T) {
	root := flowTree(t)
	bad := []string{"", ".", "src", "/src/src/run.py", "/etc/passwd", "../etc/passwd", "src/../src/run.py", "src//run.py", "src/run.py/", `src\run.py`,
		"file:///src/src/run.py", "src/gone.py", "ln.py", "run.py", "src/a/b.py", "src/run%2epy", "src/run.py\x00", strings.Repeat("a/", 3000) + "x.py"}
	for _, uri := range bad {
		doc := joernDoc()
		result0(doc)["locations"] = []any{at4(uri, 3, 5, 3, 17)}
		if fs, err := parseJoern(doc, root); !errors.Is(err, sarif.ErrSARIF) {
			t.Errorf("result in %.40q: %v %v", uri, fs, err)
		}
		// A step there is left out; the source or the sink there means no flow.
		for i, want := range []string{"", "source web.py:1, sink run.py:3", ""} {
			doc := joernDoc()
			steps := result0(doc)["codeFlows"].([]any)[0].(st.M)["threadFlows"].([]any)[0].(st.M)["locations"].([]any)
			steps[i] = flowStepAt(uri, 2)
			fs, err := parseJoern(doc, root)
			if err != nil || render(fs[0].DataFlow) != want {
				t.Errorf("step %d in %.40q: %v %v", i, uri, fs, err)
			}
		}
		// Nor does the coverage believe it.
		doc = joernDoc()
		saidOf(doc)["timeout"] = []any{uri}
		if rep, err := sarif.ParseFlow(st.RoundTrip(doc), inFlowTree, flowPresent); !errors.Is(err, sarif.ErrSARIF) {
			t.Errorf("unread file %.40q: %+v %v", uri, rep, err)
		}
	}
	// A % in a name is part of it.
	doc := joernDoc()
	result0(doc)["locations"] = []any{at4("src/a%2fb.py", 1, 1, 1, 2)}
	if fs, err := parseJoern(doc, root); err != nil || fs[0].FilePath != "a%2fb.py" || !strings.Contains(fs[0].Snippet, "x = 1") {
		t.Errorf("%+v %v", fs, err)
	}
}

func TestJoernRulesAreItsOwn(t *testing.T) {
	root := flowTree(t)
	for _, id := range []any{"wdn.flow.python.unlisted", "wdn.python.command-injection", "org.x", "", nil, 7, pyRule + "\n", "wdn.flow.python.", strings.Repeat("a", 300)} {
		doc := joernDoc()
		result0(doc)["ruleId"] = id
		if fs, err := parseJoern(doc, root); !errors.Is(err, sarif.ErrSARIF) {
			t.Errorf("a result of %v: %v %v", id, fs, err)
		}
		doc = joernDoc()
		driver := doc["runs"].([]any)[0].(st.M)["tool"].(st.M)["driver"].(st.M)
		if id != "wdn.flow.python.unlisted" {
			driver["rules"] = append(driver["rules"].([]any), st.M{"id": id})
			if fs, err := parseJoern(doc, root); !errors.Is(err, sarif.ErrSARIF) {
				t.Errorf("a rule %v: %v %v", id, fs, err)
			}
		}
	}
	// Another tool can't report as Joern: its rule keeps the prefix it came with.
	doc := st.Doc([]any{st.M{"ruleId": "data.rules." + pyRule, "message": st.M{"text": "m"}, "locations": []any{st.Loc("/src/a.py", 1)}}})
	if f := one(t, parse(t, doc, "opengrep", sarif.Options{})); f.RuleID != "data.rules."+pyRule || sarif.RuleTool(f.Tool, f.RuleID) != "opengrep" {
		t.Errorf("%s", f.RuleID)
	}
	for _, c := range [][3]string{{"opengrep", pyRule, "joern"}, {"joern", pyRule, "joern"}, {"joern", "wdn.python.x", "opengrep"},
		{"opengrep", "org.x", "opengrep"}, {"external", pyRule, "external"}, {"gitleaks", pyRule, "gitleaks"}} {
		if got := sarif.RuleTool(c[0], c[1]); got != c[2] {
			t.Errorf("%v: %s", c, got)
		}
	}
}

func TestJoernSaysWhatItRead(t *testing.T) {
	py := func(files, analyzed any, complete any) []any {
		return []any{st.M{"name": "java", "files": 1, "analyzed": 1, "complete": true}, st.M{"name": "kotlin", "files": 1, "analyzed": 1, "complete": true},
			st.M{"name": "python", "files": files, "analyzed": analyzed, "complete": complete}}
	}
	for name, c := range map[string]struct {
		change func(said st.M)
		want   string // unfinished rules, files, uncounted, incomplete; "" for a refused report
	}{
		"all read":                {func(st.M) {}, "[] 0 0 false"},
		"a file twice":            {func(s st.M) { s["parse_error"] = []any{"web.py", "web.py"}; s["languages"] = py(4, 3, true) }, "[" + pyRule + "] 1 0 false"},
		"for two things":          {func(s st.M) { s["parse_error"], s["timeout"] = []any{"web.py"}, []any{"web.py"} }, "[" + pyRule + "] 2 0 false"},
		"another language's file": {func(s st.M) { s["too_large"] = []any{"src/A.java"} }, "[" + javaRule + "] 1 0 false"},
		"an unfinished rule":      {func(s st.M) { s["rules_incomplete"] = []any{javaRule} }, "[" + javaRule + "] 0 0 true"},
		"a language cut short":    {func(s st.M) { s["languages"] = py(4, 4, false) }, "[" + pyRule + "] 0 0 true"},
		"fewer files than there":  {func(s st.M) { s["languages"] = py(3, 3, true) }, "[" + pyRule + "] 0 1 true"},
		"unread without a reason": {func(s st.M) { s["languages"] = py(4, 2, true) }, "[" + pyRule + "] 0 2 true"},
		"a language left out":     {func(s st.M) { s["languages"] = py(4, 4, true)[:2] }, "[" + pyRule + "] 0 4 true"},
		"all left out":            {func(s st.M) { s["languages"] = []any{} }, "[" + javaRule + " " + pyRule + "] 0 6 true"},

		"more files than there": {func(s st.M) { s["languages"] = py(5, 5, true) }, ""},
		"more read than files":  {func(s st.M) { s["languages"] = py(4, 5, true) }, ""},
		"negative":              {func(s st.M) { s["languages"] = py(-1, -1, true) }, ""},
		"files as text":         {func(s st.M) { s["languages"] = py("4", 4, true) }, ""},
		"complete as text":      {func(s st.M) { s["languages"] = py(4, 4, "true") }, ""},
		"complete missing":      {func(s st.M) { delete(s["languages"].([]any)[2].(st.M), "complete") }, ""},
		"an unknown language": {func(s st.M) {
			s["languages"] = append(py(4, 4, true), st.M{"name": "cobol", "files": 0, "analyzed": 0, "complete": true})
		}, ""},
		"a language twice":       {func(s st.M) { s["languages"] = append(py(4, 4, true), py(4, 4, true)[2]) }, ""},
		"no languages":           {func(s st.M) { delete(s, "languages") }, ""},
		"languages as object":    {func(s st.M) { s["languages"] = st.M{} }, ""},
		"list as text":           {func(s st.M) { s["timeout"] = "web.py" }, ""},
		"null list":              {func(s st.M) { s["timeout"] = nil }, ""},
		"list of objects":        {func(s st.M) { s["timeout"] = []any{st.M{"path": "web.py"}} }, ""},
		"not code":               {func(s st.M) { s["timeout"] = []any{"src/notes.txt"} }, ""},
		"unfinished rule's name": {func(s st.M) { s["rules_incomplete"] = []any{"x"} }, ""},
		"unfinished as object":   {func(s st.M) { s["rules_incomplete"] = st.M{pyRule: true} }, ""},
		"a list we don't know":   {func(s st.M) { s["skipped"] = []any{"web.py"} }, ""},
	} {
		doc := joernDoc()
		c.change(saidOf(doc))
		rep, err := sarif.ParseFlow(st.RoundTrip(doc), inFlowTree, flowPresent)
		got := ""
		if err == nil {
			if len(rep.Loaded) != 2 {
				t.Errorf("%s: loaded %v", name, rep.Loaded)
			}
			got = fmt.Sprint(slices.Sorted(maps.Keys(rep.Unfinished)), len(rep.Files), rep.Uncounted, rep.Incomplete)
		} else if !errors.Is(err, sarif.ErrSARIF) {
			t.Fatal(err)
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q (%v)", name, got, c.want, err)
		}
	}
	for name, change := range map[string]func(run st.M){
		"no properties": func(run st.M) { delete(run, "properties") },
		"no rules":      func(run st.M) { run["tool"] = st.M{} },
		"no results":    func(run st.M) { delete(run, "results") },
	} {
		doc := joernDoc()
		change(doc["runs"].([]any)[0].(st.M))
		_, err1 := sarif.ParseFlow(st.RoundTrip(doc), inFlowTree, flowPresent)
		_, err2 := parseJoern(doc, "")
		if !errors.Is(errors.Join(err1, err2), sarif.ErrSARIF) {
			t.Errorf("%s is taken", name)
		}
	}
	for _, runs := range []any{[]any{}, nil, []any{"x"}, []any{joernDoc()["runs"].([]any)[0], joernDoc()["runs"].([]any)[0]}} {
		if _, err := parseJoern(st.M{"runs": runs}, ""); !errors.Is(err, sarif.ErrSARIF) {
			t.Errorf("runs %.20v: %v", runs, err)
		}
	}
}

// Too much of anything is refused, not cut: what is cut off may be an unread file.
func TestJoernReportIsBounded(t *testing.T) {
	many := func(n int, v func(i int) any) []any {
		out := make([]any, n)
		for i := range out {
			out[i] = v(i)
		}
		return out
	}
	for name, change := range map[string]func(run st.M){
		"files": func(run st.M) {
			run["properties"].(st.M)["warden"].(st.M)["timeout"] = many(200_001, func(int) any { return "web.py" })
		},
		"unfinished rules": func(run st.M) {
			run["properties"].(st.M)["warden"].(st.M)["rules_incomplete"] = many(10_001, func(int) any { return pyRule })
		},
		"languages": func(run st.M) {
			run["properties"].(st.M)["warden"].(st.M)["languages"] = many(33, func(i int) any { return st.M{"name": fmt.Sprint("l", i)} })
		},
		"rules": func(run st.M) {
			run["tool"].(st.M)["driver"].(st.M)["rules"] = many(10_001, func(i int) any { return st.M{"id": fmt.Sprintf("wdn.flow.python.r%d", i)} })
		},
	} {
		doc := joernDoc()
		change(doc["runs"].([]any)[0].(st.M))
		if _, err := sarif.ParseFlow(st.RoundTrip(doc), inFlowTree, flowPresent); !errors.Is(err, sarif.ErrSARIF) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// FuzzJoern: whatever the report says, a finding is of a rule it lists and in a
// file of the upload, holds no text of the result's, and its flow stays in the
// upload; and a rule counts as finished only if the report accounts for every
// file of its language and names neither the rule nor one of these files.
func FuzzJoern(f *testing.F) {
	seed := func(change func(doc st.M)) {
		doc := joernDoc()
		change(doc)
		b, _ := json.Marshal(doc)
		f.Add(b)
	}
	seed(func(st.M) {})
	seed(func(d st.M) { saidOf(d)["timeout"], saidOf(d)["rules_incomplete"] = []any{"web.py"}, []any{javaRule} })
	seed(func(d st.M) { result0(d)["locations"] = []any{at4("src/a%2fb.py", 1, 1, 1, 2)} })
	seed(func(d st.M) { saidOf(d)["languages"] = []any{} })
	seed(func(d st.M) { result0(d)["locations"] = []any{at4("ln.py", 1, 1, 1, 2)} })
	root := flowTree(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		v, err := sarif.Decode(bytes.NewReader(data))
		if err != nil {
			return
		}
		doc, ok := v.(map[string]any)
		if !ok {
			return
		}
		fs, err := sarif.Parse(doc, "joern", sarif.Options{SourceRoot: root})
		if err != nil && !errors.Is(err, sarif.ErrSARIF) {
			t.Fatal(err)
		}
		listed := sarif.LoadedRules(doc, "joern")
		for _, f := range fs {
			checkFinding(t, f, false)
			checkFlow(t, f)
			if !listed[f.RuleID] || !strings.HasPrefix(f.RuleID, sarif.FlowRulePrefix) || !inFlowTree(f.FilePath) || f.Place == nil {
				t.Fatalf("%+v", f)
			}
			for _, s := range f.DataFlow {
				if !inFlowTree(s.FilePath) {
					t.Fatalf("step in %q", s.FilePath)
				}
			}
			for _, s := range stringsOf(f.Raw) {
				p, isPath := strings.CutPrefix(s, "/src/")
				if s != f.RuleID && s != f.Raw["level"] && !(isPath && inFlowTree(strings.ReplaceAll(p, "%25", "%"))) {
					t.Fatalf("keeps %q of the result", s)
				}
			}
		}

		rep, err := sarif.ParseFlow(doc, inFlowTree, flowPresent)
		if err != nil {
			if !errors.Is(err, sarif.ErrSARIF) {
				t.Fatal(err)
			}
			return
		}
		said := doc["runs"].([]any)[0].(map[string]any)["properties"].(map[string]any)["warden"].(map[string]any)
		named := stringsOf(said)
		read := map[string]string{}
		for _, l := range said["languages"].([]any) {
			o := l.(map[string]any)
			if o["complete"] == true {
				read[o["name"].(string)] = fmt.Sprintf("%v %v", o["files"], o["analyzed"])
			}
		}
		for id := range rep.Loaded {
			if rep.Unfinished[id] {
				continue
			}
			lang := strings.Split(id, ".")[2]
			n := flowPresent[lang]
			if slices.Contains(named, id) || sarifKnows(lang) == "" || read[lang] != fmt.Sprint(n, n) && !(n == 0 && read[lang] == "") {
				t.Fatalf("%s counts as finished: %v", id, said)
			}
			for _, p := range named {
				if strings.HasSuffix(p, sarifKnows(lang)) {
					t.Fatalf("%s counts as finished without %s", id, p)
				}
			}
		}
		for _, n := range rep.Files {
			if !inFlowTree(n.Path) {
				t.Fatalf("names %q", n.Path)
			}
		}
	})
}

// sarifKnows is the end of the names of lang's files, written out again.
func sarifKnows(lang string) string {
	return map[string]string{"java": ".java", "kotlin": ".kt", "python": ".py"}[lang]
}

func stringsOf(v any) (out []string) {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		for _, e := range t {
			out = append(out, stringsOf(e)...)
		}
	case map[string]any:
		for _, e := range t {
			out = append(out, stringsOf(e)...)
		}
	}
	return out
}

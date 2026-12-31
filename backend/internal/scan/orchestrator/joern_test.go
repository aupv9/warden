package orchestrator

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	st "github.com/aupv9/warden/backend/internal/scan/scantest"
)

const (
	pyFlow   = "wdn.flow.python.command-injection"
	javaFlow = "wdn.flow.java.sql-injection"
	ktFlow   = "wdn.flow.kotlin.sql-injection"
)

// joernSarif is a report of warden-flow's with one flow from app/web.py to
// app/run.py, saying what it read.
func joernSarif(said st.M) st.M {
	rules := []any{}
	for _, id := range []string{pyFlow, javaFlow, ktFlow} {
		rules = append(rules, st.M{"id": id, "shortDescription": st.M{"text": "Flow"}, "properties": st.M{"tags": []any{"CWE-78"}}})
	}
	step := func(uri string, line int) st.M {
		return st.M{"location": st.M{"physicalLocation": st.M{"artifactLocation": st.M{"uri": uri}, "region": st.M{"startLine": line}}}}
	}
	return st.M{"version": "2.1.0", "runs": []any{st.M{
		"tool": st.M{"driver": st.M{"name": "warden-flow", "rules": rules}},
		"results": []any{st.M{"ruleId": pyFlow, "level": "error", "message": st.M{"text": "m"},
			"locations": []any{st.M{"physicalLocation": st.M{"artifactLocation": st.M{"uri": "app/run.py"},
				"region": st.M{"startLine": 2, "startColumn": 1, "endLine": 2, "endColumn": 5}}}},
			"codeFlows": []any{st.M{"threadFlows": []any{st.M{"locations": []any{step("app/web.py", 1), step("app/run.py", 2)}}}}}}},
		"properties": st.M{"warden": said},
	}}}
}

func lang(name string, files, analyzed int, complete bool) st.M {
	return st.M{"name": name, "files": files, "analyzed": analyzed, "complete": complete}
}

func TestJoern(t *testing.T) {
	data, sha := zipOf(t, map[string]string{
		"app/web.py": "a = 1\n", "app/mid.py": "b = 1\n", "app/run.py": "x\nrun()\n", "app/A.java": "class A {}\n", "app/build.gradle.kts": "x",
	})
	ok, late := sandbox.ToolRun{Status: sandbox.Succeeded}, sandbox.ToolRun{Status: sandbox.Timeout, Partial: true}
	both := []any{lang("java", 1, 1, true), lang("python", 3, 3, true)}
	for name, c := range map[string]struct {
		run        sandbox.ToolRun
		said       st.M
		tool       sandbox.ToolStatus
		status     ScanStatus
		unfinished string // languages whose rules didn't look everywhere
		skips      map[string]string
		flows      string // files analyzed across files, java and python
	}{
		"everything read": {ok, st.M{"languages": both}, sandbox.Succeeded, Completed, "", nil, "1 3"},
		// Any file may be on a flow's way, not only the one its issue is in.
		"a file in the middle is lost": {ok, st.M{"languages": []any{lang("java", 1, 1, true), lang("python", 3, 2, true)}, "parse_error": []any{"app/mid.py"}},
			sandbox.Succeeded, Completed, "python", map[string]string{"joern/parse_error": "1 mid.py"}, "1 2"},
		"a rule ran out of time": {late, st.M{"languages": both, "rules_incomplete": []any{pyFlow}}, sandbox.Timeout, Partial, "python", nil, "1 3"},
		"a language ran out of time": {late, st.M{"languages": []any{lang("java", 1, 0, false), lang("python", 3, 3, true)}},
			sandbox.Timeout, Partial, "java", map[string]string{"joern/tool_error": "1 "}, "0 3"},
		// The report counts, not the exit code.
		"the exit code says it finished": {ok, st.M{"languages": both, "rules_incomplete": []any{pyFlow}}, sandbox.Timeout, Partial, "python", nil, "1 3"},
		"a language vanished from the report": {ok, st.M{"languages": []any{lang("java", 1, 1, true)}}, sandbox.Timeout, Partial, "python",
			map[string]string{"joern/tool_error": "3 "}, "1 0"},
		"it counts fewer files than there are": {ok, st.M{"languages": []any{lang("java", 1, 1, true), lang("python", 2, 2, true)}},
			sandbox.Timeout, Partial, "python", map[string]string{"joern/tool_error": "1 "}, "1 0"},
		"files missing without a word": {ok, st.M{"languages": []any{lang("java", 1, 1, true), lang("python", 3, 1, true)}},
			sandbox.Timeout, Partial, "python", map[string]string{"joern/tool_error": "2 "}, "1 1"},

		"exit code 10, but all finished": {late, st.M{"languages": both}, sandbox.Failed, Partial, "-", nil, "0 0"},
		"a file that isn't there":        {ok, st.M{"languages": both, "timeout": []any{"app/gone.py"}}, sandbox.Failed, Partial, "-", nil, "0 0"},
		"more files than there are":      {ok, st.M{"languages": []any{lang("java", 1, 1, true), lang("python", 4, 4, true)}}, sandbox.Failed, Partial, "-", nil, "0 0"},
		"doesn't say what it read":       {ok, st.M{}, sandbox.Failed, Partial, "-", nil, "0 0"},
		"no report":                      {sandbox.ToolRun{Status: sandbox.Failed}, nil, sandbox.Failed, Partial, "-", nil, "0 0"},
	} {
		t.Run(name, func(t *testing.T) {
			d := newDeps(t, data, map[string]sandbox.ToolStatus{"opengrep": sandbox.Succeeded, "joern": c.run.Status})
			d.partial = c.run.Partial
			d.opengrepDoc = opengrepSarif([]string{"data.rules.python.a"})
			d.joernDoc = joernSarif(c.said)
			j := newJob(sha, "opengrep", "joern")
			j.RulePack = testPack
			out, err := Execute(context.Background(), j, d)
			if err != nil {
				t.Fatal(err)
			}
			if out.Status != c.status || out.Runs[1].Status != c.tool || d.toolStatus["joern"] != c.tool || out.Runs[1].Partial != (c.tool == sandbox.Timeout) {
				t.Fatalf("%s %+v", out.Status, out.Runs[1])
			}
			// Opengrep's side doesn't depend on Joern.
			if out.Runs[0].Status != sandbox.Succeeded || !out.RulesLoaded["opengrep"]["python.a"] || out.Unscanned["opengrep"] == nil {
				t.Fatalf("%+v", out)
			}
			if got := skipsOf(out.Coverage); !maps.Equal(got, c.skips) {
				t.Errorf("skipped %v", got)
			}
			flows := map[string]int{}
			for _, l := range out.Coverage.Languages {
				flows[l.Name] = l.FlowFiles
			}
			if got := fmt.Sprint(flows["java"], flows["python"]); got != c.flows || flows["kotlin"] != 0 {
				t.Errorf("flow files %v", flows)
			}
			if c.unfinished == "-" {
				if out.RulesLoaded["joern"] != nil || out.Findings["joern"] != nil {
					t.Fatalf("results of a failed run: %+v", out)
				}
				return
			}
			if fs := out.Findings["joern"]; len(fs) != 1 || fs[0].FilePath != "run.py" || len(fs[0].DataFlow) != 2 || fs[0].DataFlow[0].FilePath != "web.py" {
				t.Fatalf("%+v", fs)
			}
			var unfinished []string
			for _, id := range []string{javaFlow, ktFlow, pyFlow} {
				if !out.RulesLoaded["joern"][id] {
					t.Errorf("%s isn't loaded", id)
				}
				if out.Unfinished["joern"][id] {
					unfinished = append(unfinished, strings.Split(id, ".")[2])
				}
			}
			if !slices.Equal(unfinished, strings.Fields(c.unfinished)) {
				t.Errorf("unfinished %v", unfinished)
			}
		})
	}
}

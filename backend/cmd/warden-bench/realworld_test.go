package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

func labelJSON(rule string, line int, sev, verdict string) string {
	return fmt.Sprintf(`{"repo":"o/r","commit":%q,"rule":%q,"path":"a/b.rb","line":%d,"severity":%q,"verdict":%q,"why":"because"}`, oidA, rule, line, sev, verdict)
}

func TestParseLabelsRefuses(t *testing.T) {
	ok := labelJSON("r", 1, "high", "right")
	if got, err := parseLabels("g", []byte("["+ok+"]")); err != nil || len(got) != 1 || got[0].group != "g" {
		t.Fatalf("%v %v", got, err)
	}
	for name, c := range map[string][2]string{
		"another host":        {`"o/r"`, `"evil.example/o/r"`},
		"repo of dots":        {`"o/r"`, `"o/.."`},
		"a branch":            {oidA, "main"},
		"an option as commit": {oidA, "--upload-pack=x"},
		"path to a parent":    {"a/b.rb", "../b.rb"},
		"absolute path":       {"a/b.rb", "/etc/passwd"},
		"line 0":              {`"line":1`, `"line":0`},
		"unknown severity":    {`"high"`, `"huge"`},
		"unknown verdict":     {`"right"`, `"maybe"`},
		"a rule with markup":  {`"rule":"r"`, `"rule":"<img>"`},
		"no reason":           {"because", " "},
		"a table row":         {"because", `x\n| y |`},
		"a long reason":       {"because", strings.Repeat("x", 1001)},
		"an unknown field":    {`"line":1`, `"line":1,"code":"x"`},
		"two values":          {`}`, `}] [`},
	} {
		bad := strings.Replace(ok, c[0], c[1], 1)
		if bad == ok {
			t.Fatalf("%s: nothing changed", name)
		}
		if _, err := parseLabels("g", []byte("["+bad+"]")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadLabels(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := loadLabels(dir); err == nil {
		t.Error("an empty directory is accepted")
	}
	write("labels-a.json", "["+labelJSON("r1", 1, "high", "right")+"]")
	write("labels-b.json", "["+labelJSON("r2", 1, "high", "wrong")+"]")
	if got, err := loadLabels(dir); err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	write("labels-b.json", "["+labelJSON("r1", 1, "high", "wrong")+"]")
	if _, err := loadLabels(dir); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("two opinions on one finding: %v", err)
	}
	write("labels-b.json", "[]")
	write("labels-UP.json", "[]")
	if _, err := loadLabels(dir); err == nil {
		t.Error("an unusable file name is accepted")
	}
}

func TestRealworldScore(t *testing.T) {
	labels := map[rwKey]rwLabel{}
	raw := "[" + strings.Join([]string{
		labelJSON("right.kept", 1, "high", "right"),
		labelJSON("right.lost", 2, "critical", "right"),
		labelJSON("wrong.kept", 3, "high", "wrong"),
		labelJSON("wrong.gone", 4, "high", "wrong"),
		labelJSON("open", 5, "high", "unsure"),
		labelJSON("was.low", 6, "low", "right"),
		labelJSON("slow", 7, "high", "right"), // the rule ran out of time in this run
	}, ",") + "]"
	ls, err := parseLabels("g", []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range ls {
		labels[l.key()] = l
	}
	const file = "a/b.rb"
	res := &scanResult{Findings: []sarif.Finding{
		finding("right.kept", file, 1, severity.High), finding("right.kept", file, 1, severity.High), // twice: one finding
		finding("right.lost", file, 2, severity.Medium), // found, but no longer High
		finding("wrong.kept", file, 3, severity.Critical),
		finding("open", file, 5, severity.High),
		finding("right.kept", file, 99, severity.High), // the same rule at a line nobody read
		finding("other", file, 1, severity.Low),
	}}
	res.Notes.Files = []sarif.FileNote{{Path: file, Reason: "timeout", Rules: []string{"slow", "right.kept"}}, {Path: "other.rb", Reason: "timeout"}}
	p := &rwProject{Repo: "o/r", Commit: oidA, Lines: 20_000}
	found := map[rwKey]bool{}
	p.count(res, labels, found)
	if p.High != 4 || p.Right != 1 || p.Wrong != 1 || p.Unsure != 1 || p.Unlabeled != 1 || p.Unread != 1 || !slices.Equal(p.New, []string{file + ":99 right.kept"}) {
		t.Errorf("%+v", p)
	}
	score := &rwScore{Projects: []*rwProject{p, {Repo: "o/gone", Error: "x"}}}
	b := rwBoard(labels, found, score)
	if g := b.group("realworld/g"); g == nil || g.Total != (tally{TP: 1, FN: 1, FP: 1, TN: 1}) || !g.Gated {
		t.Fatalf("%+v", g)
	}
	if len(score.Lost) != 1 || !strings.Contains(score.Lost[0], "right.lost") {
		t.Errorf("lost: %v", score.Lost)
	}
	md := markdownRealworld(score, b)
	for _, want := range []string{"| realworld/g | 1 | 1 | 50% | 1 | 1 |", "| o/r | 20000 | 4 | 1 | 1 | 1 | 1 | 2.0 |", "50% of 2. 1 projects couldn't"} {
		if !strings.Contains(md, want) {
			t.Errorf("no %q in\n%s", want, md)
		}
	}
}

// Labels come with a pull request, and the job that reads them fetches what they name.
func FuzzParseLabels(f *testing.F) {
	f.Add([]byte("[" + labelJSON("r", 1, "high", "right") + "]"))
	f.Add([]byte(`[{"repo":"o/r"}]`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		got, err := parseLabels("g", raw)
		if err != nil {
			return
		}
		for _, l := range got {
			s := source{ID: strings.ReplaceAll(l.Repo, "/", "__"), Repo: "https://github.com/" + l.Repo, Commit: l.Commit, Files: []string{l.Path}}
			if err := s.check(); err != nil {
				t.Fatalf("accepted %+v: %v", l, err)
			}
			if strings.ContainsAny(l.Why+l.Rule, "\r\n") {
				t.Fatalf("breaks a report line: %+v", l)
			}
		}
	})
}

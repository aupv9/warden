package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckFlowReport(t *testing.T) {
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "a.py"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	const secret = "not-a-real-secret-value"
	good := `{"runs":[{"tool":{"driver":{"name":"warden-flow","rules":[{"id":"wdn.flow.python.x","shortDescription":{"text":"Text of the rule"}}]}},
		"results":[{"ruleId":"wdn.flow.python.x","level":"error","message":{"text":"Text of the rule"},
			"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.py"},"region":{"startLine":1}}}]}],
		"properties":{"warden":{"languages":[{"name":"python","files":1,"analyzed":1,"complete":true}],"timeout":["a.py"],"rules_incomplete":["wdn.flow.python.x"]}}}]}`
	for name, c := range map[string]struct{ from, to, want string }{
		"good":             {"", "", ""},
		"code in the text": {`"message":{"text":"Text of the rule"}`, `"message":{"text":"Text of the rule: ` + secret + `"}`, "holds text"},
		"a snippet":        {`"region":{`, `"region":{"snippet":{"text":"Text of the rule"},`, "holds a snippet"},
		"an empty snippet": {`"region":{`, `"region":{"snippet":{},`, "holds a snippet"},
		"a new property":   {`"level":"error"`, `"level":"error","fingerprints":{"x":"` + secret + `"}`, "holds text"},
		"another file":     {`"uri":"a.py"`, `"uri":"../` + secret + `"`, "holds text"},
		"a file name list": {`"timeout":["a.py"]`, `"timeout":["` + secret + `"]`, "holds text"},
		"a language":       {`"name":"python"`, `"name":"` + secret + `"`, "holds text"},
	} {
		p := filepath.Join(t.TempDir(), "x.sarif")
		doc := good
		if c.from != "" {
			doc = strings.Replace(good, c.from, c.to, 1)
			if doc == good {
				t.Fatal(name)
			}
		}
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		err := checkFlowReport(p, src)
		if (err == nil) != (c.want == "") || err != nil && (!strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), secret)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

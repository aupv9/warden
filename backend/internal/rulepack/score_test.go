package rulepack

import "testing"

func TestUpstreamScore(t *testing.T) {
	for name, c := range map[string]struct {
		taint                                            bool
		level, impact, likelihood, confidence, cwe, want string
	}{
		"csharp-sqli":                 {true, "ERROR", "HIGH", "LOW", "MEDIUM", "CWE-89: SQL Injection", "7.0"},
		"tainted-url-host":            {true, "ERROR", "MEDIUM", "MEDIUM", "MEDIUM", "CWE-918: SSRF", "7.0"},
		"CWE with a leading zero":     {true, "ERROR", "MEDIUM", "LOW", "HIGH", "CWE-022: Path Traversal", "7.0"},
		"already higher":              {true, "ERROR", "HIGH", "HIGH", "HIGH", "CWE-78: OS Command Injection", "9.5"},
		"LOW confidence":              {true, "ERROR", "HIGH", "HIGH", "LOW", "CWE-89: SQL Injection", "6.9"},
		"LOW confidence, all low":     {true, "ERROR", "LOW", "LOW", "LOW", "CWE-89: SQL Injection", "0.5"},
		"LOW impact":                  {true, "ERROR", "LOW", "LOW", "MEDIUM", "CWE-89: SQL Injection", "2.0"},
		"a warning":                   {true, "WARNING", "HIGH", "LOW", "MEDIUM", "CWE-89: SQL Injection", "6.0"},
		"HIGH isn't ERROR":            {true, "HIGH", "HIGH", "LOW", "MEDIUM", "CWE-89: SQL Injection", "6.0"},
		"search rule":                 {false, "ERROR", "HIGH", "LOW", "MEDIUM", "CWE-89: SQL Injection", "6.0"},
		"not an injection":            {true, "ERROR", "HIGH", "LOW", "MEDIUM", "CWE-327: Broken Crypto", "6.0"},
		"a longer number (CWE-8900)":  {true, "ERROR", "HIGH", "LOW", "MEDIUM", "CWE-8900: x", "6.0"},
		"no CWE":                      {true, "ERROR", "HIGH", "LOW", "MEDIUM", "", "6.0"},
		"no likelihood: level counts": {true, "ERROR", "HIGH", "", "MEDIUM", "CWE-89: SQL Injection", ""},
	} {
		r := &rule{taint: c.taint, severity: c.level, meta: map[string][]string{
			"impact": {c.impact}, "likelihood": {c.likelihood}, "confidence": {c.confidence}, "cwe": {c.cwe}}}
		if got := upstreamScore("go.x", r); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	r := &rule{taint: true, severity: "ERROR", meta: map[string][]string{
		"impact": {"MEDIUM"}, "likelihood": {"MEDIUM"}, "confidence": {"MEDIUM"}, "cwe": {"CWE-704: x"}}}
	if got := upstreamScore(mislabeledInjections[0], r); got != "7.0" {
		t.Errorf("a mislabeled injection: %q, want 7.0", got)
	}
	none := &rule{severity: "ERROR", meta: map[string][]string{
		"impact": {"LOW"}, "likelihood": {"LOW"}, "confidence": {"HIGH"}, "cwe": {"CWE-327: x"}}}
	for _, id := range noneAlgorithmRules {
		if got := upstreamScore(id, none); got != "7.0" {
			t.Errorf("%s: %q, want 7.0", id, got)
		}
	}
	if got := ruleScore(r); got != "5.5" {
		t.Errorf("without the floor: %q, want 5.5", got)
	}
}

// A score the rule states itself wins over the floor.
func TestFloorKeepsAStatedScore(t *testing.T) {
	taint := "rules:\n  - id: x\n    mode: taint\n    languages: [go]\n    severity: ERROR\n    message: m\n" +
		"    pattern-sources: [{pattern: a}]\n    pattern-sinks: [{pattern: b}]\n    metadata:\n      cwe: 'CWE-89: x'\n" +
		"      impact: HIGH\n      likelihood: LOW\n      confidence: MEDIUM\n"
	for extra, want := range map[string]string{"": "7.0", "      security-severity: \"3.1\"\n": "3.1"} {
		rules, bad, err := parseRules([]byte(taint + extra))
		if err != nil || bad[0] != nil {
			t.Fatal(err, bad)
		}
		text, _, err := rules[0].render("x", upstreamScore("go.x", rules[0]))
		if err != nil {
			t.Fatal(err)
		}
		again, _, err := parseRules([]byte("rules:\n" + text))
		if err != nil || again[0].metaOne("security-severity") != want {
			t.Errorf("score %q (%v), want %q", again[0].metaOne("security-severity"), err, want)
		}
	}
}

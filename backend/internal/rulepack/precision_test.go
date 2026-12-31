package rulepack

import (
	"strings"
	"testing"
)

func TestDoubtedRule(t *testing.T) {
	const id = "java.lang.security.guess"
	doubtedRules[id] = "test"
	defer delete(doubtedRules, id)
	meta := "metadata:\n  category: security\n  cwe: 'CWE-89: x'\n  impact: HIGH\n  likelihood: HIGH\n  confidence: HIGH"
	p, err := build(t, map[string]string{"java/lang/security/a.yaml": "rules:\n" +
		ruleYAML("guess", "java", meta) + ruleYAML("sure", "java", meta)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c := p.Manifest.Rules[id].Confidence; c != "low" {
		t.Errorf("confidence %q", c)
	}
	text := string(p.Files["java/rules.yaml"])
	guess, sure, _ := strings.Cut(text, "lang.security.sure")
	if !strings.Contains(guess, "confidence: LOW") || strings.Contains(guess, "confidence: HIGH") || strings.Contains(guess, `security-severity: "9`) {
		t.Errorf("doubted rule:\n%s", guess)
	}
	if !strings.Contains(sure, "confidence: HIGH") || !strings.Contains(sure, `security-severity: "9`) {
		t.Errorf("other rule:\n%s", sure)
	}
}

// Without a stated confidence there is nothing to lower: say so rather than
// shipping the rule as it was.
func TestDoubtedRuleWithoutConfidence(t *testing.T) {
	const id = "java.lang.security.guess"
	doubtedRules[id] = "test"
	defer delete(doubtedRules, id)
	p, err := build(t, map[string]string{"java/lang/security/a.yaml": "rules:\n" + ruleYAML("guess", "java") + ruleYAML("b", "java")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := p.Manifest.Rules[id]; ok || !strings.Contains(strings.Join(p.Notes, "\n"), "no confidence to lower") {
		t.Errorf("notes %q", p.Notes)
	}
}

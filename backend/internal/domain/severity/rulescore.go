package severity

import "strings"

// RuleScore turns a SAST rule's stated impact, likelihood and confidence
// (HIGH, MEDIUM or LOW, as Opengrep rule metadata has them) into a CVSS-like
// score for security-severity. ok is false when the rule doesn't state its
// impact: there is nothing to score then.
func RuleScore(impact, likelihood, confidence string) (score float64, ok bool) {
	switch strings.ToUpper(impact) {
	case "HIGH":
		score = 8.0
	case "MEDIUM":
		score = 5.5
	case "LOW":
		score = 3.0
	default:
		return 0, false
	}
	for _, v := range []string{likelihood, confidence} {
		switch strings.ToUpper(v) {
		case "HIGH":
			score += 0.4
		case "LOW":
			score -= 1.0
		}
	}
	return score, true
}

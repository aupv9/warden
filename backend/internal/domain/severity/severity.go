// Package severity maps scanner-native levels onto Warden's five severities.
package severity

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"strings"
)

type Severity string

const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
	Info     Severity = "info"
)

// All is ordered most to least severe; Rank follows this order.
var All = []Severity{Critical, High, Medium, Low, Info}

// Rank returns 0 for Critical up to 4 for Info, or len(All) for unknown values.
func Rank(s Severity) int {
	for i, v := range All {
		if v == s {
			return i
		}
	}
	return len(All)
}

func Parse(s string) (Severity, error) {
	v := Severity(strings.ToLower(s))
	if Rank(v) == len(All) {
		return "", fmt.Errorf("unknown severity %q", s)
	}
	return v, nil
}

var gitleaksCriticalPrefixes = []string{"private-key", "aws-", "gcp-", "azure-", "github-", "gitlab-"}

func Gitleaks(ruleID string) Severity {
	rid := strings.ToLower(ruleID)
	for _, p := range gitleaksCriticalPrefixes {
		if strings.HasPrefix(rid, p) {
			return Critical
		}
	}
	return High
}

// Opengrep rates a rule's finding. securitySeverity is the rule's
// security-severity, on the CVSS scale (0 to 10) and in its bands: >= 9
// Critical, >= 7 High, >= 4 Medium, else Low. Warden's rule mirror computes it
// from the rule's own metadata (RuleScore). A rule without one, or with a value
// off the scale, keeps its SARIF level.
//
// A rule that calls its own confidence low is at most Medium either way: it is
// written to be reviewed, and must not fail a default gate (High) by itself.
func Opengrep(level string, securitySeverity *float64, confidence string) Severity {
	s := opengrepLevel(level)
	if v := securitySeverity; v != nil && *v >= 0 && *v <= 10 { // false for NaN
		s = scoreBand(*v)
	}
	if strings.EqualFold(confidence, "low") && Rank(s) < Rank(Medium) {
		return Medium
	}
	return s
}

func scoreBand(v float64) Severity {
	switch {
	case v >= 9:
		return Critical
	case v >= 7:
		return High
	case v >= 4:
		return Medium
	}
	return Low
}

func opengrepLevel(level string) Severity {
	switch strings.ToLower(level) {
	case "error":
		return High
	case "note":
		return Low
	case "none":
		return Info
	}
	return Medium // warning, SARIF's default
}

// ruleScores is RuleScore's table: [impact][likelihood][confidence], each in
// the order HIGH, MEDIUM, LOW. It is a table of CVSS-like scores rather than a
// CVSS vector, which rule metadata doesn't have. How it was made:
//
//   - Impact weighs more than likelihood, so a rare but severe flaw ranks
//     above a likely nuisance.
//   - HIGH confidence takes the pair's score as it is, MEDIUM one point less.
//     Only HIGH impact, likelihood and confidence together reach Critical.
//   - LOW confidence takes 2.5 less and never reaches High (7.0): Opengrep's
//     cap above, stated in the score too, for other readers of the SARIF.
//
// Bands, by confidence HIGH / MEDIUM / LOW (C >= 9, H >= 7, M >= 4, L):
//
//	impact \ likelihood   HIGH        MEDIUM      LOW
//	HIGH                  C / H / M   H / H / M   H / M / M
//	MEDIUM                H / H / M   M / M / M   M / M / L
//	LOW                   M / M / L   M / L / L   L / L / L
var ruleScores = [3][3][3]float64{
	{{9.5, 8.5, 6.9}, {8.5, 7.5, 6.0}, {7.0, 6.0, 4.5}}, // impact HIGH
	{{8.0, 7.0, 5.5}, {6.5, 5.5, 4.0}, {5.0, 4.0, 2.5}}, // impact MEDIUM
	{{5.0, 4.0, 2.5}, {4.0, 3.0, 1.5}, {3.0, 2.0, 0.5}}, // impact LOW
}

// RuleScore is the security-severity of an Opengrep rule from its metadata's
// impact, likelihood and confidence (HIGH, MEDIUM or LOW, in any case). It
// reports false when one is missing or something else: the rule then has no
// score, and Opengrep rates it by its level.
func RuleScore(impact, likelihood, confidence string) (float64, bool) {
	i, okI := ratingIndex(impact)
	l, okL := ratingIndex(likelihood)
	c, okC := ratingIndex(confidence)
	if !okI || !okL || !okC {
		return 0, false
	}
	return ruleScores[i][l][c], true
}

func ratingIndex(s string) (int, bool) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "HIGH":
		return 0, true
	case "MEDIUM":
		return 1, true
	case "LOW":
		return 2, true
	}
	return 0, false
}

func Trivy(label string) Severity {
	switch strings.ToUpper(label) {
	case "CRITICAL":
		return Critical
	case "HIGH":
		return High
	case "MEDIUM":
		return Medium
	case "LOW":
		return Low
	}
	return Medium
}

// Checkov returns the table's severity for a check, or Medium for a check
// the table doesn't know (a custom check, or one newer than the table).
func Checkov(checkID string, table map[string]Severity) Severity {
	if s, ok := table[checkID]; ok {
		return s
	}
	return Medium
}

// OSS Checkov reports no severities, so Warden ships its own: a curated table
// for the checks of the pinned Checkov release (scanners/images.lock.json),
// built by the rubric written in the file. It is versioned with Warden rather
// than configurable, so that every install rates a check the same way.
//
//go:embed checkov_severity.json
var checkovJSON []byte

// checkovIDPattern is the form of every Checkov check id (CKV_AWS_20, CKV2_GCP_7).
var checkovIDPattern = regexp.MustCompile(`^CKV2?_[A-Z0-9]+_[0-9]+$`)

// checkovFile is the layout of checkov_severity.json.
type checkovFile struct {
	Version string            `json:"version"` // the Checkov release the ids come from
	Source  string            `json:"source"`
	Rubric  map[string]string `json:"rubric"`
	Checks  map[string]string `json:"checks"`
}

// parseCheckovTable parses and checks a table: known fields only, every id a
// Checkov id, every value one of the five severities.
func parseCheckovTable(b []byte) (*checkovFile, map[string]Severity, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var f checkovFile
	if err := dec.Decode(&f); err != nil {
		return nil, nil, fmt.Errorf("checkov severity table: %w", err)
	}
	if f.Version == "" || len(f.Checks) == 0 {
		return nil, nil, fmt.Errorf("checkov severity table: no version or no checks")
	}
	table := make(map[string]Severity, len(f.Checks))
	for id, v := range f.Checks {
		if !checkovIDPattern.MatchString(id) {
			return nil, nil, fmt.Errorf("checkov severity table: bad check id %q", id)
		}
		// Exact spelling: Parse would also take "HIGH".
		if s := Severity(v); Rank(s) == len(All) {
			return nil, nil, fmt.Errorf("checkov severity table: %s: unknown severity %q", id, v)
		}
		table[id] = Severity(v)
	}
	return &f, table, nil
}

// Parsed once at start-up. The file is compiled in and its tests reject a bad
// edit, so the panic can't happen in a released binary.
var checkovTable = func() map[string]Severity {
	_, t, err := parseCheckovTable(checkovJSON)
	if err != nil {
		panic(err)
	}
	return t
}()

// CheckovTable returns a copy of the embedded table, for sarif.Options.
func CheckovTable() map[string]Severity {
	return maps.Clone(checkovTable)
}

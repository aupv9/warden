package flaw

import (
	"slices"
	"strings"

	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

// families are the CWEs that name one weakness: two rules of a family that
// match the same place describe the same flaw and the same fix. A CWE that
// isn't here is never merged, not even with itself. Most of those say that
// something is missing or left on, and one place can lack several things: a
// compose service without no-new-privileges and without a read-only file system
// is CWE-732 twice, a cookie without HttpOnly (1004) and Secure (614) too has
// two flaws. The parent and child relations are CWE's own (view 1000).
var families = map[string][]string{
	"command":         {"CWE-77", "CWE-78", "CWE-88"},
	"code":            {"CWE-94", "CWE-95", "CWE-96", "CWE-917", "CWE-1336"}, // eval, expression and template injection
	"xss":             {"CWE-79", "CWE-80", "CWE-83", "CWE-87", "CWE-116"},
	"path":            {"CWE-22", "CWE-23", "CWE-24", "CWE-35", "CWE-36", "CWE-73", "CWE-98"}, // 98: PHP's include of a path
	"query":           {"CWE-89", "CWE-564", "CWE-943"},
	"ldap":            {"CWE-90"},
	"xpath":           {"CWE-91", "CWE-643"},
	"xxe":             {"CWE-611"},
	"deserialization": {"CWE-502"},
	"ssrf":            {"CWE-918"},
	"redirect":        {"CWE-601"},
	"header":          {"CWE-93", "CWE-113"},
	"attributes":      {"CWE-915", "CWE-1321"}, // mass assignment, prototype pollution
	"regex":           {"CWE-1333"},
	"certificate":     {"CWE-295"},
	"weak-hash":       {"CWE-327", "CWE-328", "CWE-916"}, // 328 is a kind of 327, 916 of 328
	"random":          {"CWE-330", "CWE-338"},
	"credential":      {"CWE-259", "CWE-321", "CWE-798"},
	"signature":       {"CWE-347"},
	"origin":          {"CWE-183", "CWE-346", "CWE-942"}, // CORS
	"cleartext":       {"CWE-319"},
}

var familyOf = func() map[string]string {
	m := map[string]string{}
	for name, cwes := range families {
		for _, c := range cwes {
			if m[c] != "" {
				panic("flaw: " + c + " is in two families")
			}
			m[c] = name
		}
	}
	return m
}()

// family returns f's weakness, or "" when f must stay an issue of its own. A
// rule that names CWEs of two families, or one of none, says more than any
// other rule at its place could stand for.
func family(f sarif.Finding) string {
	// Warden's own code rules only (Opengrep's, Joern's): an org rule is about
	// what its org decided (and its fix rules differ, PlanInput.OrgRulesRun),
	// other tools find other things, and an import is another tool's.
	if f.Tool != "opengrep" && f.Tool != sarif.ToolJoern || sarif.IsOrgRule(f.Tool, f.RuleID) || f.Place == nil || f.FilePath == "" || len(f.CWE) == 0 {
		return ""
	}
	name := familyOf[f.CWE[0]]
	if slices.ContainsFunc(f.CWE, func(c string) bool { return familyOf[c] != name }) {
		return ""
	}
	return name
}

// ownRulePrefix starts the ids of Warden's own rules (rules/pack/wdn).
const ownRulePrefix = "wdn."

func own(f sarif.Finding) bool { return strings.HasPrefix(f.RuleID, ownRulePrefix) }

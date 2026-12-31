package dasttest

import (
	"slices"
	"strings"

	"github.com/aupv9/warden/backend/internal/dast"
)

// Flaw is something planted in the vulnerable app and repaired in the fixed one.
type Flaw struct {
	ID, Title string
	CWE       string
	// Tool that should find it, and its rules by the start of their ids. A
	// scenario's rule is dast.ScenarioRulePrefix + ID.
	Tool  string
	Rules []string
	// Method and Path (a template) are where; a flaw of the whole site has no
	// path. Without a method any will do: ZAP names a stored XSS by the page
	// that shows it, not the request that planted it.
	Method, Path string
	Param        string // "" when the tool names none, or it doesn't matter
	// Active flaws need an active profile; passive ones show while crawling.
	Active bool
}

func (f Flaw) SiteWide() bool { return f.Path == "" }

// Flaws are the planted ones: technical flaws a scanner finds and, last, one
// for each kind of business rule a scenario checks.
var Flaws = []Flaw{
	{ID: "xss-reflected", Title: "Search term is written into the page", CWE: "CWE-79", Tool: dast.ToolZAP, Rules: []string{"40012"},
		Method: "GET", Path: "/search", Param: "q", Active: true},
	{ID: "xss-stored", Title: "Guestbook entries are written into the page", CWE: "CWE-79", Tool: dast.ToolZAP, Rules: []string{"40014"},
		Path: "/guestbook", Param: "message", Active: true},
	{ID: "sql-injection", Title: "Item id is pasted into a query", CWE: "CWE-89", Tool: dast.ToolZAP, Rules: []string{"40018", "40019"},
		Method: "GET", Path: "/items", Param: "id", Active: true},
	{ID: "open-redirect", Title: "Redirects anywhere", CWE: "CWE-601", Tool: dast.ToolZAP, Rules: []string{"20019", "10028"},
		Method: "GET", Path: "/go", Param: "to", Active: true},
	{ID: "no-csp", Title: "No Content-Security-Policy", CWE: "CWE-693", Tool: dast.ToolZAP, Rules: []string{"10038"}},
	{ID: "clickjacking", Title: "No X-Frame-Options", CWE: "CWE-1021", Tool: dast.ToolZAP, Rules: []string{"10020"}},
	{ID: "no-nosniff", Title: "No X-Content-Type-Options", CWE: "CWE-693", Tool: dast.ToolZAP, Rules: []string{"10021"}},
	{ID: "powered-by", Title: "X-Powered-By names the software", CWE: "CWE-497", Tool: dast.ToolZAP, Rules: []string{"10037"}},
	// On one form, but ZAP names only a sample of the pages: see zap/rules.go.
	{ID: "no-csrf-token", Title: "Guestbook form has no anti-CSRF token", CWE: "CWE-352", Tool: dast.ToolZAP, Rules: []string{"10202"}},

	{ID: "bola", Title: "Any customer reads any order", CWE: "CWE-639", Tool: dast.ToolScenario, Method: "GET", Path: "/api/orders/{id}", Active: true},
	{ID: "bfla", Title: "Any customer lists all users", CWE: "CWE-862", Tool: dast.ToolScenario, Method: "GET", Path: "/api/admin/users", Active: true},
	{ID: "value-domain", Title: "Negative quantity, own price, discount over 100%", CWE: "CWE-20", Tool: dast.ToolScenario,
		Method: "POST", Path: "/api/orders", Active: true},
	{ID: "skipped-step", Title: "Ships an order nobody paid", CWE: "CWE-841", Tool: dast.ToolScenario,
		Method: "POST", Path: "/api/orders/{id}/ship", Active: true},
	{ID: "voucher-reuse", Title: "One voucher works many times", CWE: "CWE-841", Tool: dast.ToolScenario,
		Method: "POST", Path: "/api/orders/{id}/voucher", Active: true},
	{ID: "withdraw-race", Title: "Parallel withdrawals exceed the balance", CWE: "CWE-362", Tool: dast.ToolScenario,
		Method: "POST", Path: "/api/wallet/withdraw", Active: true},
}

// FoundBy reports whether a finding is this flaw.
func (f Flaw) FoundBy(x dast.Finding) bool {
	if x.Tool != f.Tool {
		return false
	}
	if f.Tool == dast.ToolScenario {
		return x.RuleID == dast.ScenarioRulePrefix+f.ID
	}
	if !slices.ContainsFunc(f.Rules, func(r string) bool {
		rest, ok := strings.CutPrefix(x.RuleID, r)
		return ok && (rest == "" || rest[0] < '0' || rest[0] > '9')
	}) {
		return false
	}
	return f.SiteWide() || x.Path == f.Path && (f.Method == "" || x.Method == f.Method) && (f.Param == "" || x.Param == f.Param)
}

// Recall splits the flaws that profile could find with these tools into found
// and missed.
func Recall(p dast.Profile, tools []string, findings []dast.Finding) (found, missed []Flaw) {
	for _, f := range Flaws {
		if !slices.Contains(tools, f.Tool) || f.Active && !p.Active() {
			continue
		}
		if slices.ContainsFunc(findings, f.FoundBy) {
			found = append(found, f)
		} else {
			missed = append(missed, f)
		}
	}
	return found, missed
}

package dast

import (
	"slices"

	"github.com/aupv9/warden/backend/internal/domain/severity"
)

type Confidence string

const (
	High   Confidence = "high"
	Medium Confidence = "medium"
	Low    Confidence = "low" // an issue, but it never fails the gate
)

// ScenarioRulePrefix starts a scenario issue's rule id: biz.<key>.
const ScenarioRulePrefix = "biz."

// Finding is one normalized result: one per (Tool, RuleID, Method, Path,
// Param), which with the target is an issue's identity. Payloads, query values
// and response text take no part in it.
type Finding struct {
	Tool        string
	RuleID      string
	Title       string
	Description string
	Remediation string
	Severity    severity.Severity
	Confidence  Confidence
	CWE         []string
	CVE         []string
	// Method and Path (a Template) are where. A finding about the whole site,
	// such as a missing header, is one finding with SiteWide, Path "/" and
	// URLCount pages.
	Method   string
	Path     string
	Param    string // a parameter's name; the assertion id for a scenario
	SiteWide bool
	URLCount int
	Evidence *Evidence
}

// Evidence limits.
const (
	MaxEvidenceText  = 2048
	MaxEvidenceSteps = 50
)

// Evidence is the only part of the traffic that is kept (issue.http_evidence):
// allow-listed headers, no bodies beyond the matched text, screened by
// Gitleaks before it is stored.
type Evidence struct {
	URL             string            `json:"url"`
	RequestLine     string            `json:"request_line"`
	RequestHeaders  map[string]string `json:"request_headers"`
	Attack          string            `json:"attack"`
	Match           string            `json:"match"`
	Status          int               `json:"status"`
	ResponseHeaders map[string]string `json:"response_headers"`
	Steps           []StepEvidence    `json:"steps"` // scenarios
}

type StepEvidence struct {
	ID       string `json:"id"`
	Actor    string `json:"actor"`
	Request  string `json:"request"` // method and path
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
	OK       bool   `json:"ok"`
}

// EvidenceHeaders are the only headers evidence keeps.
var EvidenceHeaders = []string{
	"content-type", "content-security-policy", "strict-transport-security", "x-content-type-options",
	"x-frame-options", "referrer-policy", "permissions-policy", "access-control-allow-origin",
	"access-control-allow-credentials", "access-control-allow-methods", "server", "x-powered-by",
	"cache-control", "location", "origin", "host",
}

// EndpointKey names an endpoint a tool tested.
type EndpointKey struct{ Tool, Method, Path string }

// Proof is what a scan can show it looked at again. For a dynamic scan, not
// seeing a problem doesn't mean it is gone: the page may have been down, out of
// reach or behind a login that failed. The zero value proves nothing.
type Proof struct {
	// Complete: not truncated, and every actor used stayed signed in.
	Complete bool
	// Rules that ran to the end, by tool.
	Rules map[string]map[string]bool
	// Normal are the endpoints the egress proxy saw answer normally.
	Normal map[EndpointKey]bool
	// Params are the parameters it saw in the requests those answered: a page
	// fetched without the parameter says nothing about the parameter.
	Params map[EndpointKey]map[string]bool
	// Passed are the scenario assertions that held: rule id and assertion.
	Passed map[[2]string]bool
}

// Fixed reports whether not finding an issue again shows it was fixed.
func (p Proof) Fixed(tool, rule, method, path, param string) bool {
	if tool == ToolScenario {
		// Each scenario proves itself; another one's lost login doesn't matter.
		return p.Passed[[2]string{rule, param}]
	}
	k := EndpointKey{tool, method, path}
	return p.Complete && p.Rules[tool][rule] && p.Normal[k] && (param == "" || p.sent(k, rule, param))
}

// sent reports whether the tool sent the parameter to the endpoint. Every
// param is a request parameter's: the parsers leave out what passive rules put
// there (a header, a cookie). An active rule may have attacked a header or a
// part of the path too; nothing shows that, so such an issue stays open.
func (p Proof) sent(k EndpointKey, rule, param string) bool {
	if k.Tool == ToolZAP && rule == persistentXSS {
		// Found on the page that shows the text, with the parameter of the
		// request that stored it. The alert doesn't tell where that went (POST
		// /comments for GET /posts/7), so any endpoint counts.
		for at, params := range p.Params {
			if at.Tool == k.Tool && params[param] {
				return true
			}
		}
		return false
	}
	return p.Params[k][param]
}

const persistentXSS = "40014" // ZAP's

type ScenarioResult string

const (
	Passed       ScenarioResult = "passed"
	Violated     ScenarioResult = "violated"
	Inconclusive ScenarioResult = "inconclusive"
)

// Summary is scan.dast_summary.
type Summary struct {
	Requests  int64            `json:"requests"`
	Blocked   map[string]int64 `json:"blocked"`
	Endpoints int              `json:"endpoints"` // answered normally, methods counted apart
	// MinEndpoints is the target's threshold when the scan ran. A retest is
	// about one endpoint: MinEndpoints is 1, and Endpoints is 0 unless the
	// issue's rule was tested there again, with its parameter.
	MinEndpoints int               `json:"min_endpoints"`
	Auth         AuthState         `json:"auth"` // the worst of the actors used
	Truncated    *string           `json:"truncated"`
	Warnings     []string          `json:"warnings"`
	Scenarios    []ScenarioOutcome `json:"scenarios"`
}

type ScenarioOutcome struct {
	Key      string          `json:"key"`
	Version  int             `json:"version"`
	Result   ScenarioResult  `json:"result"`
	Reason   *string         `json:"reason"` // why it is inconclusive
	Asserts  []AssertOutcome `json:"asserts"`
	Leftover []string        `json:"leftover"` // teardown steps that failed
}

type AssertOutcome struct {
	ID     string         `json:"id"`
	Result ScenarioResult `json:"result"`
}

// GateProblem says why a scan with this status and summary can't pass the gate
// whatever it found; "" when it can, or when its status alone fails it. A scan
// that didn't look must never read as clean.
func GateProblem(status string, s *Summary) string {
	if status != "completed" && status != "partial" {
		return ""
	}
	if s == nil {
		return "truncated" // nothing shows that it looked at anything
	}
	if p := s.GateProblem(); p != "" {
		return p
	}
	if status == "partial" {
		return "tools" // what else makes a scan partial: a tool failed, or not all findings were kept
	}
	return ""
}

// GateProblem is the summary's part of the decision above.
func (s Summary) GateProblem() string {
	switch {
	case s.Truncated != nil:
		return "truncated"
	case s.Auth == AuthFailed || s.Auth == AuthLost:
		return "auth"
	// Nothing but errors and refusals isn't a scan, whatever the target's
	// minimum. A scenario may well expect only refusals.
	case s.Endpoints < s.MinEndpoints, s.Endpoints < 1 && len(s.Scenarios) == 0:
		return "coverage"
	case slices.ContainsFunc(s.Scenarios, func(o ScenarioOutcome) bool { return o.Result == Inconclusive }):
		return "inconclusive"
	}
	return ""
}

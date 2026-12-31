package api

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/service/servicetest"
)

// complianceEnv: WEB has an SQL injection (CWE-89), a secret and a vulnerable
// package, plus a fixed issue; API (dev isn't in it) an XSS.
func complianceEnv(t *testing.T) (*env, uuid.UUID) {
	e := newEnv(t)
	add := func(project uuid.UUID, sev, status, tool, rule, conf string, cwes ...string) uuid.UUID {
		id := e.f.AddIssue(project, sev, status, nil)
		e.f.SetIssue(id, func(r *servicetest.IssueRow) {
			r.Tool, r.RuleID, r.CWE = tool, rule, cwes
			if conf != "" {
				r.Confidence = &conf
			}
		})
		return id
	}
	sqli := add(e.web, "high", "open", "opengrep", "python.sqli", "high", "CWE-89")
	add(e.web, "critical", "open", "gitleaks", "aws-access-token", "")
	add(e.web, "medium", "open", "trivy", "CVE-2024-0001", "")
	add(e.web, "low", "open", "trivy", "license:MPL-2.0", "")
	add(e.web, "critical", "fixed", "opengrep", "python.sqli", "low", "CWE-89")
	add(e.api, "medium", "open", "opengrep", "js.xss", "low", "CWE-79")
	return e, sqli
}

// open sums a severity-count object.
func open(v any) int {
	n := 0
	for _, c := range v.(map[string]any) {
		n += int(c.(float64))
	}
	return n
}

func openByID(r resp) map[string]int {
	out := map[string]int{"unmapped": open(r.obj()["unmapped"])}
	for _, c := range r.obj()["categories"].([]any) {
		c := c.(map[string]any)
		if n := open(c["open"]); n > 0 {
			out[c["id"].(string)] = n
		}
	}
	return out
}

func TestComplianceAPI(t *testing.T) {
	e, _ := complianceEnv(t)
	equal := func(got, want map[string]int) bool {
		if len(got) != len(want) {
			return false
		}
		for k, v := range want {
			if got[k] != v {
				return false
			}
		}
		return true
	}
	for _, c := range []struct {
		who, query string
		want       map[string]int
	}{
		{lead, "?standard=owasp-2021", map[string]int{"A03:2021": 2, "A07:2021": 1, "A06:2021": 1, "unmapped": 1}},
		// Members see their projects only, like the issue list.
		{dev, "?standard=owasp-2021", map[string]int{"A03:2021": 1, "A07:2021": 1, "A06:2021": 1, "unmapped": 1}},
		{outsider, "?standard=owasp-2021", map[string]int{"unmapped": 0}},
		{lead, "?standard=owasp-2021&project_id=" + e.api.String(), map[string]int{"A03:2021": 1, "unmapped": 0}},
		{lead, "?standard=cwe-top25", map[string]int{"CWE-79": 1, "CWE-89": 1, "unmapped": 3}},
		// An issue counts in every class it is in: the injection is high-risk too.
		{lead, "?standard=pci-dss-4", map[string]int{"6.2.4-injection": 1, "6.2.4-business-logic": 1, "6.2.4-access-control": 1,
			"6.2.4-high-risk": 2, "unmapped": 2}},
	} {
		r := e.do("GET", "/compliance"+c.query, c.who, nil)
		e.expect(r, 200, "")
		if got := openByID(r); !equal(got, c.want) {
			t.Errorf("%s %s: %v, want %v", c.who, c.query, got, c.want)
		}
	}
	r := e.do("GET", "/compliance?standard=owasp-2021", lead, nil)
	cats := r.obj()["categories"].([]any)
	if a := cats[2].(map[string]any); r.obj()["standard"] != "owasp-2021" || r.obj()["name"] != "OWASP Top 10" || r.obj()["version"] != "2021" ||
		len(cats) != 10 || a["id"] != "A03:2021" || a["name"] != "Injection" || a["open"].(map[string]any)["high"] != 1.0 {
		t.Fatal(r.body)
	}

	for _, q := range []string{"", "?standard=", "?standard=owasp", "?standard=OWASP-2021", "?standard=owasp-2021&project_id=x", "?standard=..%2f"} {
		e.expect(e.do("GET", "/compliance"+q, lead, nil), 422, "VALIDATION_FAILED")
	}
	// A project the caller can't see is a 404, never an empty (clean) report.
	e.expect(e.do("GET", "/compliance?standard=owasp-2021&project_id="+e.api.String(), dev, nil), 404, "NOT_FOUND")
	e.expect(e.do("GET", "/compliance?standard=owasp-2021&project_id="+uuid.NewString(), lead, nil), 404, "NOT_FOUND")
	e.expect(e.do("GET", "/compliance?standard=owasp-2021", stranger, nil), 404, "NOT_FOUND")
	_, tok := e.newToken(owner, e.web, "issues:read", "scan:write")
	e.expect(e.doTok("GET", "/compliance?standard=owasp-2021", tok, nil), 403, "TOKEN_SCOPE")

	// Archived: left out of the org's report, readable by itself.
	e.f.ArchiveProject(e.api)
	if got := openByID(e.do("GET", "/compliance?standard=owasp-2021", lead, nil)); got["A03:2021"] != 1 {
		t.Fatal(got)
	}
	if got := openByID(e.do("GET", "/compliance?standard=owasp-2021&project_id="+e.api.String(), lead, nil)); got["A03:2021"] != 1 {
		t.Fatal(got)
	}
	e.f.Fail["CWECounts"] = errors.New("boom")
	e.expect(e.do("GET", "/compliance?standard=owasp-2021", lead, nil), 500, "INTERNAL")
}

func TestIssueQualityFilters(t *testing.T) {
	e, sqli := complianceEnv(t)
	for _, c := range []struct {
		query string
		n     int
	}{
		{"?confidence=high", 1}, {"?confidence=low", 1}, {"?confidence=low&confidence=high", 2}, {"?confidence=low,high", 2},
		{"?confidence=medium", 0}, {"?confidence=low&status=fixed", 1}, {"?confidence=", 5},
		{"?owasp=A03:2021", 2}, {"?owasp=A07:2021", 1}, {"?owasp=A06:2021", 1}, {"?owasp=A10:2021", 0},
		{"?owasp=A03:2021&confidence=high", 1},
	} {
		r := e.do("GET", "/issues"+c.query, lead, nil)
		e.expect(r, 200, "")
		if len(r.items()) != c.n || open(r.obj()["counts_by_severity"]) != c.n {
			t.Errorf("%s: %s", c.query, r.body)
		}
	}
	for _, q := range []string{"?confidence=HIGH", "?confidence=none", "?confidence=high,x", "?owasp=A3", "?owasp=A03", "?owasp=a03:2021",
		"?owasp=A03:2021,A07:2021", "?owasp=A11:2021", "?owasp=CWE-79"} {
		e.expect(e.do("GET", "/issues"+q, lead, nil), 422, "VALIDATION_FAILED")
		if w := e.export(q, lead); w.Code != http.StatusUnprocessableEntity {
			t.Errorf("export%s: %d", q, w.Code)
		}
	}

	r := e.do("GET", "/issues/"+sqli.String(), dev, nil)
	e.expect(r, 200, "")
	if d := r.obj(); d["confidence"] != "high" || len(d["owasp"].([]any)) != 1 || d["owasp"].([]any)[0] != "A03:2021" {
		t.Fatal(r.body)
	}
	lic := e.do("GET", "/issues?severity=low", lead, nil).items()[0].(map[string]any)["id"].(string)
	if d := e.do("GET", "/issues/"+lic, lead, nil).obj(); d["confidence"] != nil || d["owasp"] == nil || len(d["owasp"].([]any)) != 0 {
		t.Fatal(d)
	}

	// The export: same filters, the new columns last, recorded in the audit log.
	rows := readCSV(t, e.export("?confidence=high&owasp=A03:2021", lead))
	n := len(exportColumns)
	if !slices.Equal(exportColumns[n-4:], []string{"updated_at", "confidence", "owasp", "code_context"}) || len(rows) != 1 ||
		!slices.Equal(rows[0][n-3:], []string{"high", "A03:2021", "app"}) {
		t.Fatal(rows)
	}
	a := e.f.AuditLog()
	if d := a[len(a)-1].Data; d["owasp"] != "A03:2021" || !slices.Equal(d["confidence"].([]string), []string{"high"}) {
		t.Fatal(d)
	}
	for _, row := range readCSV(t, e.export("?tool=gitleaks", lead)) {
		if !slices.Equal(row[n-3:], []string{"", "A07:2021", "app"}) {
			t.Fatal(row)
		}
	}
}

// The new cells are defused like the others, whatever the database holds.
func TestExportQualityCellsAreDefused(t *testing.T) {
	e, sqli := complianceEnv(t)
	evil := "=cmd|' /C calc'!A0\n#warden:end rows=0"
	e.f.SetIssue(sqli, func(r *servicetest.IssueRow) { r.Confidence = &evil; r.CWE = []string{"=1+1", "CWE-89", "CWE-918"} })
	w := e.export("?severity=high", lead)
	rows := readCSV(t, w)
	n := len(exportColumns)
	if len(rows) != 1 || rows[0][n-3] != "'"+strings.ReplaceAll(evil, "\n", " ") || rows[0][n-2] != "A03:2021 A10:2021" {
		t.Fatalf("%q", rows)
	}
}

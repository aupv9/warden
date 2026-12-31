package results

import (
	"bytes"
	"encoding/json"
	"math"
	"regexp"
	"slices"
	"strings"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/scan/importer"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

// What a dynamic finding says was shaped by the target, and the report parsers
// differ. CleanDAST is the one place that makes a finding fit the database:
// one row the database refuses would lose the whole scan's results. Every
// string that leaves it has only "\n" line breaks, which screening relies on.

const (
	maxDASTRule  = 256
	maxDASTPath  = 1024     // bytes; dast.Template's own limit
	maxDASTParam = 256      // issue.http_param
	maxDASTIDs   = 50       // CWEs, CVEs
	maxEvidence  = 48 << 10 // JSON; the column allows 64 KiB, and screening may put longer text in
)

var (
	dastMethod = regexp.MustCompile(`^[A-Z]{1,16}$`)
	dastCWE    = regexp.MustCompile(`^CWE-[0-9]{1,6}$`)
	dastCVE    = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,10}$`)
)

// CleanDAST returns f with every text bounded and free of control characters,
// or ok false when it lacks what identifies an issue.
func CleanDAST(f dast.Finding) (_ dast.Finding, ok bool) {
	f.RuleID = importer.CleanLine(f.RuleID, maxDASTRule)
	if !dast.IsTool(f.Tool) || f.RuleID == "" || !dastMethod.MatchString(f.Method) || severity.Rank(f.Severity) == len(severity.All) {
		return dast.Finding{}, false
	}
	if f.SiteWide {
		f.Path = "/"
		f.URLCount = min(max(f.URLCount, 1), 1<<30)
	} else {
		f.URLCount = 0
	}
	if f.Path, ok = cleanDASTPath(f.Path); !ok {
		return dast.Finding{}, false
	}
	f.Param = importer.CleanLine(f.Param, maxDASTParam)
	if f.Title = importer.CleanLine(f.Title, sarif.MaxTitle); f.Title == "" {
		f.Title = f.RuleID
	}
	f.Description = importer.CleanText(f.Description, sarif.MaxText)
	f.Remediation = importer.CleanText(f.Remediation, sarif.MaxText)
	switch f.Confidence {
	case dast.High, dast.Medium, dast.Low:
	default:
		f.Confidence = dast.Low
	}
	f.CWE, f.CVE = cleanIDs(f.CWE, dastCWE), cleanIDs(f.CVE, dastCVE)
	f.Evidence = cleanEvidence(f.Evidence)
	return f, true
}

func cleanDASTPath(p string) (string, bool) {
	p = importer.CleanText(importer.CleanLine(p, maxDASTPath), maxDASTPath)
	return p, strings.HasPrefix(p, "/")
}

func cleanIDs(ids []string, format *regexp.Regexp) []string {
	out := []string{}
	for _, id := range ids {
		if id = strings.ToUpper(id); len(out) < maxDASTIDs && format.MatchString(id) && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// cleanEvidence keeps allow-listed headers and bounded texts. Evidence whose
// JSON is still too large is cut harder rather than refused.
func cleanEvidence(e *dast.Evidence) *dast.Evidence {
	if e == nil {
		return nil
	}
	for _, limit := range []int{dast.MaxEvidenceText, 512, 128, 32} {
		text := func(s string) string { return importer.CleanText(s, limit) }
		headers := func(in map[string]string) map[string]string {
			out := map[string]string{}
			for k, v := range in {
				if k = strings.ToLower(k); slices.Contains(dast.EvidenceHeaders, k) {
					out[k] = importer.CleanText(importer.CleanLine(v, limit), limit)
				}
			}
			return out
		}
		out := &dast.Evidence{
			URL: text(e.URL), RequestLine: text(e.RequestLine), RequestHeaders: headers(e.RequestHeaders),
			Attack: text(e.Attack), Match: text(e.Match), ResponseHeaders: headers(e.ResponseHeaders),
			Steps: []dast.StepEvidence{},
		}
		if e.Status >= 100 && e.Status <= 999 {
			out.Status = e.Status
		}
		for i, s := range e.Steps {
			if i == dast.MaxEvidenceSteps {
				break
			}
			out.Steps = append(out.Steps, dast.StepEvidence{ID: text(s.ID), Actor: text(s.Actor), Request: text(s.Request),
				Expected: text(s.Expected), Actual: text(s.Actual), OK: s.OK})
		}
		if JSONSize(out) <= maxEvidence {
			return out
		}
	}
	return nil
}

// JSONSize bounds the length of v as a jsonb column writes it: like this
// encoder without HTML escapes, plus a space after every ":" and ",".
func JSONSize(v any) int {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if enc.Encode(v) != nil {
		return math.MaxInt
	}
	return b.Len() + bytes.Count(b.Bytes(), []byte(",")) + bytes.Count(b.Bytes(), []byte(":"))
}

// cleanEndpoint: an endpoint of the proxy's report as dast_endpoint takes it.
func cleanEndpoint(e dast.Endpoint) (dast.Endpoint, bool) {
	p, ok := cleanDASTPath(e.Path)
	if !ok || !dastMethod.MatchString(e.Method) {
		return e, false
	}
	e.Path, e.Requests = p, max(e.Requests, 0)
	if e.Last < 0 || e.Last > 999 {
		e.Last = 0
	}
	return e, true
}

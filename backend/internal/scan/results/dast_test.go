package results

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/domain/issuestate"
	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/scan/importer"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

const shop = "(dast) shop"

func dynFinding(tool, rule, method, path, param string) dast.Finding {
	return dast.Finding{Tool: tool, RuleID: rule, Title: "t", Severity: severity.High, Confidence: dast.High, Method: method, Path: path, Param: param}
}

func dynIssue(f dast.Finding, st issuestate.Status) DASTIssue {
	fs, _ := FingerprintDAST(shop, []dast.Finding{f})
	return DASTIssue{ExistingIssue: ExistingIssue{ID: uuid.New(), Fingerprint: fs[0].Fingerprint, Tool: f.Tool, RuleID: f.RuleID,
		Status: st, Severity: f.Severity}, Method: f.Method, Path: f.Path, Param: f.Param, SiteWide: f.SiteWide}
}

func dynRuns(tools ...string) (out []sandbox.ToolRun) {
	for _, t := range tools {
		out = append(out, sandbox.ToolRun{Tool: t, Status: sandbox.Succeeded})
	}
	return out
}

// An issue is fixed only by a complete scan whose tool ran the rule and got a
// normal answer from the endpoint.
func TestDASTFixNeedsProof(t *testing.T) {
	xss := dynFinding("zap", "40012", "GET", "/search", "q")
	header := dynFinding("zap", "10038", "GET", "/", "")
	header.SiteWide, header.URLCount = true, 7
	good := func() dast.Proof {
		return dast.Proof{Complete: true, Rules: map[string]map[string]bool{"zap": {"40012": true, "10038": true}},
			Normal: NormalEndpoints([]dast.Endpoint{{Client: "zap", Method: "GET", Path: "/search", Normal: true}}),
			Params: SentParams([]dast.Endpoint{{Client: "zap", Method: "GET", Path: "/search", Normal: true, Params: []string{"q", "page"}}})}
	}
	without := func(e dast.Endpoint) func(*DASTPlanInput) {
		return func(in *DASTPlanInput) { in.Proof.Params = SentParams([]dast.Endpoint{e}) }
	}
	for name, c := range map[string]struct {
		weaken func(*DASTPlanInput)
		want   int
	}{
		"complete":          {func(*DASTPlanInput) {}, 2},
		"cut or signed out": {func(in *DASTPlanInput) { in.Proof.Complete = false }, 0},
		"no proof":          {func(in *DASTPlanInput) { in.Proof = dast.Proof{} }, 0},
		"rule didn't end":   {func(in *DASTPlanInput) { delete(in.Proof.Rules["zap"], "40012") }, 1},
		"endpoint down": {func(in *DASTPlanInput) {
			in.Proof.Normal = NormalEndpoints([]dast.Endpoint{{Client: "zap", Method: "GET", Path: "/search", Last: 503}})
		}, 0},
		"only the home page": {func(in *DASTPlanInput) {
			in.Proof.Normal = NormalEndpoints([]dast.Endpoint{{Client: "zap", Method: "GET", Path: "/", Normal: true}})
		}, 1},
		"another tool looked": {func(in *DASTPlanInput) {
			in.Proof.Normal = NormalEndpoints([]dast.Endpoint{{Client: "nuclei", Method: "GET", Path: "/search", Normal: true}})
		}, 0},
		"only POST answered": {func(in *DASTPlanInput) {
			in.Proof.Normal = NormalEndpoints([]dast.Endpoint{{Client: "zap", Method: "POST", Path: "/search", Normal: true}})
		}, 0},
		"parameter not sent": {without(dast.Endpoint{Client: "zap", Method: "GET", Path: "/search", Normal: true, Params: []string{"page"}}), 1},
		"parameter refused":  {without(dast.Endpoint{Client: "zap", Method: "GET", Path: "/search", Last: 403, Params: []string{"q"}}), 1},
		"parameter of POST":  {without(dast.Endpoint{Client: "zap", Method: "POST", Path: "/search", Normal: true, Params: []string{"q"}}), 1},
		"nuclei's parameter": {without(dast.Endpoint{Client: "nuclei", Method: "GET", Path: "/search", Normal: true, Params: []string{"q"}}), 1},
		"tool failed":        {func(in *DASTPlanInput) { in.Runs[0].Status = sandbox.Failed }, 0},
		"other tool":         {func(in *DASTPlanInput) { in.Runs = dynRuns("nuclei") }, 0},
	} {
		in := DASTPlanInput{ScanID: uuid.New(), Runs: dynRuns("zap"), Proof: good(), GuardRatio: 0.5,
			Existing: []DASTIssue{dynIssue(xss, issuestate.Open), dynIssue(header, issuestate.InProgress)}}
		c.weaken(&in)
		p, err := BuildDASTPlan(in)
		if err != nil || len(p.Fix) != c.want {
			t.Errorf("%s: fixed %d, want %d (%v)", name, len(p.Fix), c.want, err)
		}
	}
}

// A name that would only be a stored parameter's after cutting or cleaning it
// isn't that parameter.
func TestSentParams(t *testing.T) {
	long := strings.Repeat("a", 256)
	got := SentParams([]dast.Endpoint{
		{Client: "zap", Method: "GET", Path: "/a", Normal: true, Params: []string{"q", "", long, long + "b", "x\x00", " y", "z\u202e", "items[0].id"}},
		{Client: "zap", Method: "GET", Path: "/a", Normal: true, Params: []string{"other"}},
		{Client: "evil", Method: "GET", Path: "/a", Normal: true, Params: []string{"q"}},
		{Client: "zap", Method: "GET", Path: "no", Normal: true, Params: []string{"q"}},
	})
	want := map[dast.EndpointKey]map[string]bool{{Tool: "zap", Method: "GET", Path: "/a"}: {"q": true, long: true, "items[0].id": true, "other": true}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%v", got)
	}
}

func TestDASTPlanSightings(t *testing.T) {
	a, b, c, d := dynFinding("zap", "1", "GET", "/a", ""), dynFinding("zap", "1", "GET", "/b", ""), dynFinding("zap", "1", "GET", "/c", ""), dynFinding("zap", "1", "GET", "/d", "")
	existing := []DASTIssue{dynIssue(a, issuestate.Open), dynIssue(b, issuestate.Fixed), dynIssue(c, issuestate.RiskAccepted)}
	fs, _ := FingerprintDAST(shop, []dast.Finding{a, a, b, c, d, {Tool: "gitleaks", RuleID: "x", Method: "GET", Path: "/"}, dynFinding("nuclei", "1", "GET", "/a", "")})
	in := DASTPlanInput{ScanID: uuid.New(), Runs: dynRuns("zap"), Findings: fs, Existing: existing, GuardRatio: 0.5}
	p, err := BuildDASTPlan(in)
	if err != nil || len(p.New) != 1 || p.New[0].Path != "/d" || len(p.Seen) != 3 || p.Stats.Reopened != 1 || p.Stats.Total != 4 || p.ToolCounts["zap"] != 4 {
		t.Fatalf("%+v %v", p, err)
	}
	for _, s := range p.Seen {
		if s.Reopen != (s.Finding.Path == "/b") {
			t.Errorf("%s reopen %v", s.Finding.Path, s.Reopen)
		}
	}

	// A retest creates nothing and touches its one issue only.
	in.Retest = &existing[1].ID
	in.Proof = dast.Proof{Complete: true, Rules: map[string]map[string]bool{"zap": {"1": true}},
		Normal: map[dast.EndpointKey]bool{{Tool: "zap", Method: "GET", Path: "/a"}: true}}
	in.Findings = slices.DeleteFunc(slices.Clone(fs), func(f DASTFinding) bool { return f.Path == "/a" })
	p, err = BuildDASTPlan(in)
	if err != nil || len(p.New) != 0 || len(p.Fix) != 0 || len(p.Seen) != 1 || p.Seen[0].Issue.ID != existing[1].ID {
		t.Fatalf("retest: %+v %v", p, err)
	}

	in.Runs = dynRuns("trivy")
	if _, err := BuildDASTPlan(in); err == nil {
		t.Error("another kind's tool was accepted")
	}
	in.Runs = dynRuns("zap")
	in.Existing = []DASTIssue{{ExistingIssue: ExistingIssue{Tool: "trivy"}}}
	if _, err := BuildDASTPlan(in); err == nil {
		t.Error("another kind's issue was accepted")
	}
}

func TestDASTGuard(t *testing.T) {
	proof := dast.Proof{Complete: true, Rules: map[string]map[string]bool{"zap": {"1": true}}, Normal: map[dast.EndpointKey]bool{}}
	var existing []DASTIssue
	for i := range 6 {
		p := fmt.Sprintf("/p%c", 'a'+i)
		existing = append(existing, dynIssue(dynFinding("zap", "1", "GET", p, ""), issuestate.Open))
		proof.Normal[dast.EndpointKey{Tool: "zap", Method: "GET", Path: p}] = true
	}
	p, err := BuildDASTPlan(DASTPlanInput{ScanID: uuid.New(), Runs: dynRuns("zap"), Existing: existing, Proof: proof, GuardRatio: 0.5})
	if err != nil || len(p.Fix) != 0 || !p.NeedsConfirmation {
		t.Fatalf("%+v %v", p, err)
	}
}

// The other kinds' processor never takes a dynamic scan: it would fix what
// merely wasn't seen.
func TestProcessRefusesDAST(t *testing.T) {
	for _, in := range []Input{{Target: shop}, {Runs: dynRuns("nuclei")}} {
		if err := checkNotDAST(in); err == nil {
			t.Errorf("%+v accepted", in)
		}
	}
	if _, err := ProcessDAST(t.Context(), nil, DASTInput{Target: "ghcr.io/acme/api"}); err == nil {
		t.Error("an image's target accepted")
	}
}

// columnsOK checks what the database requires (migration 00017) and what the
// screening relies on. Postgres' length() counts characters.
func columnsOK(f dast.Finding) error {
	printable := func(what, s string, runes int, lines bool) error {
		if !utf8.ValidString(s) || utf8.RuneCountInString(s) > runes {
			return fmt.Errorf("%s: invalid UTF-8 or too long", what)
		}
		for _, r := range s {
			if unicode.IsControl(r) && !(lines && (r == '\n' || r == '\t')) || r == '\u2028' || r == '\u2029' {
				return fmt.Errorf("%s: %q", what, r)
			}
		}
		return nil
	}
	if !dastMethod.MatchString(f.Method) || !strings.HasPrefix(f.Path, "/") || f.RuleID == "" || f.Title == "" ||
		f.SiteWide != (f.URLCount >= 1) || !slices.Contains([]dast.Confidence{dast.High, dast.Medium, dast.Low}, f.Confidence) {
		return fmt.Errorf("identity: %+v", f)
	}
	for _, c := range []error{printable("path", f.Path, 1024, false), printable("param", f.Param, 256, false), printable("rule", f.RuleID, 256, false),
		printable("title", f.Title, sarif.MaxTitle, false), printable("description", f.Description, sarif.MaxText, true)} {
		if c != nil {
			return c
		}
	}
	if f.Evidence == nil {
		return nil
	}
	raw, err := json.Marshal(f.Evidence)
	if err != nil || JSONSize(f.Evidence) > maxEvidence || strings.Contains(string(raw), `\u0000`) || strings.Contains(string(raw), "null") && f.Evidence.Steps == nil {
		return fmt.Errorf("evidence: %d bytes, %v", len(raw), err)
	}
	for _, h := range []map[string]string{f.Evidence.RequestHeaders, f.Evidence.ResponseHeaders} {
		for k := range h {
			if !slices.Contains(dast.EvidenceHeaders, k) {
				return fmt.Errorf("header %q kept", k)
			}
		}
	}
	return printable("match", f.Evidence.Match, dast.MaxEvidenceText, true)
}

func TestCleanDASTHostile(t *testing.T) {
	f := dynFinding("zap", "1\x00", "GET", "/a\r\nb\u202e", "p\x1b[31m")
	f.Title, f.Description = strings.Repeat("\u00e9", 5000), "one\r\ntwo\u2028three\xff"
	f.Confidence, f.URLCount = "certain", 9
	f.CWE, f.CVE = []string{"cwe-79", "CWE-79", "CWE-x"}, []string{"CVE-2021-44228", "'; drop"}
	big := strings.Repeat("<\"&", 3000)
	f.Evidence = &dast.Evidence{URL: big, Match: big, Status: 1 << 30,
		RequestHeaders:  map[string]string{"Authorization": "x", "Cookie": "y", "Origin": "https://evil\r\nX: 1"},
		ResponseHeaders: map[string]string{"Set-Cookie": "z", "Server": "s"}}
	for range 500 {
		f.Evidence.Steps = append(f.Evidence.Steps, dast.StepEvidence{ID: big, Actor: big, Request: big, Expected: big, Actual: big})
	}
	c, ok := CleanDAST(f)
	if !ok {
		t.Fatal("dropped")
	}
	if err := columnsOK(c); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c.CWE, []string{"CWE-79"}) || !reflect.DeepEqual(c.CVE, []string{"CVE-2021-44228"}) || c.Confidence != dast.Low || c.URLCount != 0 {
		t.Errorf("%+v", c)
	}
	e := c.Evidence
	if e == nil {
		t.Fatal("evidence refused rather than cut")
	}
	if len(e.RequestHeaders) != 1 || len(e.ResponseHeaders) != 1 || strings.Contains(e.RequestHeaders["origin"], "\n") || e.Status != 0 || len(e.Steps) > dast.MaxEvidenceSteps {
		t.Errorf("evidence %+v %+v status %d, %d steps", e.RequestHeaders, e.ResponseHeaders, e.Status, len(e.Steps))
	}

	for name, change := range map[string]func(*dast.Finding){
		"tool":     func(f *dast.Finding) { f.Tool = "trivy" },
		"rule":     func(f *dast.Finding) { f.RuleID = "\x00" },
		"method":   func(f *dast.Finding) { f.Method = "get" },
		"severity": func(f *dast.Finding) { f.Severity = "catastrophic" },
		"path":     func(f *dast.Finding) { f.Path = "http://evil/" },
	} {
		f := dynFinding("zap", "1", "GET", "/", "")
		change(&f)
		if _, ok := CleanDAST(f); ok {
			t.Errorf("bad %s accepted", name)
		}
	}
}

// Whatever a report says, a cleaned finding fits its columns, cleaning it
// again changes nothing (its identity rests on that), and its strings are
// ones the screening counts lines of correctly.
func FuzzCleanDAST(f *testing.F) {
	f.Add("1", "GET", "/a", "q", "title", "text", "content-type", "match", 200, true)
	f.Add("x\u2028", "POST", "/\x00/\xff", " p ", "\r\n", "a\rb", "Cookie", "<\u202e>", -1, false)
	f.Add("r", "GET", "/ "+strings.Repeat("\u00e9", 600), "", "", "", "SERVER", strings.Repeat("\u20ac", 900), 99999, false)
	f.Fuzz(func(t *testing.T, rule, method, path, param, title, text, header, match string, n int, site bool) {
		in := dast.Finding{Tool: "zap", RuleID: rule, Method: method, Path: path, Param: param, Title: title, Description: text, Remediation: match,
			Severity: severity.Low, Confidence: dast.Confidence(title), SiteWide: site, URLCount: n, CWE: []string{text}, CVE: []string{match},
			Evidence: &dast.Evidence{URL: path, RequestLine: text, Attack: param, Match: match, Status: n,
				RequestHeaders: map[string]string{header: match}, ResponseHeaders: map[string]string{header: text},
				Steps: []dast.StepEvidence{{ID: title, Actor: rule, Request: path, Expected: text, Actual: match}}}}
		c, ok := CleanDAST(in)
		if !ok {
			return
		}
		if err := columnsOK(c); err != nil {
			t.Fatal(err)
		}
		again, ok := CleanDAST(c)
		if !ok || !reflect.DeepEqual(again, c) {
			t.Fatalf("not stable:\n%+v\n%+v", c, again)
		}
		e := c.Evidence
		strs := []string{c.RuleID, c.Title, c.Description, c.Remediation, c.Path, c.Param, e.URL, e.RequestLine, e.Attack, e.Match}
		s := importer.NewScreen(strs)
		if got, want := strings.Count(string(s.Bytes()), "\n"), len(strings.FieldsFunc(string(s.Bytes()), func(r rune) bool { return r == '\n' })); got < want {
			t.Fatalf("%d line breaks for %d lines", got, want)
		}
		if strings.ContainsAny(strings.Join(strs, ""), "\r\v\f\u0085\u2028\u2029") {
			t.Fatal("another kind of line break survived")
		}
	})
}

// Nuclei asks for thousands of paths no site has. A site that redirects the
// unknown must not look covered because of that.
func TestCleanEndpointsCoverage(t *testing.T) {
	probe := dast.Endpoint{Client: "nuclei", Method: "GET", Path: "/index.php", Last: 307, Requests: 1, Normal: true}
	page := dast.Endpoint{Client: "zap", Method: "GET", Path: "/items", Last: 200, Requests: 9, Normal: true}
	got := CleanEndpoints([]dast.Endpoint{probe, page})
	if len(got) != 2 || got[0].Normal || !got[1].Normal {
		t.Errorf("%+v", got)
	}
	// It still proves that Nuclei got an answer there.
	if n := NormalEndpoints([]dast.Endpoint{probe}); !n[dast.EndpointKey{Tool: "nuclei", Method: "GET", Path: "/index.php"}] {
		t.Error("no proof for nuclei", n)
	}
}

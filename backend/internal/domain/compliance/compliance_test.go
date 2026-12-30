package compliance

import (
	"slices"
	"strings"
	"testing"

	"github.com/aupv9/warden/backend/internal/domain/severity"
)

func ids(s *Standard, idx []int) string {
	var out []string
	for _, i := range idx {
		out = append(out, s.Categories[i].ID)
	}
	return strings.Join(out, " ")
}

// The official lists' sizes and a few entries of each, so an edit by accident
// fails here. (197 mappings: every category's List of Mapped CWEs.)
func TestOWASP2021List(t *testing.T) {
	s, _ := Get(OWASP2021)
	want := []struct {
		id, name string
		n        int
	}{
		{"A01:2021", "Broken Access Control", 34}, {"A02:2021", "Cryptographic Failures", 30}, {"A03:2021", "Injection", 33},
		{"A04:2021", "Insecure Design", 40}, {"A05:2021", "Security Misconfiguration", 20},
		{"A06:2021", "Vulnerable and Outdated Components", 3}, {"A07:2021", "Identification and Authentication Failures", 22},
		{"A08:2021", "Software and Data Integrity Failures", 10}, {"A09:2021", "Security Logging and Monitoring Failures", 4},
		{"A10:2021", "Server-Side Request Forgery (SSRF)", 1},
	}
	if !s.Official || s.Version != "2021" || len(s.Categories) != len(want) {
		t.Fatalf("%+v", s)
	}
	for i, w := range want {
		if c := s.Categories[i]; c.ID != w.id || c.Name != w.name || len(c.CWEs) != w.n || c.MinSeverity != "" {
			t.Errorf("%s %s: %d CWEs", c.ID, c.Name, len(c.CWEs))
		}
	}
	for cwe, want := range map[string]string{
		"CWE-89": "A03:2021", "CWE-79": "A03:2021", "CWE-22": "A01:2021", "CWE-352": "A01:2021", "CWE-327": "A02:2021",
		"CWE-611": "A05:2021", "CWE-502": "A08:2021", "CWE-798": "A07:2021", "CWE-532": "A09:2021", "CWE-918": "A10:2021",
		"CWE-1104": "A06:2021", "CWE-434": "A04:2021", "CWE-259": "A02:2021 A07:2021", // listed twice by OWASP
		"CWE-787": "", "CWE-99999": "", "cwe-89": "", "": "",
	} {
		if got := ids(s, s.Match([]string{cwe}, severity.Critical)); got != want {
			t.Errorf("%s: %q, want %q", cwe, got, want)
		}
	}
}

func TestCWETop25List(t *testing.T) {
	s, _ := Get(CWETop25)
	if !s.Official || s.Version != "2026" || len(s.Categories) != 25 {
		t.Fatalf("%+v", s)
	}
	for _, c := range s.Categories {
		if len(c.CWEs) != 1 || c.CWEs[0] != c.ID || c.Name == "" {
			t.Errorf("%+v", c)
		}
	}
	if a, b, z := s.Categories[0].ID, s.Categories[1].ID, s.Categories[24].ID; a != "CWE-79" || b != "CWE-78" || z != "CWE-98" {
		t.Error("not in rank order", a, b, z)
	}
}

// PCI DSS 6.2.4 is Warden's own mapping: its six attack classes, the last by
// severity.
func TestPCIDSS4Mapping(t *testing.T) {
	s, _ := Get(PCIDSS4)
	if s.Official || len(s.Categories) != 6 {
		t.Fatalf("%+v", s)
	}
	for _, c := range []struct {
		cwes string
		sev  severity.Severity
		want string
	}{
		{"CWE-89", severity.Medium, "6.2.4-injection"},
		{"CWE-89", severity.High, "6.2.4-injection 6.2.4-high-risk"},
		{"CWE-787", severity.Low, "6.2.4-data"},
		{"CWE-327", severity.Medium, "6.2.4-cryptography"},
		{"CWE-79", severity.Medium, "6.2.4-business-logic"}, // the requirement names XSS and CSRF there
		{"CWE-352", severity.Medium, "6.2.4-business-logic"},
		{"CWE-862", severity.Medium, "6.2.4-access-control"},
		{"", severity.Critical, "6.2.4-high-risk"},
		{"CWE-99999", severity.Medium, ""},
		{"CWE-89 CWE-22 CWE-564", severity.Info, "6.2.4-injection 6.2.4-data"},
	} {
		if got := ids(s, s.Match(strings.Fields(c.cwes), c.sev)); got != c.want {
			t.Errorf("%s %s: %q, want %q", c.cwes, c.sev, got, c.want)
		}
	}
	// The attack classes don't overlap: a CWE is in one of them.
	for cwe, idx := range s.byCWE {
		if len(idx) != 1 {
			t.Errorf("%s is in %s", cwe, ids(s, idx))
		}
	}
}

func TestEffectiveCWEsAndOWASP(t *testing.T) {
	for _, c := range []struct {
		tool, rule string
		cwes       []string
		want       string
	}{
		{"opengrep", "x", []string{"CWE-89", "CWE-564"}, "A03:2021"}, // once, though both are listed
		{"opengrep", "x", []string{"CWE-918", "CWE-89"}, "A03:2021 A10:2021"},
		{"opengrep", "x", nil, ""},
		{"gitleaks", "aws-access-token", nil, "A07:2021"},
		{"gitleaks", "org.x", []string{"CWE-798"}, "A07:2021"},
		{"trivy", "CVE-2024-0001", nil, "A06:2021"},
		{"trivy", "malicious:MAL-2024-1", nil, "A06:2021"},
		{"trivy", "license:GPL-3.0-only", nil, ""},
		{"checkov", "CKV_AWS_20", nil, "A05:2021"},
		{"external", "gitleaks", nil, ""},
		{"external", "license:x", []string{"CWE-79"}, "A03:2021"},
	} {
		got := OWASP(c.tool, c.rule, c.cwes)
		if got == nil || strings.Join(got, " ") != c.want {
			t.Errorf("%s %s %v: %v, want %q", c.tool, c.rule, c.cwes, got, c.want)
		}
	}
	// The input isn't changed, even with room behind it.
	in := append(make([]string, 0, 4), "CWE-1")
	if got := EffectiveCWEs("trivy", "CVE-1", in); !slices.Equal(got, []string{"CWE-1", ComponentCWE}) || in[:2][1] != "" {
		t.Fatal(got, in[:2])
	}
	for tool, implied := range map[string]string{"gitleaks": SecretCWE, "trivy": ComponentCWE, "checkov": MisconfigurationCWE} {
		if got := EffectiveCWEs(tool, "r", []string{implied}); len(got) != 1 {
			t.Errorf("%s: %v", tool, got)
		}
	}
}

func TestGetUnknown(t *testing.T) {
	for _, id := range []string{"", "owasp", "OWASP-2021", "../x"} {
		if s, ok := Get(id); ok || s != nil {
			t.Errorf("%q: %+v", id, s)
		}
	}
	s, _ := Get(OWASP2021)
	if _, ok := s.Category("A11:2021"); ok {
		t.Error("A11")
	}
	if c, ok := s.Category("A03:2021"); !ok || c.Name != "Injection" {
		t.Error(c)
	}
}

func TestParseRejects(t *testing.T) {
	std := func(cats string) string {
		return `{"standards":[{"id":"owasp-2021","name":"n","version":"1","mapping":"official","sources":["s"],"categories":` + cats + `}]}`
	}
	for name, doc := range map[string]string{
		"not json":         `{`,
		"unknown field":    `{"extra":1}`,
		"no standards":     `{}`,
		"only one":         std(`[{"id":"a","name":"n","cwes":[1]}]`),
		"no categories":    std(`[]`),
		"no name":          std(`[{"id":"a","cwes":[1]}]`),
		"bad id":           std(`[{"id":"a b","name":"n","cwes":[1]}]`),
		"repeated id":      std(`[{"id":"a","name":"n","cwes":[1]},{"id":"a","name":"n","cwes":[2]}]`),
		"nothing to match": std(`[{"id":"a","name":"n","cwes":[]}]`),
		"cwe twice":        std(`[{"id":"a","name":"n","cwes":[1,1]}]`),
		"cwe unsorted":     std(`[{"id":"a","name":"n","cwes":[2,1]}]`),
		"cwe zero":         std(`[{"id":"a","name":"n","cwes":[0]}]`),
		"unknown severity": std(`[{"id":"a","name":"n","min_severity":"HIGH"}]`),
		"bad mapping":      strings.Replace(std(`[{"id":"a","name":"n","cwes":[1]}]`), "official", "guess", 1),
	} {
		if _, err := parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if name != "only one" && name != "no standards" && strings.Contains(err.Error(), "no cwe-top25") {
			t.Errorf("%s: refused only for the missing standards", name)
		}
	}
}

// Package compliance maps findings to the categories of security standards by
// CWE: OWASP Top 10 2021, the CWE Top 25 and the attack classes of PCI DSS
// requirement 6.2.4. The lists are in standards.json, which says for each
// where it comes from and whether it is the publisher's or Warden's own.
//
// Mappings are applied when an issue is read, never stored: a new release's
// lists apply to every existing issue.
//
// Counting: a finding counts once in every category that one of its CWEs is
// listed in, so a standard's categories may add up to more than the findings
// there are, and once under "unmapped" when it is in none. No category is
// guessed from a related CWE (a parent or child of a listed one).
package compliance

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/aupv9/warden/backend/internal/domain/severity"
)

// Standard ids.
const (
	OWASP2021 = "owasp-2021"
	CWETop25  = "cwe-top25"
	PCIDSS4   = "pci-dss-4"
)

// Most scanners name no CWE, though what they look for is one kind of
// weakness. Their findings get that CWE on top of any they state (Warden's own
// reading). The three are in OWASP's lists for A07, A06 and A05:
//
//   - Gitleaks finds hard-coded credentials.
//   - A Trivy finding is a vulnerable (or malicious) component; a
//     license-policy one is no weakness.
//   - Checkov finds infrastructure misconfigurations.
//
// The store repeats EffectiveCWEs in SQL; an integration test compares them.
const (
	SecretCWE           = "CWE-798"  // Use of Hard-coded Credentials
	ComponentCWE        = "CWE-1035" // OWASP Top Ten 2017 A9, Using Components with Known Vulnerabilities
	MisconfigurationCWE = "CWE-16"   // Configuration
	// LicenseRulePrefix starts the rule id of a license-policy issue.
	LicenseRulePrefix = "license:"
)

// EffectiveCWEs returns the CWEs a finding of tool counts under: its own, and
// the one its tool implies. An imported finding (tool external) has only its
// own: what its tool looks for is not known.
func EffectiveCWEs(tool, ruleID string, cwes []string) []string {
	implied := ""
	switch tool {
	case "gitleaks":
		implied = SecretCWE
	case "trivy":
		if !strings.HasPrefix(ruleID, LicenseRulePrefix) {
			implied = ComponentCWE
		}
	case "checkov":
		implied = MisconfigurationCWE
	}
	out := slices.Clone(cwes)
	if implied != "" && !slices.Contains(out, implied) {
		out = append(out, implied)
	}
	return out
}

type Standard struct {
	ID         string
	Name       string
	Version    string
	Official   bool // the CWE lists are the publisher's, not Warden's
	Categories []Category
	byCWE      map[string][]int // CWE -> indexes in Categories, ascending
}

type Category struct {
	ID   string
	Name string
	// CWEs are "CWE-<n>", ascending.
	CWEs []string
	// MinSeverity: findings at least this severe are in the category whatever
	// their CWE; "" for none.
	MinSeverity severity.Severity
}

// Match returns the indexes in Categories, ascending, of the categories a
// finding with these (effective) CWEs and severity is in, each once.
func (s *Standard) Match(cwes []string, sev severity.Severity) []int {
	var out []int
	for _, c := range cwes {
		out = append(out, s.byCWE[c]...)
	}
	for i, c := range s.Categories {
		if c.MinSeverity != "" && severity.Rank(sev) <= severity.Rank(c.MinSeverity) {
			out = append(out, i)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Category returns the category with this id.
func (s *Standard) Category(id string) (Category, bool) {
	for _, c := range s.Categories {
		if c.ID == id {
			return c, true
		}
	}
	return Category{}, false
}

// Get returns the standard with this id. It is shared: don't change it.
func Get(id string) (*Standard, bool) {
	s, ok := standards[id]
	return s, ok
}

// OWASP returns the ids of the OWASP Top 10 2021 categories of a finding
// ("A03:2021"), in order, or an empty slice.
func OWASP(tool, ruleID string, cwes []string) []string {
	s := standards[OWASP2021]
	out := []string{}
	for _, i := range s.Match(EffectiveCWEs(tool, ruleID, cwes), "") {
		out = append(out, s.Categories[i].ID)
	}
	return out
}

//go:embed standards.json
var standardsJSON []byte

type file struct {
	Retrieved string `json:"retrieved"` // when the sources were read
	About     string `json:"about"`
	Standards []struct {
		ID         string   `json:"id"`
		Name       string   `json:"name"`
		Version    string   `json:"version"`
		Mapping    string   `json:"mapping"` // official or warden
		Sources    []string `json:"sources"`
		Notes      string   `json:"notes"`
		Categories []struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			CWEs        []int  `json:"cwes"`
			MinSeverity string `json:"min_severity"`
		} `json:"categories"`
	} `json:"standards"`
}

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.:-]{0,63}$`)

// parse reads and checks the file: known fields only, unique ids, and in each
// category CWEs in ascending order (so none twice) or a minimum severity.
func parse(b []byte) (map[string]*Standard, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var f file
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("compliance standards: %w", err)
	}
	out := map[string]*Standard{}
	for _, fs := range f.Standards {
		bad := func(format string, args ...any) error {
			return fmt.Errorf("compliance standards: %q: %s", fs.ID, fmt.Sprintf(format, args...))
		}
		if !idPattern.MatchString(fs.ID) || out[fs.ID] != nil {
			return nil, bad("bad or repeated id")
		}
		if fs.Name == "" || fs.Version == "" || len(fs.Sources) == 0 || (fs.Mapping != "official" && fs.Mapping != "warden") || len(fs.Categories) == 0 {
			return nil, bad("name, version, sources, mapping (official or warden) and categories are required")
		}
		s := &Standard{ID: fs.ID, Name: fs.Name, Version: fs.Version, Official: fs.Mapping == "official", byCWE: map[string][]int{}}
		for i, fc := range fs.Categories {
			if _, dup := s.Category(fc.ID); dup || !idPattern.MatchString(fc.ID) || fc.Name == "" {
				return nil, bad("category %q: bad or repeated id, or no name", fc.ID)
			}
			c := Category{ID: fc.ID, Name: fc.Name}
			if fc.MinSeverity != "" {
				c.MinSeverity = severity.Severity(fc.MinSeverity)
				if severity.Rank(c.MinSeverity) == len(severity.All) {
					return nil, bad("category %q: unknown severity %q", fc.ID, fc.MinSeverity)
				}
			}
			if len(fc.CWEs) == 0 && c.MinSeverity == "" {
				return nil, bad("category %q can match nothing", fc.ID)
			}
			last := 0
			for _, n := range fc.CWEs {
				if n <= last {
					return nil, bad("category %q: CWE %d is out of order", fc.ID, n)
				}
				last = n
				id := "CWE-" + strconv.Itoa(n)
				c.CWEs = append(c.CWEs, id)
				s.byCWE[id] = append(s.byCWE[id], i)
			}
			s.Categories = append(s.Categories, c)
		}
		out[s.ID] = s
	}
	for _, id := range []string{OWASP2021, CWETop25, PCIDSS4} {
		if out[id] == nil {
			return nil, fmt.Errorf("compliance standards: no %s", id)
		}
	}
	return out, nil
}

// Parsed once at start-up. The file is compiled in and its tests reject a bad
// edit, so the panic can't happen in a released binary.
var standards = func() map[string]*Standard {
	m, err := parse(standardsJSON)
	if err != nil {
		panic(err)
	}
	return m
}()

package zap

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

// rules.json is the one list of ZAP's scan rules: what a scan runs, how each
// result is rated, and why the others are off. The plan switches every rule
// off and turns on what is listed, so a rule a newer add-on brings does
// nothing until somebody has read what it sends.
//
//go:embed rules.json
var rulesJSON []byte

type ref struct {
	Name     string            `json:"name"`
	Severity severity.Severity `json:"severity"` // "": ZAP's own risk
}

type rule struct {
	ref
	// SiteWide: about the server's configuration. ZAP reports a sample of at
	// most five pages for such a rule, another one each time, so only
	// "the site has it" is stable.
	SiteWide bool `json:"site_wide"`
	// PrivateMatch: what matched is personal data or a credential itself.
	PrivateMatch bool     `json:"private_match"`
	CVE          []string `json:"cve"`
	// Refs are the alerts of one rule that are different problems, by the
	// number in ZAP's alertRef; their rule id is "<rule>-<ref>". Alerts not
	// listed (the same problem found in another way) keep the rule's id.
	Refs map[string]ref `json:"refs"`

	active bool
}

type table struct {
	Version string            `json:"version"`
	Source  string            `json:"source"`
	Rubric  map[string]string `json:"rubric"`
	Active  map[string]*rule  `json:"active"`
	Passive map[string]*rule  `json:"passive"`
	Off     map[string]string `json:"off"`
}

var ruleNumber = regexp.MustCompile(`^(0|[1-9][0-9]{0,6})$`)

func parseTable(b []byte) (*table, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var t table
	if err := dec.Decode(&t); err != nil {
		return nil, fmt.Errorf("zap rules: %w", err)
	}
	rated := func(s severity.Severity) bool { return s == "" || slices.Contains(severity.All, s) }
	seen := map[string]bool{}
	for _, m := range []map[string]*rule{t.Active, t.Passive} {
		for id, r := range m {
			if !ruleNumber.MatchString(id) || seen[id] || r == nil || r.Name == "" || !rated(r.Severity) {
				return nil, fmt.Errorf("zap rules: bad or duplicate rule %q", id)
			}
			seen[id] = true
			for n, a := range r.Refs {
				if !ruleNumber.MatchString(n) || a.Name == "" || !rated(a.Severity) {
					return nil, fmt.Errorf("zap rules: bad alert %s-%s", id, n)
				}
			}
		}
	}
	for id, why := range t.Off {
		if !ruleNumber.MatchString(id) || seen[id] || why == "" {
			return nil, fmt.Errorf("zap rules: bad or duplicate rule %q", id)
		}
	}
	if t.Version == "" || len(t.Active) == 0 || len(t.Passive) == 0 {
		return nil, fmt.Errorf("zap rules: empty table")
	}
	for _, r := range t.Active {
		r.active = true
	}
	return &t, nil
}

// Compiled in and tested, so it can't panic in a release.
var rules = func() *table {
	t, err := parseTable(rulesJSON)
	if err != nil {
		panic(err)
	}
	return t
}()

func (t *table) get(plugin string) *rule {
	if r := t.Active[plugin]; r != nil {
		return r
	}
	return t.Passive[plugin]
}

// split takes a rule id apart; plugin is "" for one the table doesn't have.
func (t *table) split(ruleID string) (plugin string, r *rule) {
	plugin, n, isRef := strings.Cut(ruleID, "-")
	r = t.get(plugin)
	if r == nil {
		return "", nil
	}
	if _, ok := r.Refs[n]; isRef && !ok {
		return "", nil
	}
	return plugin, r
}

// ids are the rule ids a plugin's findings can have.
func (t *table) ids(plugin string) []string {
	out := []string{plugin}
	for n := range t.get(plugin).Refs {
		out = append(out, plugin+"-"+n)
	}
	return out
}

// needs are the rules another one can't work without: persistent XSS stores
// markers with the first, crawls with the second and looks with the third.
var needs = map[string][]string{"40014": {"40016", "40017"}}

// policy lists rules the way both passiveScan-config and activeScan take them.
func policy(m map[string]*rule, only []string) []map[string]any {
	ids := make([]int, 0, len(m))
	for id := range m {
		if only == nil || slices.Contains(only, id) {
			n, _ := strconv.Atoi(id)
			ids = append(ids, n)
		}
	}
	slices.Sort(ids)
	out := make([]map[string]any, 0, len(ids))
	for _, n := range ids {
		r := map[string]any{"id": n, "name": m[strconv.Itoa(n)].Name, "threshold": "medium"}
		if m[strconv.Itoa(n)].active {
			r["strength"] = "medium"
		}
		out = append(out, r)
	}
	return out
}

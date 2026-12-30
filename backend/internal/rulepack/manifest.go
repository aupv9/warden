// Package rulepack describes the Opengrep rules in the offline mirror. The
// mirror's build writes the manifest next to the rules directory (never in it:
// Opengrep would read it as a config); the worker reads it to tell which
// languages a scan covered.
package rulepack

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// ManifestFile is the manifest's name in the mirror's opengrep directory.
const ManifestFile = "manifest.json"

const maxManifest = 8 << 20

// Manifest is what the mirror's Opengrep rules hold.
type Manifest struct {
	// Version changes whenever a rule does.
	Version string `json:"version"`
	// Languages: rules per language, by Opengrep's canonical language name
	// (java, csharp, javascript, …). A rule of several languages counts in each.
	Languages map[string]int `json:"languages"`
	// Rules by id as findings carry it (sarif.normalizeRuleID applied).
	Rules map[string]Rule `json:"rules"`
}

// Rule is one rule of the pack.
type Rule struct {
	// Confidence is high, medium or low; "" when the rule states none.
	Confidence string   `json:"confidence,omitempty"`
	Languages  []string `json:"languages"`
}

// Load reads a manifest.
func Load(path string) (*Manifest, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxManifest+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxManifest {
		return nil, errors.New("rule manifest too large")
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("rule manifest: %w", err)
	}
	if m.Version == "" || len(m.Languages) == 0 || len(m.Rules) == 0 {
		return nil, errors.New("rule manifest: no version, languages or rules")
	}
	return &m, nil
}

// Table lists the rules per language, for a log.
func (m *Manifest) Table() string {
	var b strings.Builder
	fmt.Fprintf(&b, "    %d Opengrep rules, version %.16s\n", len(m.Rules), m.Version)
	for _, l := range sortedKeys(m.Languages) {
		fmt.Fprintf(&b, "    %-14s %4d\n", l, m.Languages[l])
	}
	return b.String()
}

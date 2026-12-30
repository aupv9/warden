package rulepack

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
)

const maxSARIF = 256 << 20

// FileRuleIDs returns the ids in a rule file at the root of a rules directory,
// as findings carry them, or why Opengrep wouldn't take the file.
func FileRuleIDs(file string) ([]string, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	rules, bad, err := parseRules(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	var ids []string
	for i, r := range rules {
		if bad[i] != nil {
			return nil, fmt.Errorf("%s: rule %q: %w", file, r.id, bad[i])
		}
		ids = append(ids, r.id)
	}
	return ids, nil
}

// CheckLoaded reports the rules an Opengrep run didn't load. Opengrep drops a
// rule it can't compile, says so in a notification and exits 0, so without
// this a broken rule looks like one that found nothing. The SARIF lists every
// rule that did load, whatever was scanned. want are the ids as findings
// carry them.
func CheckLoaded(sarifFile string, want []string) error {
	f, err := os.Open(sarifFile)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSARIF+1))
	if err != nil {
		return err
	}
	if len(data) > maxSARIF {
		return errors.New("SARIF too large")
	}
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Invocations []struct {
				Notifications []struct {
					Descriptor struct {
						ID string `json:"id"`
					} `json:"descriptor"`
					Message struct {
						Text string `json:"text"`
					} `json:"message"`
				} `json:"toolExecutionNotifications"`
			} `json:"invocations"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("SARIF: %w", err)
	}
	loaded := map[string]bool{}
	var problems []string
	for _, r := range doc.Runs {
		for _, x := range r.Tool.Driver.Rules {
			// Opengrep prefixes the rules directory: "data.rules." here.
			if _, id, ok := strings.Cut(x.ID, "rules."); ok {
				loaded[id] = true
			}
		}
		for _, inv := range r.Invocations {
			for _, n := range inv.Notifications {
				// "Rule parse error", "Incompatible rule", "InvalidRuleSchemaError",
				// "UnknownLanguageError": all about rules, not about scanned files.
				id := strings.ToLower(n.Descriptor.ID)
				if strings.Contains(id, "rule") || strings.Contains(id, "language") {
					problems = append(problems, clip(strings.Join(strings.Fields(n.Message.Text), " ")))
				}
			}
		}
	}
	var missing []string
	for _, id := range want {
		if !loaded[id] {
			missing = append(missing, id)
		}
	}
	if len(missing) == 0 && len(problems) == 0 {
		return nil
	}
	slices.Sort(missing)
	const most = 20
	return fmt.Errorf("%d of %d rules did not load: %s; Opengrep reported %d rule errors: %s", len(missing), len(want),
		strings.Join(missing[:min(most, len(missing))], ", "), len(problems), strings.Join(problems[:min(most, len(problems))], " | "))
}

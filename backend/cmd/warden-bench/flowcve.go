package main

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

func isHigh(f sarif.Finding) bool { return severity.Rank(f.Severity) <= severity.Rank(severity.High) }

// cveRun is one data set after Opengrep's scan of the labelled files.
type cveRun struct {
	name, language string
	cves           []*cve // labels resolved
	spans          map[string]scopes
	findings       []sarif.Finding
}

// flowOptions: which part of the data sets Joern scans.
type flowOptions struct {
	limit         int // CVEs per data set, 0 for all
	shard, shards int
	fetchCache    string
}

// flowCVE is one CVE under Joern. The numbers of all three
// (Opengrep, Joern, both) are over the same CVEs and versions.
type flowCVE struct {
	ID     string           `json:"id"`
	CVE    string           `json:"cve"`
	CWE    int              `json:"cwe"`
	Status string           `json:"status"`                 // of the vulnerable version's scan
	Fixed  string           `json:"fixed_status,omitempty"` // of the fixed version's
	Lost   []string         `json:"labels_not_in_graph,omitempty"`
	Before map[string]flowV `json:"vulnerable"`
	After  map[string]flowV `json:"patched,omitempty"`
}

// flowV is a verdict by the data set's own rule for a hit, and by the wider one
// that takes any step of a finding's flow. In Java they are the same.
type flowV struct {
	verdict
	Step bool `json:"found_at_a_step"`
}

// The three rows of every table: the last is what a scan with both tools gives.
const rowBoth = "both"

var flowRows = []string{toolOpengrep, toolJoern, rowBoth}

var rowNames = map[string]string{toolOpengrep: "Opengrep", toolJoern: "Joern", rowBoth: "both"}

type flowScore struct {
	Name       string    `json:"name"`
	CVEs       []flowCVE `json:"cves"`
	NotScanned int       `json:"not_scanned"` // not tried yet, or not fetched
	// FixedNotScanned: CVEs in the numbers whose fixed version isn't.
	FixedNotScanned int                    `json:"fixed_not_scanned"`
	Scores          map[string]*rowSum     `json:"scores"`
	Boards          map[string]*groupScore `json:"-"`
	Feasible        feasibility            `json:"feasibility"`
}

// rowSum: the headline rule is the tally, Step the wider one.
type rowSum struct {
	tally
	High int   `json:"found_high"`
	Step tally `json:"any_step"`
}

// runFlowCVE scans every CVE's project whole, at both versions, and scores Joern
// alone and with Opengrep. The vulnerable versions come first, in random order.
func runFlowCVE(ctx context.Context, s *flowScanner, runs []*cveRun, o flowOptions) ([]*flowScore, error) {
	type side struct {
		run     *cveRun
		c       *cve
		patched bool
	}
	var sides []side
	for _, r := range runs {
		cves := slices.Clone(r.cves)
		slices.SortFunc(cves, func(a, b *cve) int { return byHash(a.ID, b.ID) })
		if o.limit > 0 {
			cves = cves[:min(o.limit, len(cves))]
		}
		// After the limit: which ones are left out is known only once their labelled
		// files were fetched, and the sample mustn't depend on that.
		cves = slices.DeleteFunc(cves, func(c *cve) bool { return c.Skip != "" })
		if flowExt[r.language] == "" {
			return nil, fmt.Errorf("%s: joern has no rules for %q", r.name, r.language)
		}
		for _, c := range cves {
			sides = append(sides, side{r, c, false})
			if c.Patched != nil {
				sides = append(sides, side{r, c, true})
			}
		}
	}
	slices.SortStableFunc(sides, func(a, b side) int {
		if a.patched != b.patched {
			if b.patched {
				return -1
			}
			return 1
		}
		return byHash(a.c.ID, b.c.ID)
	})
	var jobs []flowJob
	for _, x := range sides {
		src, what := x.c.Vulnerable, "vulnerable"
		if x.patched {
			src, what = *x.c.Patched, "fixed"
		}
		jobs = append(jobs, projectJob(x.run.name+" "+x.c.ID+" "+what, src, flowExt[x.run.language], o.fetchCache))
	}
	if o.shards > 1 {
		// By version, not by CVE: two CVEs with the same version are in one shard.
		mine := jobs[:0:0]
		var kept []side
		for i, j := range jobs {
			if shardOf(j.Code, o.shards) == o.shard-1 {
				mine, kept = append(mine, j), append(kept, sides[i])
			}
		}
		jobs, sides = mine, kept
	}
	results, err := s.scanAll(ctx, jobs)
	if err != nil {
		return nil, err
	}
	before, after := map[*cve]*flowResult{}, map[*cve]*flowResult{}
	perSet := map[*cveRun][]*flowResult{}
	for i, x := range sides {
		perSet[x.run] = append(perSet[x.run], results[i])
		if x.patched {
			after[x.c] = results[i]
		} else {
			before[x.c] = results[i]
		}
	}
	var out []*flowScore
	for _, r := range runs {
		sc := scoreFlow(r, before, after)
		sc.Feasible = summarize(r.name, perSet[r])
		out = append(out, sc)
	}
	return out, nil
}

func shardOf(code string, n int) int {
	h := 0
	for _, c := range []byte(code) {
		h = (h*31 + int(c)) % 1_000_003
	}
	return h % n
}

// scoreFlow judges the CVEs whose vulnerable version Joern was run on. A scan
// that ran out of time or memory finds nothing, which is a miss of Joern's; a
// project that couldn't be fetched is in none of the numbers.
func scoreFlow(r *cveRun, before, after map[*cve]*flowResult) *flowScore {
	sc := &flowScore{Name: r.name, CVEs: []flowCVE{}, Scores: map[string]*rowSum{}, Boards: map[string]*groupScore{}}
	for _, row := range flowRows {
		sc.Scores[row] = &rowSum{}
		sc.Boards[row] = &groupScore{Name: r.name + flowSuffix, Language: r.language, Gated: true, Classes: map[string]*tally{}, Missed: []string{}, FalseAlarms: []string{}}
	}
	for _, c := range r.cves {
		if c.Skip != "" {
			continue
		}
		res := before[c]
		if res == nil {
			sc.NotScanned++
			continue
		}
		x := flowCVE{ID: c.ID, CVE: c.CVE, CWE: c.CWE, Status: res.Status}
		for _, f := range c.files() {
			if res.Notes.lost(f) {
				x.Lost = append(x.Lost, f)
			}
		}
		judge := func(res *flowResult, side string) map[string]flowV {
			prefix := c.prefix(r.name, side)
			joern := moved(res.Findings, func(p string) (string, bool) { return prefix + p, true })
			out := map[string]flowV{}
			atStep := func(fs []sarif.Finding) bool {
				return slices.ContainsFunc(fs, func(f sarif.Finding) bool {
					return anyCWE(f.CWE, accepted[c.Class]) && c.at(f, f.FilePath, r.spans, prefix, true)
				})
			}
			for row, fs := range map[string][]sarif.Finding{toolOpengrep: r.findings, toolJoern: joern, rowBoth: slices.Concat(r.findings, joern)} {
				out[row] = flowV{c.judge(fs, r.spans, prefix), atStep(fs)}
			}
			return out
		}
		x.Before = judge(res, "vulnerable")
		if c.Patched != nil && after[c] != nil {
			x.Fixed, x.After = after[c].Status, judge(after[c], "patched")
		} else if c.Patched != nil {
			sc.FixedNotScanned++
		}
		sc.CVEs = append(sc.CVEs, x)
		for _, row := range flowRows {
			s, g := sc.Scores[row], sc.Boards[row]
			class := g.Classes[c.Class]
			if class == nil {
				class = &tally{}
				g.Classes[c.Class] = class
			}
			add := func(vulnerable bool, v flowV) {
				s.add(vulnerable, v.Found)
				s.Step.add(vulnerable, v.Step)
				g.Total.add(vulnerable, v.Found)
				class.add(vulnerable, v.Found)
			}
			v := x.Before[row]
			add(true, v)
			if v.High {
				s.High++
			}
			if !v.Found {
				g.Missed = append(g.Missed, c.ID)
			}
			if x.After != nil {
				add(false, x.After[row])
				if x.After[row].Found {
					g.FalseAlarms = append(g.FalseAlarms, c.ID)
				}
			}
		}
	}
	return sc
}

// markdownFlowCVE is the results as tables. A part of a data set says so.
func markdownFlowCVE(scores []*flowScore, misses map[string]map[string]string) string {
	var b strings.Builder
	b.WriteString("| Data set | Tools | CVEs | Found | Found, High or above | Fixed versions | Still flagged | Recall | FPR | Precision | Found, any step of a flow | Still flagged, any step |\n")
	b.WriteString("|---|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|\n")
	for _, s := range scores {
		for _, row := range flowRows {
			r := s.Scores[row]
			m := toMetrics(r.tally)
			fmt.Fprintf(&b, "| %s | %s | %d | %d | %d | %d | %d | %s | %s | %s | %d | %d |\n", s.Name, rowNames[row], r.TP+r.FN, r.TP, r.High, r.FP+r.TN, r.FP,
				show(m.Recall), show(m.FPR), show(m.Precision), r.Step.TP, r.Step.FP)
		}
	}
	b.WriteString("\n")
	var fs []feasibility
	for _, s := range scores {
		fs = append(fs, s.Feasible)
	}
	b.WriteString(markdownFeasibility(fs))
	for _, s := range scores {
		noReport, lost, added := 0, 0, 0
		by := map[string][2]int{}
		for _, c := range s.CVEs {
			if c.Status != flowOK && c.Status != flowIncomplete {
				noReport++
			} else if len(c.Lost) > 0 {
				lost++
			}
			if c.Before[toolOpengrep].Found {
				continue
			}
			n := by[misses[s.Name][c.CVE]]
			n[1]++
			if c.Before[toolJoern].Found {
				added++
				n[0]++
			}
			by[misses[s.Name][c.CVE]] = n
		}
		fmt.Fprintf(&b, "\n%s: Joern finds %d CVEs that Opengrep misses.", s.Name, added)
		if misses[s.Name] != nil { // nobody has read the misses of the others
			var parts []string
			for _, m := range missReasons {
				if n := by[m.key]; n[1] > 0 {
					parts = append(parts, fmt.Sprintf("`%s` %d of %d", m.key, n[0], n[1]))
				}
			}
			if len(parts) > 0 {
				b.WriteString(" By why Opengrep misses them: " + strings.Join(parts, ", ") + ".")
			}
		}
		if noReport > 0 {
			fmt.Fprintf(&b, " %d vulnerable versions have no report from Joern and count as missed by it.", noReport)
		}
		if lost > 0 {
			fmt.Fprintf(&b, " In %d a labelled file isn't in Joern's graph.", lost)
		}
		if s.NotScanned > 0 {
			fmt.Fprintf(&b, " **%d CVEs aren't in these numbers: not scanned yet, or not fetched.**", s.NotScanned)
		}
		if s.FixedNotScanned > 0 {
			fmt.Fprintf(&b, " **Of %d only the vulnerable version is, so the false positives are too low.**", s.FixedNotScanned)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// whole: Joern was run on every version, so the numbers can be compared with the
// thresholds. One in twenty may be missing: repositories disappear.
func (s *flowScore) whole() bool {
	return len(s.CVEs) > 0 && (s.NotScanned+s.FixedNotScanned)*20 <= len(s.CVEs)
}

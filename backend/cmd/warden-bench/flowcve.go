package main

import (
	"context"
	"fmt"
	"math"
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
	sample         []*cve // see draw
	spans          map[string]scopes
	findings       []sarif.Finding
}

// draw takes the sample of a data set: the first ones by hash that the data set
// has labels and a version for. What is found out later, such as a repository
// that is gone, doesn't change it.
func draw(set string, cves []*cve) []*cve {
	out := slices.DeleteFunc(slices.Clone(cves), func(c *cve) bool { return c.Skip != "" })
	slices.SortFunc(out, func(a, b *cve) int { return byHash(a.ID, b.ID) })
	return out[:min(flowSample[set], len(out))]
}

// flowOptions: which part of the data sets Joern scans.
type flowOptions struct {
	sample        bool
	shard, shards int
	fetchCache    string
}

// flowCVE is one CVE under Joern. The numbers of all three (Opengrep, Joern,
// both) are over the same CVEs and versions.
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

// hit: by either rule.
func (v flowV) hit() bool { return v.Found || v.Step }

// The three rows of every table: the last is what a scan with both tools gives.
const rowBoth = "both"

var flowRows = []string{toolOpengrep, toolJoern, rowBoth}

var rowNames = map[string]string{toolOpengrep: "Opengrep", toolJoern: "Joern", rowBoth: "both"}

type flowScore struct {
	Name       string    `json:"name"`
	Sampled    bool      `json:"sampled"`
	Population int       `json:"population"` // CVEs that can be scored, of which these are a part
	CVEs       []flowCVE `json:"cves"`
	NotScanned int       `json:"not_scanned"` // not tried yet, or not fetched
	// FixedNotScanned: Joern hit the vulnerable version, and there is no scan of
	// the fixed one yet. FixedAssumed: it didn't, so the fixed one wasn't scanned
	// and counts as not flagged by Joern.
	FixedNotScanned int                    `json:"fixed_not_scanned"`
	FixedAssumed    int                    `json:"fixed_assumed_clean"`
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

// flowSide is a version of a CVE's code that Joern gets.
type flowSide struct {
	run     *cveRun
	c       *cve
	patched bool
}

func (x flowSide) job(cache string) flowJob {
	src, what := x.c.Vulnerable, "vulnerable"
	if x.patched {
		src, what = *x.c.Patched, "fixed"
	}
	return projectJob(x.run.name+" "+x.c.ID+" "+what, src, flowExt[x.run.language], cache)
}

// flowSides are the CVEs' vulnerable versions, and with fixed also the fixed
// ones after them, each in random order.
func flowSides(runs []*cveRun, sample, fixed bool) (out []flowSide, err error) {
	for _, patched := range []bool{false, true}[:map[bool]int{false: 1, true: 2}[fixed]] {
		var part []flowSide
		for _, r := range runs {
			if flowExt[r.language] == "" {
				return nil, fmt.Errorf("%s: joern has no rules for %q", r.name, r.language)
			}
			for _, c := range r.scored(sample) {
				if !patched || c.Patched != nil {
					part = append(part, flowSide{r, c, patched})
				}
			}
		}
		slices.SortStableFunc(part, func(a, b flowSide) int { return byHash(a.c.ID, b.c.ID) })
		out = append(out, part...)
	}
	return out, nil
}

// scored are the CVEs that count, of the sample or of all.
func (r *cveRun) scored(sample bool) []*cve {
	return slices.DeleteFunc(slices.Clone(r.cves), func(c *cve) bool { return c.Skip != "" || sample && !slices.Contains(r.sample, c) })
}

// runFlowCVE scans the vulnerable projects whole and scores Joern alone and with
// Opengrep. A fixed version is scanned where Joern hit the vulnerable one: only
// there can the question be whether it still does. (It could also flag a fixed
// version alone; that isn't seen, unless there is a scan of it from before.)
func runFlowCVE(ctx context.Context, s *flowScanner, runs []*cveRun, o flowOptions) ([]*flowScore, error) {
	sides, err := flowSides(runs, o.sample, false)
	if err != nil {
		return nil, err
	}
	res := map[*cve]*flowResult{}
	fixed := map[*cve]*flowResult{}
	perSet := map[*cveRun][]*flowResult{}
	scan := func(sides []flowSide, to map[*cve]*flowResult) error {
		jobs := make([]flowJob, len(sides))
		for i, x := range sides {
			jobs[i] = x.job(o.fetchCache)
		}
		got, err := s.scanAll(ctx, jobs)
		for i, r := range got {
			to[sides[i].c] = r
			perSet[sides[i].run] = append(perSet[sides[i].run], r)
		}
		return err
	}
	if err := scan(sides, res); err != nil {
		return nil, err
	}
	vulnerableLeft := s.left
	var again []flowSide
	for _, x := range sides {
		if x.c.Patched == nil || res[x.c] == nil {
			continue
		}
		y := flowSide{x.run, x.c, true}
		if x.run.judge(x.c, res[x.c], "vulnerable")[toolJoern].hit() {
			again = append(again, y)
		} else if r := s.load(y.job(o.fetchCache)); r != nil {
			fixed[x.c] = r
		}
	}
	if s.max >= 0 {
		s.max = max(0, s.max-s.made)
	}
	if err := scan(again, fixed); err != nil {
		return nil, err
	}
	s.left += vulnerableLeft
	var out []*flowScore
	for _, r := range runs {
		sc := scoreFlow(r, o.sample, res, fixed)
		sc.Feasible = summarize(r.name, perSet[r])
		out = append(out, sc)
	}
	return out, nil
}

// scanFlowCVE makes the scans of both versions of every CVE and scores nothing:
// one machine's part of the work, before anything is known to be a hit.
func scanFlowCVE(ctx context.Context, s *flowScanner, runs []*cveRun, o flowOptions) ([]feasibility, error) {
	sides, err := flowSides(runs, o.sample, true)
	if err != nil {
		return nil, err
	}
	var jobs []flowJob
	var mine []flowSide
	for _, x := range sides {
		// By version, not by CVE: two CVEs with the same version are in one shard.
		if j := x.job(o.fetchCache); shardOf(j.Code, o.shards) == o.shard-1 {
			jobs, mine = append(jobs, j), append(mine, x)
		}
	}
	got, err := s.scanAll(ctx, jobs)
	if err != nil {
		return nil, err
	}
	var out []feasibility
	for _, r := range runs {
		var part []*flowResult
		for i, x := range mine {
			if x.run == r {
				part = append(part, got[i])
			}
		}
		out = append(out, summarize(r.name, part))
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

// judge is what Opengrep, Joern and both say of one version of a CVE's code. A
// nil result is a version that Joern has nothing to say about.
func (r *cveRun) judge(c *cve, res *flowResult, side string) map[string]flowV {
	prefix := c.prefix(r.name, side)
	var joern []sarif.Finding
	if res != nil {
		joern = moved(res.Findings, func(p string) (string, bool) { return prefix + p, true })
	}
	out := map[string]flowV{}
	for row, fs := range map[string][]sarif.Finding{toolOpengrep: r.findings, toolJoern: joern, rowBoth: slices.Concat(r.findings, joern)} {
		step := slices.ContainsFunc(fs, func(f sarif.Finding) bool {
			return anyCWE(f.CWE, accepted[c.Class]) && c.at(f, f.FilePath, r.spans, prefix, true)
		})
		out[row] = flowV{c.judge(fs, r.spans, prefix), step}
	}
	return out
}

// scoreFlow judges the CVEs whose vulnerable version Joern was run on. A scan
// that ran out of time or memory finds nothing, which is a miss of Joern's; a
// project that couldn't be fetched is in none of the numbers.
func scoreFlow(r *cveRun, sample bool, before, after map[*cve]*flowResult) *flowScore {
	cves := r.scored(sample)
	sc := &flowScore{Name: r.name, Sampled: sample, Population: len(r.scored(false)), CVEs: []flowCVE{}, Scores: map[string]*rowSum{}, Boards: map[string]*groupScore{}}
	for _, row := range flowRows {
		sc.Scores[row] = &rowSum{}
		sc.Boards[row] = &groupScore{Name: r.name + flowSuffix, Language: r.language, Gated: true, Classes: map[string]*tally{}, Missed: []string{}, FalseAlarms: []string{}}
	}
	for _, c := range cves {
		res := before[c]
		if res == nil {
			sc.NotScanned++
			continue
		}
		x := flowCVE{ID: c.ID, CVE: c.CVE, CWE: c.CWE, Status: res.Status, Before: r.judge(c, res, "vulnerable")}
		for _, f := range c.files() {
			if res.Notes.lost(f) {
				x.Lost = append(x.Lost, f)
			}
		}
		switch fixed := after[c]; {
		case c.Patched == nil:
		case fixed != nil:
			x.Fixed, x.After = fixed.Status, r.judge(c, fixed, "patched")
		case x.Before[toolJoern].hit():
			sc.FixedNotScanned++
		default:
			sc.FixedAssumed++
			x.Fixed, x.After = "not scanned", r.judge(c, nil, "patched")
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
	b.WriteString("| Data set | Tools | CVEs | Found | Found, High or above | Fixed versions | Still flagged | Recall (95% interval) | FPR | Precision | Found, any step of a flow | Still flagged, any step |\n")
	b.WriteString("|---|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|\n")
	for _, s := range scores {
		for _, row := range flowRows {
			r := s.Scores[row]
			m := toMetrics(r.tally)
			fmt.Fprintf(&b, "| %s | %s | %d | %d | %d | %d | %d | %s (%s) | %s | %s | %d | %d |\n", s.Name, rowNames[row], r.TP+r.FN, r.TP, r.High, r.FP+r.TN, r.FP,
				show(m.Recall), interval(r.TP, r.TP+r.FN), show(m.FPR), show(m.Precision), r.Step.TP, r.Step.FP)
		}
	}
	b.WriteString("\n")
	var fs []feasibility
	for _, s := range scores {
		fs = append(fs, s.Feasible)
	}
	b.WriteString(markdownFeasibility(fs))
	for _, s := range scores {
		noReport, lost, added, high := 0, 0, 0, 0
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
				if c.Before[toolJoern].High {
					high++
				}
				n[0]++
			}
			by[misses[s.Name][c.CVE]] = n
		}
		fmt.Fprintf(&b, "\n%s: %d of %d CVEs%s. Only Joern finds %d, %d of them as High or above.", s.Name, len(s.CVEs), s.Population,
			map[bool]string{true: ", a random sample"}[s.Sampled], added, high)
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
			fmt.Fprintf(&b, " **The fixed versions of %d where Joern hit the vulnerable one aren't scanned, so the false positives are too low.**", s.FixedNotScanned)
		}
		if s.FixedAssumed > 0 {
			fmt.Fprintf(&b, " %d fixed versions weren't scanned, because Joern doesn't hit the vulnerable one; they count as not flagged by it.", s.FixedAssumed)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// whole: Joern was run on every version, so the numbers can be compared with the
// thresholds. One in twenty may be missing: repositories disappear.
func (s *flowScore) whole() bool {
	return !s.Sampled && len(s.CVEs) > 0 && (s.NotScanned+s.FixedNotScanned)*20 <= len(s.CVEs)
}

// interval is Wilson's 95% interval of a share: a sample of 15 says little, and
// this says how little.
func interval(k, n int) string {
	if n == 0 {
		return "-"
	}
	const z = 1.96
	p, m := float64(k)/float64(n), float64(n)
	mid, half := (p+z*z/(2*m))/(1+z*z/m), z/(1+z*z/m)*math.Sqrt(p*(1-p)/m+z*z/(4*m*m))
	return fmt.Sprintf("%.0f–%.0f%%", 100*max(0, mid-half), 100*min(1, mid+half))
}

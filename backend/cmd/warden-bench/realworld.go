package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aupv9/warden/backend/internal/domain/severity"
)

// Findings on mature projects (-mode realworld): benchmarks/realworld/
// labels-<group>.json says of findings that somebody read whether they are
// right. A scan of those projects then shows how many of the findings that
// Warden calls High or Critical are right, and how many nobody has read.

// rwLabel is one read finding.
type rwLabel struct {
	Repo     string `json:"repo"` // owner/name on GitHub
	Commit   string `json:"commit"`
	Rule     string `json:"rule"`
	Path     string `json:"path"`
	Line     int    `json:"line"`
	Severity string `json:"severity"` // what Warden gave it when it was read
	Verdict  string `json:"verdict"`  // right, wrong or unsure
	Why      string `json:"why"`

	group string
}

// rwKey is a finding's identity among the labels.
type rwKey struct {
	repo, commit, rule, path string
	line                     int
}

func (l rwLabel) key() rwKey { return rwKey{l.Repo, l.Commit, l.Rule, l.Path, l.Line} }

var (
	rwFile   = regexp.MustCompile(`^labels-([a-z0-9-]{1,40})\.json$`)
	rwRepo   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}$`)
	rwRuleID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,255}$`)
)

func (l rwLabel) check() error {
	switch {
	case !rwRepo.MatchString(l.Repo):
		return fmt.Errorf("unusable repo %.80q", l.Repo)
	case !commitID.MatchString(l.Commit):
		return fmt.Errorf("not a full commit id: %.80q", l.Commit)
	case !rwRuleID.MatchString(l.Rule):
		return fmt.Errorf("unusable rule %.80q", l.Rule)
	case !safePath(l.Path):
		return fmt.Errorf("unusable path %.200q", l.Path)
	case l.Line < 1:
		return fmt.Errorf("line %d", l.Line)
	case !slices.Contains([]string{"right", "wrong", "unsure"}, l.Verdict):
		return fmt.Errorf("unknown verdict %.80q", l.Verdict)
	case strings.TrimSpace(l.Why) == "" || len(l.Why) > 1000 || strings.ContainsAny(l.Why, "\r\n"):
		return errors.New("why must be one line of at most 1000 bytes")
	}
	_, err := severity.Parse(l.Severity)
	return err
}

func parseLabels(group string, raw []byte) ([]rwLabel, error) {
	var out []rwLabel
	if err := decodeStrict(raw, &out); err != nil {
		return nil, err
	}
	if len(out) > maxDatasetRows {
		return nil, fmt.Errorf("more than %d labels", maxDatasetRows)
	}
	for i := range out {
		out[i].group = group
		if err := out[i].check(); err != nil {
			return nil, fmt.Errorf("label %d: %w", i, err)
		}
	}
	return out, nil
}

// loadLabels reads every labels-*.json. A finding may be labelled once: two
// opinions on one finding have to be settled, not averaged.
func loadLabels(dir string) (map[rwKey]rwLabel, error) {
	names, err := filepath.Glob(filepath.Join(dir, "labels-*.json"))
	if err != nil {
		return nil, err
	}
	out := map[rwKey]rwLabel{}
	for _, p := range names {
		m := rwFile.FindStringSubmatch(filepath.Base(p))
		if m == nil {
			return nil, fmt.Errorf("%s: unusable name", p)
		}
		raw, err := readCapped(dir, filepath.Base(p))
		if err != nil {
			return nil, err
		}
		labels, err := parseLabels(m[1], raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(p), err)
		}
		for _, l := range labels {
			if old, ok := out[l.key()]; ok {
				return nil, fmt.Errorf("%s: %s %s:%d %s is labelled twice (%s in %s, %s in %s)", filepath.Base(p),
					l.Repo, l.Path, l.Line, l.Rule, old.Verdict, old.group, l.Verdict, l.group)
			}
			out[l.key()] = l
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no labels in %s/labels-*.json", dir)
	}
	return out, nil
}

// rwProject is one project's scan.
type rwProject struct {
	Repo      string `json:"repo"`
	Commit    string `json:"commit"`
	Lines     int    `json:"lines"`
	High      int    `json:"high_findings"`
	Right     int    `json:"right"`
	Wrong     int    `json:"wrong"`
	Unsure    int    `json:"unsure"`
	Unlabeled int    `json:"unlabeled"`
	// Unread: labelled findings that are gone from files without the full
	// analysis. They say nothing about the rules, so they are out of the score.
	Unread  int      `json:"labels_in_files_not_fully_analyzed"`
	New     []string `json:"unlabeled_findings"` // what to read next
	Seconds float64  `json:"scan_seconds"`
	Error   string   `json:"error,omitempty"`
}

type rwScore struct {
	Projects []*rwProject `json:"projects"`
	Lost     []string     `json:"right_but_no_longer_high"`
}

// runRealworld scans each labelled project whole, as a user's upload would be.
func runRealworld(ctx context.Context, s *scanner, root string, only []string, parallel int) (*rwScore, *scoreboard, []*scanResult, error) {
	labels, err := loadLabels(filepath.Join(root, "benchmarks/realworld"))
	if err != nil {
		return nil, nil, nil, err
	}
	var projects []*rwProject
	for k := range labels {
		if len(only) > 0 && !slices.Contains(only, k.repo) {
			delete(labels, k)
			continue
		}
		if !slices.ContainsFunc(projects, func(p *rwProject) bool { return p.Repo == k.repo && p.Commit == k.commit }) {
			projects = append(projects, &rwProject{Repo: k.repo, Commit: k.commit, New: []string{}})
		}
	}
	if len(projects) == 0 {
		return nil, nil, nil, fmt.Errorf("no labels for %s", strings.Join(only, ", "))
	}
	slices.SortFunc(projects, func(a, b *rwProject) int {
		return cmp.Or(cmp.Compare(a.Repo, b.Repo), cmp.Compare(a.Commit, b.Commit))
	})
	score := &rwScore{Projects: projects, Lost: []string{}}
	var scans []*scanResult
	found := map[rwKey]bool{} // labelled findings that are High or above now
	results, errs := make([]*scanResult, len(projects)), make([]error, len(projects))
	slots := make(chan struct{}, max(1, parallel))
	var wg sync.WaitGroup
	for i, p := range projects {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			if ctx.Err() != nil {
				return
			}
			started := time.Now()
			results[i], errs[i] = p.scan(ctx, s, filepath.Join(root, ".cache/bench/realworld"))
			fmt.Fprintf(os.Stderr, "==> %s: %.0f s\n", p.Repo, time.Since(started).Seconds())
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil, nil, nil, ctx.Err()
	}
	for i, p := range projects {
		res, err := results[i], errs[i]
		if err != nil {
			// Out of the score with all its labels; the count is reported.
			p.Error = fmt.Sprintf("%.300s", err)
			fmt.Fprintf(os.Stderr, "    %s: %v\n", p.Repo, err)
			for k := range labels {
				if k.repo == p.Repo && k.commit == p.Commit {
					delete(labels, k)
				}
			}
			continue
		}
		scans = append(scans, res)
		p.count(res, labels, found)
	}
	if len(scans) == 0 {
		return nil, nil, nil, errors.New("no project could be scanned")
	}
	return score, rwBoard(labels, found, score), scans, nil
}

func (p *rwProject) scan(ctx context.Context, s *scanner, cache string) (*scanResult, error) {
	id := strings.ReplaceAll(p.Repo, "/", "__")
	dir, err := source{ID: id, Repo: "https://github.com/" + p.Repo, Commit: p.Commit}.fetch(ctx, cache)
	if err != nil {
		return nil, err
	}
	c := &corpus{Name: "realworld." + id + "-" + p.Commit[:12], Files: map[string]string{}}
	if err := c.addTree(dir, ""); err != nil {
		return nil, err
	}
	if p.Lines, err = countLines(c.Files); err != nil {
		return nil, err
	}
	return s.scan(ctx, c)
}

// count sorts the project's High and Critical findings by their labels. Rules
// may report one line twice; a finding is a rule at a line, once.
func (p *rwProject) count(res *scanResult, labels map[rwKey]rwLabel, found map[rwKey]bool) {
	p.Seconds = res.Duration.Seconds()
	seen := map[rwKey]bool{}
	for _, f := range res.Findings {
		k := rwKey{p.Repo, p.Commit, f.RuleID, f.FilePath, f.Line()}
		if severity.Rank(f.Severity) > severity.Rank(severity.High) || seen[k] {
			continue
		}
		seen[k] = true
		p.High++
		l, ok := labels[k]
		if !ok {
			p.Unlabeled++
			p.New = append(p.New, fmt.Sprintf("%s:%d %s", f.FilePath, f.Line(), f.RuleID))
			continue
		}
		found[k] = true
		switch l.Verdict {
		case "right":
			p.Right++
		case "wrong":
			p.Wrong++
		default:
			p.Unsure++
		}
	}
	slices.Sort(p.New)
	for k := range labels {
		if k.repo == p.Repo && k.commit == p.Commit && !found[k] && res.notFully(k.path, k.rule) {
			delete(labels, k)
			p.Unread++
		}
	}
}

// rwBoard makes the labels cases, one group per labels file: a right finding is
// a vulnerable case, a wrong one a safe case, and both are hit when the finding
// is still High or above. Recall is then the share of right findings that a rule
// change kept, FPR the share of wrong ones, and the precision is the one asked for.
// A label that was below High when it was read isn't about this question.
func rwBoard(labels map[rwKey]rwLabel, found map[rwKey]bool, score *rwScore) *scoreboard {
	board := &scoreboard{}
	for k, l := range labels {
		sev, _ := severity.Parse(l.Severity)
		if l.Verdict == "unsure" || (severity.Rank(sev) > severity.Rank(severity.High) && !found[k]) {
			continue
		}
		name := "realworld/" + l.group
		g := board.group(name)
		if g == nil {
			g = &groupScore{Name: name, Gated: true, Classes: map[string]*tally{}, Missed: []string{}, FalseAlarms: []string{}}
			board.Groups = append(board.Groups, g)
		}
		id := fmt.Sprintf("%s %s:%d %s", k.repo, k.path, k.line, k.rule)
		g.Total.add(l.Verdict == "right", found[k])
		switch {
		case l.Verdict == "right" && !found[k]:
			g.Missed = append(g.Missed, id)
			score.Lost = append(score.Lost, id)
		case l.Verdict == "wrong" && found[k]:
			g.FalseAlarms = append(g.FalseAlarms, id)
		}
	}
	slices.SortFunc(board.Groups, func(a, b *groupScore) int { return cmp.Compare(a.Name, b.Name) })
	for _, g := range board.Groups {
		slices.Sort(g.Missed)
		slices.Sort(g.FalseAlarms)
	}
	slices.Sort(score.Lost)
	return board
}

func markdownRealworld(s *rwScore, b *scoreboard) string {
	var out strings.Builder
	out.WriteString("| Labels | Right, High | Wrong, High | Precision of High | Right, no longer High | Wrong, no longer High |\n|---|--:|--:|--:|--:|--:|\n")
	for _, g := range b.Groups {
		t := g.Total
		fmt.Fprintf(&out, "| %s | %d | %d | %s | %d | %d |\n", g.Name, t.TP, t.FP, show(pct(t.precision())), t.FN, t.TN)
	}
	out.WriteString("\n| Project | Lines | High findings | Right | Wrong | Unsure | Unlabelled | High per 10,000 lines |\n|---|--:|--:|--:|--:|--:|--:|--:|\n")
	var all rwProject
	failed := 0
	row := func(p *rwProject) {
		fmt.Fprintf(&out, "| %s | %d | %d | %d | %d | %d | %d | %.1f |\n", p.Repo, p.Lines, p.High, p.Right, p.Wrong, p.Unsure,
			p.Unlabeled, 10_000*float64(p.High)/float64(max(1, p.Lines)))
	}
	for _, p := range s.Projects {
		if p.Error != "" {
			failed++
			continue
		}
		row(p)
		all.Lines, all.High, all.Right, all.Wrong = all.Lines+p.Lines, all.High+p.High, all.Right+p.Right, all.Wrong+p.Wrong
		all.Unsure, all.Unlabeled, all.Unread = all.Unsure+p.Unsure, all.Unlabeled+p.Unlabeled, all.Unread+p.Unread
	}
	all.Repo = "all"
	row(&all)
	fmt.Fprintf(&out, "\nPrecision of High findings that are labelled right or wrong: %s of %d. %d projects couldn't be fetched or scanned.\n",
		show(pct(ratio(all.Right, all.Right+all.Wrong))), all.Right+all.Wrong, failed)
	if all.Unread > 0 {
		fmt.Fprintf(&out, "%d labelled findings are gone from files that Opengrep didn't analyze in full; they aren't in the tables.\n", all.Unread)
	}
	return out.String()
}

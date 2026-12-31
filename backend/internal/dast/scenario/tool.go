package scenario

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/engine"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
)

// Tool implements engine.Tool: warden-scenario, from the warden image.
type Tool struct{}

var _ engine.Tool = Tool{}

const (
	// maxReport is far above what maxScenarios can fill.
	maxReport    = 32 << 20
	maxScenarios = 200
	// maxOutcomes keeps the scan's summary, which holds more than this, under
	// its column's 64 KB.
	maxOutcomes = 32 << 10
	// maxCell is one text of an evidence step; 41 steps of them have to stay
	// under issue.http_evidence's 64 KB.
	maxCell = 200
)

func (Tool) Name() string { return dast.ToolScenario }

// selected are the scenarios to run: for a retest, the issue's own.
func selected(in engine.Input) []engine.Scenario {
	if in.Retest == nil {
		return in.Scenarios
	}
	var out []engine.Scenario
	for _, s := range in.Scenarios {
		if dast.ScenarioRulePrefix+s.Key == in.Retest.RuleID {
			out = append(out, s)
		}
	}
	return out
}

// Files is run.json. The proxy's token is in it because arguments and the
// environment are visible outside the sandbox; the caller keeps it private.
func (Tool) Files(in engine.Input) (map[string][]byte, error) {
	r := runInput{
		Origin: in.Origin, ProxyAddr: in.ProxyAddr, ProxyToken: in.ProxyToken, CAPEM: string(in.CAPEM),
		// The container takes a moment to start.
		Seconds: max(in.Minutes, 1)*60 - 10, MaxConnections: in.Config.MaxConnections, MaxRPS: in.Config.MaxRPS,
		Scenarios: []runScenario{},
	}
	list := selected(in)
	if len(list) > maxScenarios {
		return nil, fmt.Errorf("scenario: %d scenarios; the limit is %d", len(list), maxScenarios)
	}
	for _, s := range list {
		// Stored bodies are canonical, but what runs is what parses now.
		info, probs := Parse(s.Body)
		if len(probs) > 0 || info.Key != s.Key {
			return nil, fmt.Errorf("scenario: %q isn't valid", s.Key)
		}
		r.Scenarios = append(r.Scenarios, runScenario{Key: s.Key, Version: s.Version, Body: string(info.Canonical)})
	}
	b, err := json.Marshal(r)
	if err != nil {
		return nil, errors.New("scenario: encode " + runFile)
	}
	return map[string][]byte{runFile: b}, nil
}

func (Tool) Spec(in engine.Input) sandbox.ToolSpec {
	return sandbox.ToolSpec{
		// The runner ends by itself, teardown included; this is a backstop.
		// Stopped, it waits stopGrace for an answer and takes cleanupTime.
		StopGrace: cleanupTime + stopGrace + 2*time.Second,
		Name:      dast.ToolScenario, Timeout: time.Duration(max(in.Minutes, 1))*time.Minute + 30*time.Second,
		CPUs: "0.5", Memory: "512m",
		Command: []string{"warden-scenario"}, SarifName: reportFile, Network: true,
	}
}

// Parse reads the runner's report. What was asked, where and why comes from
// the scenarios; the report only says how each step and assertion went, and
// one that doesn't fit its scenario proves nothing.
func (Tool) Parse(ctx context.Context, path string, in engine.Input) (engine.Output, error) {
	f, err := os.Open(path)
	if err != nil {
		return engine.Output{}, errors.New("scenario: can't open the report")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxReport+1))
	if err != nil || len(b) > maxReport {
		return engine.Output{}, errors.New("scenario: the report can't be read or is too large")
	}
	return parseReport(ctx, b, in)
}

func parseReport(ctx context.Context, b []byte, in engine.Input) (engine.Output, error) {
	var rep report
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		return engine.Output{}, errors.New("scenario: malformed report")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return engine.Output{}, errors.New("scenario: malformed report")
	}
	list := selected(in)
	found := map[string]scenarioReport{}
	for _, r := range rep.Scenarios {
		known := slices.ContainsFunc(list, func(s engine.Scenario) bool { return s.Key == r.Key && s.Version == r.Version })
		if _, twice := found[r.Key]; twice || !known {
			return engine.Output{}, errors.New("scenario: the report names a scenario that wasn't run")
		}
		found[r.Key] = r
	}
	out := engine.Output{Rules: map[string]bool{}, Passed: map[[2]string]bool{}, Outcomes: []dast.ScenarioOutcome{}}
	leftover := 0
	for _, s := range list {
		if ctx.Err() != nil {
			return engine.Output{}, fmt.Errorf("scenario: reading its report: %w", ctx.Err())
		}
		d, probs := parse(s.Body)
		if len(probs) > 0 || d.Key != s.Key {
			return engine.Output{}, fmt.Errorf("scenario: %q isn't valid", s.Key)
		}
		r, ok := found[s.Key]
		if !ok {
			r = d.inconclusive(s.Version, "it didn't run")
		} else if !r.fits(d) {
			r = d.inconclusive(s.Version, "its report is malformed")
		}
		d.outcome(&out, r, in)
		for _, l := range r.Leftover {
			if leftover++; leftover <= 20 {
				out.Warnings = append(out.Warnings, fmt.Sprintf("scenario %s left test data behind: %s", s.Key, d.leftover(l)))
			}
		}
	}
	if leftover > 20 {
		out.Warnings = append(out.Warnings, fmt.Sprintf("%d more steps that clean up failed", leftover-20))
	}
	if trim(out.Outcomes) {
		out.Warnings = append(out.Warnings, "too many scenarios to keep every detail of their results")
	}
	return out, nil
}

// fits: the report speaks of d's steps and assertions, in order, and a
// verdict comes with every step it rests on.
func (r scenarioReport) fits(d *doc) bool {
	steps := slices.Concat(d.Setup, d.Steps)
	if len(r.Steps) > len(steps) || len(r.Asserts) != len(d.Asserts) || len(r.Leftover) > maxSteps {
		return false
	}
	status := func(s stepReport) bool { return s.Status == 0 || s.Status >= 100 && s.Status <= 999 }
	for i, s := range r.Steps {
		if s.ID != steps[i].ID || !status(s) {
			return false
		}
	}
	for i, a := range r.Asserts {
		if a.ID != d.Asserts[i].ID {
			return false
		}
		switch a.Result {
		case dast.Inconclusive:
		case dast.Passed, dast.Violated:
			// A parallel step may be in doubt and still show a violation.
			if len(r.Steps) != len(steps) || a.Result == dast.Passed && slices.ContainsFunc(r.Steps, func(s stepReport) bool { return !s.OK }) {
				return false
			}
		default:
			return false
		}
	}
	for _, l := range r.Leftover {
		if !status(l) || !slices.ContainsFunc(d.Teardown, func(s step) bool { return s.ID == l.ID }) {
			return false
		}
	}
	return true
}

func (d *doc) leftover(l stepReport) string {
	for _, s := range d.Teardown {
		if s.ID == l.ID {
			return tidy(fmt.Sprintf("%s (%s): %s", l.ID, s.Request.line(), l.Actual), 300)
		}
	}
	return ""
}

// outcome adds one scenario's result, findings and proof to out.
func (d *doc) outcome(out *engine.Output, r scenarioReport, in engine.Input) {
	rule := dast.ScenarioRulePrefix + d.Key
	o := dast.ScenarioOutcome{
		Key: d.Key, Version: r.Version, Result: r.result(),
		Asserts: []dast.AssertOutcome{}, Leftover: []string{},
	}
	for i, a := range r.Asserts {
		o.Asserts = append(o.Asserts, dast.AssertOutcome{ID: a.ID, Result: a.Result})
		if in.Retest != nil && in.Retest.Param != a.ID {
			continue
		}
		switch a.Result {
		case dast.Violated:
			out.Findings = append(out.Findings, d.finding(rule, d.Asserts[i], r, a, in))
		case dast.Passed:
			// A race that didn't show may still be there: a pass closes nothing.
			if !d.race() {
				out.Passed[[2]string{rule, a.ID}] = true
			}
		}
	}
	if o.Result != dast.Inconclusive {
		out.Rules[rule] = true
	}
	if slices.ContainsFunc(r.Asserts, func(a assertReport) bool { return a.Result == dast.Inconclusive }) {
		reason := tidy(r.Reason, 200)
		if reason == "" {
			reason = "no reason was given"
		}
		o.Reason = &reason
	}
	for _, l := range r.Leftover {
		o.Leftover = append(o.Leftover, d.leftover(l))
	}
	out.Outcomes = append(out.Outcomes, o)
}

func (r request) line() string { return r.Method + " " + r.Path.source() }

// template names the endpoint like the egress proxy does (dast.Template),
// from the scenario alone, so that renaming a capture isn't another issue.
func (r request) template(described []string) string {
	p := ""
	for _, x := range r.Path {
		if x.ref != "" {
			p += "{id}"
		} else {
			p += x.lit
		}
	}
	return dast.Template(p, described)
}

func (d *doc) finding(rule string, a assertion, r scenarioReport, res assertReport, in engine.Input) dast.Finding {
	s := d.step(a.Step)
	expected, actual := tidy(a.expects(), maxCell), tidy(res.Actual, maxCell)
	desc := d.Description
	if desc != "" {
		desc += "\n\n"
	}
	desc += fmt.Sprintf("Business scenario %s ran against the target and its assertion %s didn't hold. Expected at step %s (%s, as %s): %s.",
		d.Key, a.ID, s.ID, s.Request.line(), s.As, expected)
	fix := d.Remediation
	if fix == "" {
		fix = "Enforce the rule on the server, in " + s.Request.line() + ", whatever the client sends or in whatever order requests arrive. If the rule itself has changed, update the scenario."
	}
	ev := &dast.Evidence{
		URL: in.Origin.String() + s.Request.Path.source(), RequestLine: s.Request.line(),
		RequestHeaders: map[string]string{}, ResponseHeaders: map[string]string{}, Match: actual,
	}
	all := slices.Concat(d.Setup, d.Steps)
	for i, x := range r.Steps {
		if x.ID == s.ID && i >= len(d.Setup) {
			ev.Status = x.Status
		}
		ev.Steps = append(ev.Steps, dast.StepEvidence{
			ID: x.ID, Actor: all[i].As, Request: tidy(all[i].Request.line(), maxCell),
			Expected: tidy(all[i].expects(i < len(d.Setup)), maxCell), Actual: tidy(x.Actual, maxCell), OK: x.OK,
		})
	}
	ev.Steps = append(ev.Steps, dast.StepEvidence{
		ID: a.ID, Actor: s.As, Request: tidy(s.Request.line(), maxCell), Expected: expected, Actual: actual,
	})
	return dast.Finding{
		Tool: dast.ToolScenario, RuleID: rule, Title: d.Title, Description: desc, Remediation: fix,
		Severity: d.Severity, Confidence: dast.High, CWE: slices.Clone(d.CWE),
		Method: s.Request.Method, Path: s.Request.template(in.Spec.Templates()), Param: a.ID, Evidence: ev,
	}
}

// tidy makes one line of at most limit bytes of a report's text.
func tidy(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return ' '
		case !printable(r):
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	if len(s) > limit {
		s = strings.ToValidUTF8(s[:limit-len("…")], "") + "…"
	}
	return s
}

// trim drops detail until the outcomes fit, and reports whether it had to.
func trim(os []dast.ScenarioOutcome) bool {
	fits := func() bool {
		b, err := json.Marshal(os)
		return err == nil && len(b) <= maxOutcomes
	}
	if fits() {
		return false
	}
	for i := range os {
		os[i].Leftover = os[i].Leftover[:min(len(os[i].Leftover), 1)]
		os[i].Asserts = slices.DeleteFunc(os[i].Asserts, func(a dast.AssertOutcome) bool { return a.Result == dast.Passed })
	}
	if fits() {
		return true
	}
	for i := range os {
		os[i].Leftover, os[i].Asserts = []string{}, []dast.AssertOutcome{}
	}
	for limit := 60; !fits() && limit > 0; limit -= 20 {
		for i := range os {
			if os[i].Reason != nil {
				s := tidy(*os[i].Reason, limit)
				os[i].Reason = &s
			}
		}
	}
	return true
}

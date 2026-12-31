package zap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/engine"
	"github.com/aupv9/warden/backend/internal/dast/report"
	"github.com/aupv9/warden/backend/internal/domain/severity"
)

// The report is scanners/zap/report-templates/warden-json, or ZAP's own
// traditional-json(-plus), which has the same fields and more.

// scalar reads a string, number or boolean as text: ZAP writes numbers as
// strings, sometimes. Anything else is empty.
type scalar string

func (s *scalar) UnmarshalJSON(b []byte) error {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	switch v := v.(type) {
	case string:
		*s = scalar(v)
	case float64, bool:
		*s = scalar(b)
	default:
		*s = ""
	}
	return nil
}

type instance struct {
	// Ref and Confidence are the instance's own: ZAP groups alerts by name and
	// risk only, and gives the group those of one of them. A file that was
	// read must not pass for the guess it was listed with.
	Ref        scalar `json:"alertRef"`
	Confidence scalar `json:"confidence"`
	URI        scalar `json:"uri"`
	Method     scalar `json:"method"`
	Param      scalar `json:"param"`
	Attack     scalar `json:"attack"`
	Evidence   scalar `json:"evidence"`
	Request    scalar `json:"request-header"`
	Response   scalar `json:"response-header"`
}

type alert struct {
	plugin, ref, name, risk, confidence, desc, solution, cwe scalar
	systemic                                                 scalar
}

// timeUp starts the plan warning of a scan that hit maxDuration.
const timeUp = "Plan stopped after reaching maximum duration"

// The warning for a start page the proxy answered itself: without the token
// ZAP sees nothing but 407s, finds nothing and calls it a success.
const refusedWarning = " status code returned : 407 expected 200"

// maxHeld bounds the instances kept until their alert's other fields are read.
const maxHeld = 20_000

// maxKinds bounds the alerts one group can hold (see alert); a rule has far
// fewer variants.
const maxKinds = 64

var errReport = errors.New("not a ZAP report")

func (Tool) Parse(ctx context.Context, path string, in engine.Input) (engine.Output, error) {
	f, err := os.Open(path)
	if err != nil {
		return engine.Output{}, err
	}
	defer f.Close()
	return parse(ctx, f, in)
}

type parser struct {
	ctx context.Context
	dec *json.Decoder
	in  engine.Input
	set *report.Set

	stats        map[string]float64
	sampled      map[string]bool // rules ZAP reported only some alerts of
	errs, warned int
	cut          bool
	lost         bool // alerts were left out
	refused      bool // the proxy didn't take ZAP's token
	sawSite      bool
	sawStats     bool
}

func parse(ctx context.Context, r io.Reader, in engine.Input) (engine.Output, error) {
	lr := &io.LimitedReader{R: report.Reader(ctx, r), N: engine.MaxReport + 1}
	p := &parser{
		ctx: ctx, dec: json.NewDecoder(lr), in: in, set: report.NewSet(in.Origin, in.Spec.Templates()),
		stats: map[string]float64{}, sampled: map[string]bool{},
	}
	err := p.object(p.top)
	if ctx.Err() != nil {
		return engine.Output{}, fmt.Errorf("zap: reading its report: %w", ctx.Err())
	}
	if lr.N <= 0 {
		return engine.Output{}, fmt.Errorf("zap: the report is larger than %d MB", engine.MaxReport>>20)
	}
	if err != nil {
		// Never the decoder's own message: it can quote the report.
		return engine.Output{}, fmt.Errorf("zap: %w", errReport)
	}
	if !p.sawSite || !p.sawStats {
		return engine.Output{}, fmt.Errorf("zap: %w", errReport)
	}
	if p.refused {
		return engine.Output{}, errors.New("zap: the egress proxy refused it")
	}
	// A stopped active scan is a cut too: rules, or the job itself, had limits.
	_, stopped := p.stats["stats.ascan.stopped"]
	out := engine.Output{
		Findings: p.set.Findings(), Rules: p.proven(), Warnings: p.set.Warnings(dast.ToolZAP),
		Cut: p.cut || stopped, Incomplete: p.lost || p.errs > 0 || p.set.Dropped > 0,
	}
	if out.Cut {
		out.Warnings = append(out.Warnings, "zap: ran out of time before it was done")
	}
	if p.errs > 0 {
		out.Warnings = append(out.Warnings, fmt.Sprintf("zap: %d errors in its plan", p.errs))
	}
	if p.warned > 0 {
		out.Warnings = append(out.Warnings, fmt.Sprintf("zap: %d warnings, such as a start page that didn't answer with 200", p.warned))
	}
	return out, nil
}

// object calls field for each key of the object that comes next; field reads
// the value.
func (p *parser) object(field func(key string) error) error {
	return p.open('{', func() error {
		t, err := p.dec.Token()
		if err != nil {
			return err
		}
		k, ok := t.(string)
		if !ok {
			return errReport
		}
		return field(k)
	})
}

func (p *parser) array(item func() error) error { return p.open('[', item) }

func (p *parser) open(d json.Delim, item func() error) error {
	t, err := p.dec.Token()
	if err != nil {
		return err
	}
	if t != d {
		return errReport
	}
	for p.dec.More() {
		// The decoder reads ahead, so its reader alone doesn't end this.
		if err := p.ctx.Err(); err != nil {
			return err
		}
		if err := item(); err != nil {
			return err
		}
	}
	_, err = p.dec.Token()
	return err
}

// skip reads past the next value without holding it.
func (p *parser) skip() error {
	depth := 0
	for {
		t, err := p.dec.Token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth == 0 {
			return nil
		}
	}
}

func (p *parser) top(key string) error {
	switch key {
	case "site":
		p.sawSite = true
		return p.array(func() error {
			return p.object(func(k string) error {
				if k == "alerts" {
					return p.array(p.alert)
				}
				return p.skip()
			})
		})
	case "statistics":
		p.sawStats = true
		return p.object(func(k string) error {
			if !strings.HasPrefix(k, "stats.ascan.") && !strings.HasPrefix(k, "stats.pscan.") && !strings.HasPrefix(k, "stats.auto.job.") {
				return p.skip()
			}
			var n json.Number
			if err := p.dec.Decode(&n); err != nil {
				return err
			}
			v, err := n.Float64()
			if err != nil {
				return err
			}
			p.stats[k] += v
			return nil
		})
	case "afPlanErrors":
		return p.array(func() error { p.errs++; return p.skip() })
	case "afPlanWarns":
		return p.array(func() error {
			var s scalar
			if err := p.dec.Decode(&s); err != nil {
				return err
			}
			switch {
			case strings.HasPrefix(string(s), timeUp):
				p.cut = true
			case strings.HasSuffix(string(s), refusedWarning):
				p.refused = true
			default:
				p.warned++
			}
			return nil
		})
	}
	return p.skip()
}

func (p *parser) alert() error {
	var a alert
	var held []instance
	over := false
	err := p.object(func(k string) error {
		if k == "instances" {
			return p.array(func() error {
				if len(held) >= maxHeld {
					over = true
					return p.skip()
				}
				var i instance
				if err := p.dec.Decode(&i); err != nil {
					return err
				}
				held = append(held, i)
				return nil
			})
		}
		dst, ok := map[string]*scalar{
			"pluginid": &a.plugin, "alertRef": &a.ref, "name": &a.name, "riskcode": &a.risk, "confidence": &a.confidence,
			"desc": &a.desc, "solution": &a.solution, "cweid": &a.cwe, "systemic": &a.systemic,
		}[k]
		if !ok {
			return p.skip()
		}
		return p.dec.Decode(dst)
	})
	if err != nil {
		return err
	}
	// Each group of instances with the same alert and confidence is an alert of
	// its own (see instance).
	type kind struct{ ref, confidence scalar }
	var kinds []kind
	of := map[kind][]instance{}
	for _, i := range held {
		k := kind{i.Ref, i.Confidence}
		if k.ref == "" {
			k.ref = a.ref
		}
		if k.confidence == "" {
			k.confidence = a.confidence
		}
		if of[k] == nil {
			if len(kinds) == maxKinds {
				over = true
				continue
			}
			kinds = append(kinds, k)
		}
		of[k] = append(of[k], i)
	}
	p.lost = p.lost || over
	// The group's texts are cleaned once, not for each kind: they can be long.
	// Any of its instances may be the one they are about.
	desc, err := unquote(p.ctx, report.Plain(string(a.desc)), held)
	if err != nil {
		return err
	}
	f := dast.Finding{
		Tool: dast.ToolZAP, RuleID: string(a.plugin), Title: report.Line(report.Plain(string(a.name)), report.MaxTitle),
		Description: desc, Remediation: report.Plain(string(a.solution)), CWE: report.CWE(string(a.cwe)),
	}
	for _, k := range kinds {
		a.ref, a.confidence = k.ref, k.confidence
		if err := p.add(f, a, of[k], over); err != nil {
			return err
		}
	}
	return nil
}

func (p *parser) add(f dast.Finding, a alert, held []instance, over bool) error {
	plugin := string(a.plugin)
	if !ruleNumber.MatchString(plugin) {
		p.set.Invalid += len(held)
		return nil
	}
	switch a.confidence {
	case "0": // marked as a false positive
		return nil
	case "2":
		f.Confidence = dast.Medium
	case "3", "4": // 4: confirmed by a user, or by the rule
		f.Confidence = dast.High
	default:
		f.Confidence = dast.Low
	}
	private, named := false, true
	if r := rules.get(plugin); r != nil {
		// A passive rule has no parameter it tested. Some put a cookie, a
		// script's URL or a token from the page there.
		named = r.active
		f.Title, f.Severity, f.SiteWide, f.CVE = r.Name, r.Severity, r.SiteWide, slices.Clone(r.CVE)
		private = r.PrivateMatch
		if n, ok := strings.CutPrefix(string(a.ref), plugin+"-"); ok {
			if x, ok := r.Refs[n]; ok {
				f.RuleID, f.Title, f.Severity = plugin+"-"+n, x.Name, x.Severity
			}
		}
	}
	if f.Severity == "" {
		f.Severity = risk(a.risk)
	}
	if f.Title == "" {
		f.Title = "ZAP rule " + plugin
	}
	if over || a.systemic == "true" && !f.SiteWide {
		p.sampled[plugin] = true
	}
	for _, i := range held {
		if err := p.ctx.Err(); err != nil {
			return err
		}
		if t := p.in.Retest; t != nil && (f.RuleID != t.RuleID || !f.SiteWide && !p.set.SameEndpoint(string(i.URI), t.Path)) {
			continue
		}
		if named {
			f.Param = string(i.Param)
		}
		h := report.Hit{
			Method: string(i.Method), URL: string(i.URI), Request: string(i.Request), Response: string(i.Response),
			Attack: string(i.Attack), Match: string(i.Evidence),
		}
		if private && h.Match != "" {
			h.Match = "(not kept: private data)"
		}
		p.set.Add(f, h)
	}
	return nil
}

// unquote takes what the target sent out of a description: some rules write
// their evidence into it. Evidence is the one field that is screened for
// secrets later.
//
// Every text is looked for in the description as it came, and the result is
// written once. Replacing them in turn would also find them in the marks, and in
// what a mark and its surroundings make: a hostile report can grow without end
// that way.
func unquote(ctx context.Context, desc string, held []instance) (string, error) {
	const mark = "[…]"
	quoted, seen := make([]bool, len(desc)), map[string]bool{}
	for _, i := range held {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		for _, q := range []scalar{i.Evidence, i.Attack} {
			t := report.Text(string(q), report.MaxText)
			// Shorter ones are operators and quotes, not secrets.
			if len(t) < 4 || seen[t] {
				continue
			}
			seen[t] = true
			for from := 0; ; from += len(t) {
				n := strings.Index(desc[from:], t)
				if n < 0 {
					break
				}
				from += n
				for k := range len(t) {
					quoted[from+k] = true
				}
			}
		}
	}
	var b strings.Builder
	for i := range len(desc) {
		switch {
		case !quoted[i]:
			b.WriteByte(desc[i])
		case i == 0 || !quoted[i-1]:
			b.WriteString(mark)
		}
	}
	return report.Text(b.String(), report.MaxText), nil
}

func risk(code scalar) severity.Severity {
	switch code {
	case "3":
		return severity.High
	case "2":
		return severity.Medium
	case "1":
		return severity.Low
	}
	return severity.Info
}

// proven are the rules ZAP's own statistics show ran over everything it
// found, and reported all of it:
//
//   - A passive rule has a time once it looked at a page. The queue was empty
//     if the job after the wait started: the wait has no limit, and a plan
//     that runs out of time starts no other job but the report.
//   - An active rule has "started" and "time", and "skipped" when it was given
//     up. A scan that is stopped writes the time of the rule it stopped too, so
//     after a cut no active rule counts.
//   - Neither counts when it hit a limit on alerts.
func (p *parser) proven() map[string]bool {
	out := map[string]bool{}
	if p.errs > 0 {
		return out
	}
	has := func(k string) bool { _, ok := p.stats[k]; return ok }
	mark := func(plugin string) {
		if p.sampled[plugin] {
			return
		}
		for _, id := range rules.ids(plugin) {
			if !p.set.Lost[id] {
				out[id] = true
			}
		}
	}
	if has("stats.auto.job.passiveScan-wait.run") && (!p.cut || has("stats.auto.job.activeScan-config.run")) {
		for id := range rules.Passive {
			if k := "stats.pscan." + id; has(k+".time") && p.stats[k+".alerts"] < maxAlerts {
				mark(id)
			}
		}
	}
	ran := func(id string) bool {
		k := "stats.ascan." + id
		return p.stats[k+".started"] > 0 && has(k+".time") && !has(k+".skipped") && p.stats[k+".alerts"] < maxAlerts
	}
	if has("stats.auto.job.activeScan.run") && !p.cut && !has("stats.ascan.stopped") {
		for id := range rules.Active {
			if ran(id) && !slices.ContainsFunc(needs[id], func(n string) bool { return !ran(n) }) {
				mark(id)
			}
		}
	}
	if r := p.in.Retest; r != nil {
		// "38-1" ran as rule 38, but only this endpoint's requests were made
		// on purpose.
		if !out[r.RuleID] {
			return map[string]bool{}
		}
		return map[string]bool{r.RuleID: true}
	}
	return out
}

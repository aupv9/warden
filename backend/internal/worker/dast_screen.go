package worker

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/scan/importer"
	"github.com/aupv9/warden/backend/internal/scan/orchestrator"
)

// What a target answered can hold somebody's secret: an API key in a page, a
// token in a redirect. Everything a dynamic scan is about to store is screened
// by Gitleaks first, like an import, and a string on a matched line is
// replaced. If the screening can't run, only what can't hold a secret is kept.

const (
	withheldText = "[removed: possible secret]"
	withheldPath = "/{redacted}"
)

// screen replaces the matched texts of c in place. The error is errDASTCancelled
// or the context's. late: the scan is known to be over, and cancelled perhaps.
func (r *dastRun) screen(ctx context.Context, c *collected, late bool) error {
	s := importer.NewScreen(dastStrings(c))
	if s.Empty() {
		return nil
	}
	lines, cancelled, err := r.runScreen(ctx, s, late)
	if cancelled {
		return errDASTCancelled
	}
	if err == nil {
		matched, n := s.Matched(lines)
		applyScreen(c, matched)
		if n > 0 {
			c.warnings = append(c.warnings, "texts that may hold a secret were removed")
		}
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	// Never the strings or Gitleaks' stderr: they may hold the secret.
	r.log.Error("screening of a dynamic scan failed; stored without evidence", "err", err)
	withoutTexts(c)
	return nil
}

// lateDeps are a scan's that was cancelled already, which is no reason to stop.
type lateDeps struct{ orchestrator.Deps }

func (lateDeps) IsCancelled(context.Context, string) (bool, error) { return false, nil }

func (r *dastRun) runScreen(ctx context.Context, s *importer.Screen, late bool) ([]importer.Lines, bool, error) {
	// Not the tools' directories: a scanner container could still write there.
	dir := filepath.Join(r.scratch(), "screen")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, false, err
	}
	rendered, _ := r.row.OrgRules.render(r.log)
	job := orchestrator.Job{ScanID: r.scan.String(), OrgID: r.org.String(), OrgRules: rendered}
	var deps orchestrator.Deps = &liveDeps{env: r.e, org: r.org, scan: r.scan, attempt: 1, kind: dast.Kind, orgRules: rendered}
	if late {
		deps = lateDeps{deps}
	}
	return orchestrator.RunScreen(ctx, job, deps, dir, s)
}

// eachText calls fn with every free text of e but its headers' names.
func eachText(e *dast.Evidence, fn func(*string)) {
	if e == nil {
		return
	}
	for _, p := range []*string{&e.URL, &e.RequestLine, &e.Attack, &e.Match} {
		fn(p)
	}
	for _, h := range []map[string]string{e.RequestHeaders, e.ResponseHeaders} {
		for k, v := range h {
			fn(&v)
			h[k] = v
		}
	}
	for i := range e.Steps {
		s := &e.Steps[i]
		for _, p := range []*string{&s.ID, &s.Actor, &s.Request, &s.Expected, &s.Actual} {
			fn(p)
		}
	}
}

func dastStrings(c *collected) []string {
	var out []string
	add := func(s *string) { out = append(out, *s) }
	for i := range c.findings {
		f := &c.findings[i]
		out = append(out, f.RuleID, f.Title, f.Description, f.Remediation, f.Path, f.Param)
		eachText(f.Evidence, add)
	}
	for _, e := range c.endpoints {
		out = append(out, e.Path)
	}
	for _, o := range c.outcomes {
		if o.Reason != nil {
			out = append(out, *o.Reason)
		}
		out = append(out, o.Leftover...)
		for _, a := range o.Asserts {
			out = append(out, a.ID)
		}
	}
	return append(out, c.warnings...)
}

func applyScreen(c *collected, matched func(string) bool) {
	mask := func(s *string) {
		if matched(*s) {
			*s = withheldText
		}
	}
	kept := c.findings[:0]
	for _, f := range c.findings {
		if matched(f.RuleID) {
			// No rule of ours looks like a secret. Its issue, if it has one,
			// must not pass for fixed.
			c.proof.Complete, c.proof.Passed, c.partial = false, nil, true
			continue
		}
		if matched(f.Title) {
			f.Title = f.RuleID
		}
		if matched(f.Description) {
			f.Description = ""
		}
		if matched(f.Remediation) {
			f.Remediation = ""
		}
		if matched(f.Path) {
			f.Path, f.Withheld = withheldPath, true
		}
		if matched(f.Param) {
			f.Param, f.Withheld = withheldText, true
		}
		eachText(f.Evidence, mask)
		kept = append(kept, f)
	}
	c.findings = kept
	eps := c.endpoints[:0]
	for _, e := range c.endpoints {
		if !matched(e.Path) {
			eps = append(eps, e)
		}
	}
	c.endpoints = eps
	for i := range c.outcomes {
		o := &c.outcomes[i]
		if o.Reason != nil {
			mask(o.Reason)
		}
		for j := range o.Leftover {
			mask(&o.Leftover[j])
		}
		for j := range o.Asserts {
			mask(&o.Asserts[j].ID)
		}
	}
	for i := range c.warnings {
		mask(&c.warnings[i])
	}
}

// plainSegment is a path segment or parameter that reads like a word; a token
// has digits and capitals in between, or is long.
var plainSegment = regexp.MustCompile(`^(?:[a-z]{0,24}(?:[._-][a-z]{1,24}){0,4}|[A-Z]?[a-z]{0,24}(?:[A-Z][a-z]{1,24}){0,4}|v[0-9]{1,3}|\{[A-Za-z_]{1,32}\})$`)

func plainPath(p string) bool {
	for _, s := range strings.Split(strings.Trim(p, "/"), "/") {
		if !plainSegment.MatchString(s) {
			return false
		}
	}
	return true
}

// withoutTexts keeps of an unscreened scan what identifies its findings.
func withoutTexts(c *collected) {
	for i := range c.findings {
		f := &c.findings[i]
		f.Title, f.Description, f.Remediation, f.Evidence = f.RuleID, "", "", nil
		if !plainPath(f.Path) {
			f.Path, f.Withheld = withheldPath, true
		}
		if !plainSegment.MatchString(f.Param) {
			f.Param, f.Withheld = withheldText, true
		}
	}
	eps := c.endpoints[:0]
	for _, e := range c.endpoints {
		if plainPath(e.Path) {
			eps = append(eps, e)
		}
	}
	c.endpoints = eps
	for i := range c.outcomes {
		o := &c.outcomes[i]
		if o.Reason != nil {
			s := "details removed"
			o.Reason = &s
		}
		for j := range o.Leftover {
			o.Leftover[j] = "details removed" // that there is something stays
		}
		for j := range o.Asserts {
			if !plainSegment.MatchString(o.Asserts[j].ID) {
				o.Asserts[j].ID = withheldText
			}
		}
	}
	c.warnings = []string{"the screening for secrets failed: findings are stored without evidence and descriptions"}
}

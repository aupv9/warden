package nuclei

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/engine"
	"github.com/aupv9/warden/backend/internal/dast/report"
	"github.com/aupv9/warden/backend/internal/domain/severity"
)

// A template's id is its rule id (and its file's name, see selecttemplates).
var (
	idRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)
	cveRe = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
)

// texts is a string, a list of strings, or empty for anything else.
type texts []string

func (t *texts) UnmarshalJSON(b []byte) error {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	*t = nil
	switch v := v.(type) {
	case string:
		*t = texts{v}
	case []any:
		for _, x := range v {
			if s, ok := x.(string); ok {
				*t = append(*t, s)
			}
		}
	}
	return nil
}

func (t texts) first() string {
	if len(t) == 0 {
		return ""
	}
	return t[0]
}

type result struct {
	Template texts `json:"template-id"`
	Info     struct {
		Name        texts `json:"name"`
		Description texts `json:"description"`
		Remediation texts `json:"remediation"`
		Severity    texts `json:"severity"`
		Class       struct {
			CVE texts `json:"cve-id"`
			CWE texts `json:"cwe-id"`
		} `json:"classification"`
	} `json:"info"`
	Matcher   texts `json:"matcher-name"`
	MatchedAt texts `json:"matched-at"`
	Extracted texts `json:"extracted-results"`
	Request   texts `json:"request"`
	Response  texts `json:"response"`
	// false: with -matcher-status, a template that did not match.
	Status *bool `json:"matcher-status"`
}

const (
	maxLine    = 32 << 20
	maxCVE     = 20
	maxResults = 50_000 // results read; more prove nothing
)

func (Tool) Parse(ctx context.Context, p string, in engine.Input) (engine.Output, error) {
	f, err := os.Open(p)
	if err != nil {
		return engine.Output{}, err
	}
	defer f.Close()
	// The trace lies next to the report. It was written in the sandbox:
	// nothing but a regular file is opened. Without it no rule is proven.
	var trace io.Reader = strings.NewReader("")
	tp := filepath.Join(filepath.Dir(p), traceFile)
	if st, err := os.Lstat(tp); err == nil && st.Mode().IsRegular() && st.Size() <= maxTrace {
		t, err := os.Open(tp)
		if err != nil {
			return engine.Output{}, err
		}
		defer t.Close()
		trace = t
	}
	return parse(ctx, f, trace, in)
}

func parse(ctx context.Context, r, trace io.Reader, in engine.Input) (engine.Output, error) {
	set := report.NewSet(in.Origin, in.Spec.Templates())
	lr := &io.LimitedReader{R: report.Reader(ctx, r), N: engine.MaxReport + 1}
	lines, good, bad := 0, 0, 0
	sc := bufio.NewScanner(lr)
	sc.Buffer(make([]byte, 64<<10), maxLine)
	for ctx.Err() == nil && sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		if lines++; lines > maxResults {
			break
		}
		var x result
		if json.Unmarshal(sc.Bytes(), &x) != nil || !idRe.MatchString(x.Template.first()) {
			bad++ // such as the line a cut run was writing
			continue
		}
		good++
		if x.Status == nil || *x.Status {
			add(set, x, in)
		}
	}
	if ctx.Err() != nil {
		return engine.Output{}, fmt.Errorf("nuclei: reading its report: %w", ctx.Err())
	}
	if lr.N <= 0 {
		return engine.Output{}, fmt.Errorf("nuclei: the report is larger than %d MB", engine.MaxReport>>20)
	}
	if bad > 0 && good == 0 {
		return engine.Output{}, errors.New("nuclei: not a Nuclei report")
	}
	out := engine.Output{Findings: set.Findings(), Warnings: set.Warnings(dast.ToolNuclei), Incomplete: set.Dropped > 0}
	ran, done := readTrace(report.Reader(ctx, trace))
	if ctx.Err() != nil {
		return engine.Output{}, fmt.Errorf("nuclei: reading its trace: %w", ctx.Err())
	}
	out.Cut = !done
	unread := bad > 0 || sc.Err() != nil || lines > maxResults
	out.Incomplete = out.Incomplete || unread
	switch {
	case !done:
		out.Warnings = append(out.Warnings, "nuclei: stopped before it was done")
		ran = nil
	case unread:
		out.Warnings = append(out.Warnings, "nuclei: part of its report couldn't be read")
		ran = nil
	}
	out.Rules = map[string]bool{}
	for id := range ran {
		if !set.Lost[id] && (in.Retest == nil || in.Retest.RuleID == id) {
			out.Rules[id] = true
		}
	}
	return out, nil
}

func add(set *report.Set, x result, in engine.Input) {
	id, url := x.Template.first(), x.MatchedAt.first()
	if t := in.Retest; t != nil && (id != t.RuleID || !set.SameEndpoint(url, t.Path)) {
		return
	}
	f := dast.Finding{
		Tool: dast.ToolNuclei, RuleID: id, Title: report.Line(x.Info.Name.first(), report.MaxTitle),
		Description: report.Plain(x.Info.Description.first()), Remediation: report.Plain(x.Info.Remediation.first()),
		// Templates look for a precise answer, but Nuclei doesn't say how
		// sure one is, and some go by a version number.
		Confidence: dast.Medium,
		Severity:   severity.Severity(strings.ToLower(x.Info.Severity.first())),
	}
	if f.Title == "" {
		f.Title = id
	}
	if !slices.Contains(severity.All, f.Severity) {
		f.Severity = severity.Info
	}
	for _, c := range x.Info.Class.CVE {
		if c = strings.ToUpper(strings.TrimSpace(c)); cveRe.MatchString(c) && len(c) < 32 && !slices.Contains(f.CVE, c) && len(f.CVE) < maxCVE {
			f.CVE = append(f.CVE, c)
		}
	}
	for _, l := range x.Info.Class.CWE {
		for c := range strings.SplitSeq(l, ",") {
			if n := report.CWE(strings.TrimSpace(c)); n != nil && !slices.Contains(f.CWE, n[0]) && len(f.CWE) < maxCVE {
				f.CWE = append(f.CWE, n[0])
			}
		}
	}
	req := x.Request.first()
	method, _, _ := strings.Cut(strings.TrimLeft(req, "\r\n"), " ")
	match := strings.Join(x.Extracted[:min(len(x.Extracted), 20)], "\n")
	if m := x.Matcher.first(); match == "" && m != "" {
		match = "matcher " + m
	}
	set.Add(f, report.Hit{Method: method, URL: url, Request: req, Response: x.Response.first(), Match: match})
}

// readTrace returns the templates whose requests were all sent and answered.
// Nuclei says nothing about templates as such, but its trace log has each
// request's template and error. Clustering is off, so none is missing.
func readTrace(r io.Reader) (ran map[string]bool, done bool) {
	ran = map[string]bool{}
	sc := bufio.NewScanner(io.LimitReader(r, maxTrace))
	sc.Buffer(make([]byte, 16<<10), 4<<20)
	for sc.Scan() {
		var l struct {
			Template texts `json:"template"`
			Error    texts `json:"error"`
			Done     bool  `json:"done"`
		}
		if json.Unmarshal(sc.Bytes(), &l) != nil {
			return nil, false
		}
		if l.Done {
			done = true
			continue
		}
		done = false // the last line, or it was written by something else
		dir, file := path.Split(l.Template.first())
		id, ok := strings.CutSuffix(file, ".yaml")
		if !ok || dir != passiveDir+"/" && dir != activeDir+"/" || !idRe.MatchString(id) {
			continue
		}
		fine := l.Error.first() == "none"
		if was, seen := ran[id]; !seen || was {
			ran[id] = fine
		}
	}
	if sc.Err() != nil {
		return nil, false
	}
	for id, ok := range ran {
		if !ok {
			delete(ran, id)
		}
	}
	return ran, done
}

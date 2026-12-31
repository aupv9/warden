package scenario

import (
	"regexp"
	"slices"
	"strings"

	"github.com/aupv9/warden/backend/internal/dast"
)

// Request is what a setup or main step asks for.
type Request struct {
	Step   string
	Method string
	Path   string // with {captures}
}

// Unseen returns the first of rs that the egress proxy's report doesn't show
// answered for the runner; ok is false if there is none. The runner parses what
// a hostile target sends, so "passed" is its claim: it is believed only if the
// requests behind it reached the target, which the proxy knows by itself.
// described are dast.EgressPolicy.Templates.
func Unseen(rs []Request, report []dast.Endpoint, described []string) (_ Request, ok bool) {
	for _, r := range rs {
		is := r.matcher(described)
		if !slices.ContainsFunc(report, func(e dast.Endpoint) bool {
			return e.Client == dast.ToolScenario && e.Method == r.Method && (e.Last > 0 || e.Normal) && is(e.Path)
		}) {
			return r, true
		}
	}
	return Request{}, false
}

// matcher recognizes the endpoints r may have ended up as. The proxy names one
// by the path it saw, whose captured values the report doesn't tell: "{id}" or
// the described parameter for most, the value itself for the likes of "order-7".
// A value never holds a slash (pathValue).
func (r Request) matcher(described []string) func(endpoint string) bool {
	path, err := parseText(r.Path)
	if err != nil {
		return func(string) bool { return false }
	}
	named := request{Path: path}.template(described)
	const ref = "\x00"
	var b strings.Builder
	for _, p := range path {
		if p.ref != "" {
			b.WriteString(ref)
		} else {
			b.WriteString(p.lit)
		}
	}
	want := "^"
	for _, seg := range strings.Split(strings.Trim(b.String(), "/"), "/") {
		quoted := strings.ReplaceAll(regexp.QuoteMeta(seg), ref, "[^/]+")
		// The whole segment may have become a parameter.
		if strings.Contains(seg, ref) || dast.Template(seg, nil) == "/{id}" {
			quoted = `(?:` + quoted + `|\{[^/{}]+\})`
		}
		want += "/" + quoted
	}
	re, err := regexp.Compile(want + "$")
	return func(endpoint string) bool {
		return endpoint == named || err == nil && re.MatchString("/"+strings.Trim(endpoint, "/"))
	}
}

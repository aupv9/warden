// Package report holds what the parsers of ZAP's and Nuclei's reports share:
// cleaning text a target wrote, placing a URL on the target, cutting evidence
// down to what may be kept, and merging results into one finding per endpoint.
package report

import (
	"bytes"
	"cmp"
	"context"
	"html"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/domain/severity"
)

const (
	MaxTitle = 300
	MaxText  = 8000 // description, remediation
	MaxParam = 256  // characters (issue.http_param)
	// maxHeader: with sixteen allowed headers each way, evidence stays well
	// under the 64 KB the database takes.
	maxHeader = 512
	// MaxFindings bounds one tool's results; more are dropped, and then the
	// scan proves nothing fixed.
	MaxFindings = 5000
	maxURLs     = 10_000
)

// Reader is r until ctx is done.
func Reader(ctx context.Context, r io.Reader) io.Reader { return ctxReader{ctx, r} }

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(b []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(b)
}

// Text is s without control and invisible formatting characters (which could
// reorder what a reader sees), at most n bytes.
func Text(s string, n int) string {
	if len(s) > 4*n {
		s = s[:4*n] // no need to clean megabytes to keep two kilobytes
	}
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	if len(s) > n {
		s = s[:n]
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	return s
}

// Line is Text on one line.
func Line(s string, n int) string {
	return strings.Join(strings.Fields(Text(s, n)), " ")
}

var (
	breaks = regexp.MustCompile(`(?i)</p\s*>|<br\s*/?>|</li\s*>`)
	blank  = regexp.MustCompile(`\n\s*\n\s*`)
)

// Plain turns a scanner's HTML into text without a tag left in it.
func Plain(s string) string {
	if len(s) > 8*MaxText {
		s = s[:8*MaxText]
	}
	// Characters go first: without one in its middle, "<\x00b>" is a tag.
	s = Text(breaks.ReplaceAllString(html.UnescapeString(s), "\n"), len(s))
	return Text(strings.TrimSpace(blank.ReplaceAllString(stripTags(s), "\n\n")), MaxText)
}

// stripTags removes comments and tags until none is left, also those that
// removing another one puts together ("<scr<b>ipt>"). One pass and a stack: a
// target can shape this text, and with nested tags anything that starts over
// after each one takes minutes.
func stripTags(s string) string {
	out := make([]byte, 0, len(s))
	var open []int // where in out each "<" and each ">" that was kept is
	comment, lastEnd := -1, strings.LastIndex(s, "-->")
	cut := func(to int) {
		out = out[:to]
		for len(open) > 0 && open[len(open)-1] >= to {
			open = open[:len(open)-1]
		}
		if comment >= to {
			comment = -1
		}
	}
	for i := range len(s) {
		if s[i] == '>' {
			if comment >= 0 && bytes.HasSuffix(out[comment+len("<!--"):], []byte("--")) {
				cut(comment)
				continue
			}
			// A comment's own ">" ends nothing while its "-->" is still to come.
			if n := len(open); n > 0 && startsTag(out[open[n-1]:]) && (open[n-1] != comment || i > lastEnd) {
				cut(open[n-1])
				continue
			}
		}
		if s[i] == '<' || s[i] == '>' {
			open = append(open, len(out))
		}
		out = append(out, s[i])
		if comment < 0 && s[i] == '-' && bytes.HasSuffix(out, []byte("<!--")) {
			comment = len(out) - len("<!--")
		}
	}
	return string(out)
}

// startsTag: b starts like a tag or a declaration, not like "a < b".
func startsTag(b []byte) bool {
	b = bytes.TrimPrefix(b, []byte("<"))
	b = bytes.TrimPrefix(b, []byte("/"))
	return len(b) > 0 && (b[0] == '!' || b[0] == '?' || b[0]|0x20 >= 'a' && b[0]|0x20 <= 'z')
}

var method = regexp.MustCompile(`^[A-Z]{1,16}$`)

// Place finds a scanner's URL on the target: its escaped path, and the URL
// without its fragment. ok is false for any other origin and for a URL with a
// user name. The URL holds attack payloads, so it is compared, not parsed: a
// parser would refuse some of them.
func Place(origin dast.Origin, raw string) (path, clean string, ok bool) {
	i := strings.Index(raw, "://")
	if i < 0 {
		return "", "", false
	}
	end := len(raw)
	if j := strings.IndexAny(raw[i+3:], "/?#"); j >= 0 {
		end = i + 3 + j
	}
	o, err := dast.ParseBaseURL(strings.ToLower(raw[:end]))
	if err != nil || o != origin {
		return "", "", false
	}
	rest, _, _ := strings.Cut(raw[end:], "#")
	if !strings.HasPrefix(rest, "/") {
		rest = "/" + rest
	}
	path, _, _ = strings.Cut(rest, "?")
	return path, Line(origin.String()+rest, dast.MaxEvidenceText), true
}

// Message is a request or response head as scanners report it.
type Message struct {
	Start   string // request or status line
	Headers map[string]string
	Proxy   bool // has ProxyHeader
}

// ProxyHeader marks an answer the egress proxy made up (a refused request, a
// target that is down). A missing security header there is nobody's issue.
// The proxy removes the header from the target's own answers, so a target
// can't hide with it.
const ProxyHeader = "x-warden-error"

// ParseHead reads the start line and the headers evidence may keep.
func ParseHead(raw string) Message {
	if len(raw) > 256<<10 {
		raw = raw[:256<<10]
	}
	m := Message{Headers: map[string]string{}}
	for i, l := range strings.Split(raw, "\n") {
		l = strings.TrimSuffix(l, "\r")
		if i == 0 {
			m.Start = l
			continue
		}
		if l == "" {
			break // the body, if the scanner gave us one
		}
		k, v, found := strings.Cut(l, ":")
		k = strings.ToLower(k)
		m.Proxy = m.Proxy || found && k == ProxyHeader
		if _, dup := m.Headers[k]; found && !dup && slices.Contains(dast.EvidenceHeaders, k) {
			m.Headers[k] = Line(v, maxHeader)
		}
	}
	return m
}

// Status is the code in a response's start line, 0 when there is none.
func (m Message) Status() int {
	f := strings.Fields(m.Start)
	if len(f) < 2 || !strings.HasPrefix(f[0], "HTTP/") {
		return 0
	}
	n, err := strconv.Atoi(f[1])
	if err != nil || n < 100 || n > 599 {
		return 0
	}
	return n
}

// Hit is one place where a rule matched.
type Hit struct {
	Method, URL   string
	Request       string // head
	Response      string // head
	Attack, Match string
}

// Set collects findings, one per identity.
type Set struct {
	origin    dast.Origin
	templates []string
	found     map[key]*entry

	// Refused counts hits on an answer the egress proxy gave itself, Foreign
	// those outside the target's origin, Invalid those without a usable
	// method, and Dropped those over MaxFindings.
	Refused, Foreign, Invalid, Dropped int
	// Lost are the rules a hit was dropped of: not reporting an issue of
	// theirs doesn't mean it is gone.
	Lost map[string]bool
}

type key struct{ rule, method, path, param string }

type entry struct {
	f    dast.Finding
	urls map[string]bool
}

func NewSet(origin dast.Origin, templates []string) *Set {
	return &Set{origin: origin, templates: templates, found: map[key]*entry{}, Lost: map[string]bool{}}
}

func rank(c dast.Confidence) int {
	return slices.Index([]dast.Confidence{dast.High, dast.Medium, dast.Low}, c)
}

// Add records a hit of f, which has every field but where it is.
func (s *Set) Add(f dast.Finding, h Hit) {
	path, clean, ok := Place(s.origin, h.URL)
	req, res := ParseHead(h.Request), ParseHead(h.Response)
	switch {
	case res.Proxy:
		s.Refused++
		return
	case !ok:
		s.Foreign++
		return
	case !method.MatchString(h.Method):
		s.Invalid++
		s.Lost[f.RuleID] = true
		return
	}
	f.Method, f.Path = h.Method, dast.Template(path, s.templates)
	f.Param = Line(f.Param, 4*MaxParam)
	if r := []rune(f.Param); len(r) > MaxParam {
		f.Param = string(r[:MaxParam])
	}
	if f.SiteWide {
		f.Method, f.Path, f.Param = "GET", "/", ""
	}
	target := strings.TrimPrefix(clean, s.origin.String())
	f.Evidence = &dast.Evidence{
		URL: clean, RequestLine: Text(h.Method+" "+target, dast.MaxEvidenceText), RequestHeaders: req.Headers,
		Attack: Text(h.Attack, dast.MaxEvidenceText), Match: Text(h.Match, dast.MaxEvidenceText),
		Status: res.Status(), ResponseHeaders: res.Headers, Steps: []dast.StepEvidence{},
	}
	k := key{f.RuleID, f.Method, f.Path, f.Param}
	e := s.found[k]
	if e == nil {
		if len(s.found) >= MaxFindings {
			s.Dropped++
			s.Lost[f.RuleID] = true
			return
		}
		e = &entry{f: f, urls: map[string]bool{}}
		s.found[k] = e
	} else {
		// The surest hit speaks for all; between equals the choice must not
		// depend on the order requests happened to finish in.
		if cmp.Or(cmp.Compare(rank(f.Confidence), rank(e.f.Confidence)),
			cmp.Compare(severity.Rank(f.Severity), severity.Rank(e.f.Severity)),
			cmp.Compare(len(clean), len(e.f.Evidence.URL)), cmp.Compare(clean, e.f.Evidence.URL),
			cmp.Compare(h.Attack, e.f.Evidence.Attack)) < 0 {
			e.f = f
		}
	}
	if len(e.urls) < maxURLs {
		e.urls[clean] = true
	}
}

// Findings in a fixed order.
func (s *Set) Findings() []dast.Finding {
	keys := slices.SortedFunc(maps.Keys(s.found), func(a, b key) int {
		return cmp.Or(cmp.Compare(a.rule, b.rule), cmp.Compare(a.path, b.path), cmp.Compare(a.method, b.method), cmp.Compare(a.param, b.param))
	})
	out := make([]dast.Finding, 0, len(keys))
	for _, k := range keys {
		e := s.found[k]
		e.f.URLCount = len(e.urls)
		out = append(out, e.f)
	}
	return out
}

// Warnings says what was left out, without a word from the report.
func (s *Set) Warnings(tool string) []string {
	var out []string
	for _, w := range []struct {
		n   int
		why string
	}{
		{s.Foreign, "outside the target's origin were ignored"},
		{s.Invalid, "without a valid method were ignored"},
		{s.Dropped, "over the limit of " + strconv.Itoa(MaxFindings) + " findings were dropped"},
	} {
		if w.n > 0 {
			out = append(out, tool+": "+strconv.Itoa(w.n)+" results "+w.why)
		}
	}
	return out
}

// CWE is "CWE-79" for a positive number, nil otherwise.
func CWE(n string) []string {
	v, err := strconv.Atoi(strings.TrimPrefix(strings.ToUpper(n), "CWE-"))
	if err != nil || v < 1 || v > 99_999 {
		return nil
	}
	return []string{"CWE-" + strconv.Itoa(v)}
}

// SameEndpoint: raw is a URL of the target that belongs to the endpoint path.
func (s *Set) SameEndpoint(raw, path string) bool {
	p, _, ok := Place(s.origin, raw)
	return ok && dast.Template(p, s.templates) == path
}

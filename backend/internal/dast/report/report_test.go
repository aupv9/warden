package report

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/domain/severity"
)

func origin(t testing.TB, s string) dast.Origin {
	o, err := dast.ParseBaseURL(s)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestPlain(t *testing.T) {
	for in, want := range map[string]string{
		"<p>One.</p><p>Two &amp; three</p>":            "One.\nTwo & three",
		"&lt;script&gt;alert(1)&lt;/script&gt;x":       "alert(1)x",
		"<scr<b>ipt>a</scr</b>ipt>":                    "a",
		"a < b and c > d":                              "a < b and c > d",
		"<!-- <p> -->x":                                "x",
		"a\x00\x1b[31mb\u202ec":                        "a[31mbc",
		"<img src=x onerror=alert(1)>":                 "",
		strings.Repeat("<<b>b>", 100) + "end\ufeff":    "end",
		"<a href=\"javascript:alert(1)\">link</a>\xff": "link",
	} {
		if got := Plain(in); got != want {
			t.Errorf("Plain(%.40q) = %.60q, want %q", in, got, want)
		}
	}
	if n := len(Plain(strings.Repeat("é", 1<<20))); n > MaxText {
		t.Errorf("%d bytes", n)
	}
}

func TestPlace(t *testing.T) {
	o := origin(t, "https://shop.test")
	for in, want := range map[string][2]string{
		"https://shop.test":                    {"/", "https://shop.test/"},
		"HTTPS://Shop.Test:443/A?b=<x>#frag":   {"/A", "https://shop.test/A?b=<x>"},
		"https://shop.test?q=1":                {"/", "https://shop.test/?q=1"},
		"https://shop.test/%2e%2e/%zz?a=%":     {"/%2e%2e/%zz", "https://shop.test/%2e%2e/%zz?a=%"},
		"https://shop.test/a?u=http://x@y.z/#": {"/a", "https://shop.test/a?u=http://x@y.z/"},
	} {
		p, u, ok := Place(o, in)
		if !ok || p != want[0] || u != want[1] {
			t.Errorf("%s: %q %q %v", in, p, u, ok)
		}
	}
	for _, in := range []string{
		"", "/a", "http://shop.test/", "https://shop.test:8443/", "https://shop.test.evil.example/", "https://user:pw@shop.test/",
		"https://shop.test@evil.example/", "https://evil.example\\@shop.test/", "//shop.test/", "https://shop.test\n.x/", "javascript://shop.test/",
	} {
		if p, u, ok := Place(o, in); ok {
			t.Errorf("%q accepted: %q %q", in, p, u)
		}
	}
}

func TestParseHead(t *testing.T) {
	m := ParseHead("HTTP/1.1 200 OK\r\nServer: x\r\nSet-Cookie: s=1\r\nserver: y\r\nLocation: " + strings.Repeat("a", 9000) + "\r\n\r\nX-Powered-By: body")
	if m.Status() != 200 || m.Headers["server"] != "x" || len(m.Headers["location"]) < maxHeader-1 || len(m.Headers["location"]) > maxHeader || m.Proxy {
		t.Errorf("%d %d %.80v", m.Status(), len(m.Headers["location"]), m)
	}
	for _, h := range []string{"set-cookie", "x-powered-by"} {
		if _, ok := m.Headers[h]; ok {
			t.Errorf("kept %s", h)
		}
	}
	for _, s := range []string{"", "200", "HTTP/1.1", "HTTP/1.1 99999", "HTTP/1.1 -1", "GET / HTTP/1.1"} {
		if n := ParseHead(s).Status(); n != 0 {
			t.Errorf("%q: %d", s, n)
		}
	}
}

func TestSet(t *testing.T) {
	s := NewSet(origin(t, "http://shop.test"), []string{"/users/{id}"})
	f := dast.Finding{Tool: "zap", RuleID: "1", Severity: severity.Low, Confidence: dast.Low}
	hit := func(m, u string) Hit { return Hit{Method: m, URL: u, Response: "HTTP/1.1 200 OK\r\n"} }
	s.Add(f, hit("GET", "http://shop.test/users/7?a=1"))
	f.Confidence = dast.High
	s.Add(f, hit("GET", "http://shop.test/users/8?a=1"))
	f.Confidence = dast.Medium
	s.Add(f, hit("GET", "http://shop.test/users/8?a=1"))
	s.Add(f, hit("GET", "http://evil.example/users/8"))
	s.Add(f, hit("get", "http://shop.test/users/8"))
	s.Add(f, Hit{Method: "GET", URL: "http://shop.test/x", Response: "HTTP/1.1 403 Forbidden\r\nX-Warden-Error: scope\r\n"})
	got := s.Findings()
	if len(got) != 1 || got[0].Path != "/users/{id}" || got[0].URLCount != 2 || got[0].Confidence != dast.High || got[0].Evidence.URL != "http://shop.test/users/8?a=1" {
		t.Fatalf("%+v", got)
	}
	if s.Foreign != 1 || s.Invalid != 1 || s.Refused != 1 || !s.Lost["1"] {
		t.Errorf("%+v", s)
	}
	if w := strings.Join(s.Warnings("zap"), "\n"); strings.Contains(w, "evil") || strings.Count(w, "\n") != 1 {
		t.Error(w)
	}
}

func TestSetIsBounded(t *testing.T) {
	s := NewSet(origin(t, "http://shop.test"), nil)
	for i := range MaxFindings + 10 {
		s.Add(dast.Finding{RuleID: "r", Param: strings.Repeat("p", i%7) + string(rune('A'+i%26)) + strings.Repeat("q", i/182)}, Hit{Method: "GET", URL: "http://shop.test/a"})
	}
	if len(s.Findings()) > MaxFindings {
		t.Error(len(s.Findings()))
	}
	// The largest evidence still fits the database's 64 KB.
	big := strings.Repeat("\"<é", 1<<16)
	var head strings.Builder
	head.WriteString("HTTP/1.1 200 OK\r\n")
	for _, h := range dast.EvidenceHeaders {
		head.WriteString(h + ": " + big + "\r\n")
	}
	s = NewSet(origin(t, "http://shop.test"), nil)
	s.Add(dast.Finding{RuleID: "r"}, Hit{Method: "GET", URL: "http://shop.test/" + big, Request: head.String(), Response: head.String(), Attack: big, Match: big})
	b, err := json.Marshal(s.Findings()[0].Evidence)
	if err != nil || len(b) > 65536 {
		t.Errorf("%d bytes, %v", len(b), err)
	}
}

// tag is what a reader's browser could take for a tag or a comment.
var tag = regexp.MustCompile(`(?s)<!--.*?-->|</?[a-zA-Z!?][^<>]*>`)

// A target shapes this text: none may take more than one pass.
func TestPlainIsLinear(t *testing.T) {
	const n = 8 * MaxText
	for _, s := range []string{
		strings.Repeat("<a", n/3) + strings.Repeat(">", n/3), strings.Repeat("<", n/2) + strings.Repeat("a>", n/4),
		strings.Repeat("<!--<b>", n/7), strings.Repeat("<!--", n/4), strings.Repeat("<a ", n/3), strings.Repeat("<scr<b>ipt>", n/11),
		strings.Repeat("<!--<a", n/12) + strings.Repeat(">-->", n/8), strings.Repeat("-->", n/3), strings.Repeat("<!-<b>-", n/8) + "-->",
		strings.Repeat("\n ", n/2), strings.Repeat("</p ", n/4), strings.Repeat("&lt;a", n/5),
	} {
		start := time.Now()
		for range 3 {
			if p := Plain(s); tag.MatchString(p) {
				t.Fatalf("a tag is left of %.20q", s)
			}
		}
		// Milliseconds each; one that starts over after each tag takes many seconds.
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("%.20q: %v for 3 texts", s, d)
		}
	}
}

func FuzzPlain(f *testing.F) {
	f.Add("<a<a<a>>>x<!-<b>- <c> --> d")
	f.Add("a <!--> b <!--- > <i --> c < d > e")
	f.Add("<p>a</p>&lt;b&gt;")
	f.Add("<scr<b>ipt>\x00\u202e")
	f.Fuzz(func(t *testing.T, s string) {
		p := Plain(s)
		if len(p) > MaxText || !utf8.ValidString(p) || strings.ContainsAny(p, "\x00\x1b\r\u202e\u200b") {
			t.Fatalf("%q", p)
		}
		if tag.MatchString(p) {
			t.Fatalf("a tag is left in %q", p)
		}
	})
}

func FuzzPlace(f *testing.F) {
	f.Add("http://shop.test/a?b#c")
	f.Add("http://u@shop.test/a")
	f.Fuzz(func(t *testing.T, s string) {
		o := origin(t, "http://shop.test")
		p, u, ok := Place(o, s)
		if !ok {
			return
		}
		if !strings.HasPrefix(p, "/") || !strings.HasPrefix(u, "http://shop.test/") || strings.ContainsAny(u, "#\n\x00") || len(u) > dast.MaxEvidenceText {
			t.Fatalf("%q -> %q %q", s, p, u)
		}
	})
}

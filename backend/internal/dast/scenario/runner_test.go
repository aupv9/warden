package scenario

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aupv9/warden/backend/internal/dast"
)

func TestMain(m *testing.M) {
	raceQuiet = time.Millisecond
	os.Exit(m.Run())
}

func writeFile(t *testing.T, name string, b []byte) {
	t.Helper()
	if err := os.WriteFile(name, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Every example against the shop with its bug, without it, and with a shop
// whose preparation fails.
func TestExamplesAgainstShop(t *testing.T) {
	violated := map[string][]string{
		"order-access":      {"refused", "note-not-shown"},
		"admin-only":        {"refused", "not-created"},
		"negative-quantity": {"refused", "total-not-lower"},
		"ship-unpaid":       {"refused", "still-unpaid"},
		"voucher-once":      {"rejected"},
		"withdraw-race":     {"one-withdrawal", "not-overdrawn"},
	}
	for _, e := range Examples() {
		race := e.Key == "withdraw-race"
		t.Run(e.Key+"/bug", func(t *testing.T) {
			s := newShop(e.Key)
			out, raw := scan(t, t.Context(), newFakeProxy(t, s).input(e.Body))
			if o := out.Outcomes[0]; o.Result != dast.Violated || o.Version != 3 {
				t.Fatalf("%+v\n%s", o, raw)
			}
			var got []string
			for _, f := range out.Findings {
				got = append(got, f.Param)
				if f.RuleID != "biz."+e.Key || f.Title != e.Title || f.Confidence != dast.High || f.Method == "" ||
					len(f.CWE) != 1 || strings.Contains(f.Path, "_id") || f.Evidence.Status == 0 {
					t.Errorf("%+v", f)
				}
				last := f.Evidence.Steps[len(f.Evidence.Steps)-1]
				if last.ID != f.Param || last.OK || last.Expected == "" || last.Actual == "" {
					t.Errorf("%+v", last)
				}
			}
			if !slices.Equal(got, violated[e.Key]) {
				t.Errorf("violated %v\n%s", got, raw)
			}
			if !out.Rules["biz."+e.Key] {
				t.Error("the rule ran")
			}
			if left := s.left(); len(left) > 0 {
				t.Errorf("left behind: %v", left)
			}
		})
		t.Run(e.Key+"/fixed", func(t *testing.T) {
			s := newShop("")
			out, raw := scan(t, t.Context(), newFakeProxy(t, s).input(e.Body))
			if o := out.Outcomes[0]; o.Result != dast.Passed || o.Reason != nil || len(out.Findings) > 0 {
				t.Fatalf("%+v\n%s", o, raw)
			}
			// A race that passed proves nothing.
			for _, a := range violated[e.Key] {
				if out.Passed[[2]string{"biz." + e.Key, a}] == race {
					t.Errorf("%s: proof %v", a, !race)
				}
			}
			if left := s.left(); len(left) > 0 {
				t.Errorf("left behind: %v", left)
			}
		})
		t.Run(e.Key+"/broken setup", func(t *testing.T) {
			s := newShop(e.Key)
			s.broken = true
			out, raw := scan(t, t.Context(), newFakeProxy(t, s).input(e.Body))
			o := out.Outcomes[0]
			if o.Result != dast.Inconclusive || o.Reason == nil || !strings.Contains(*o.Reason, "422") ||
				len(out.Findings)+len(out.Passed)+len(out.Rules) > 0 || len(o.Leftover) > 0 {
				t.Fatalf("%+v\n%s", out, raw)
			}
		})
	}
}

// script answers requests by "METHOD /path".
type script map[string]http.HandlerFunc

func (s script) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h := s[r.Method+" "+r.URL.Path]; h != nil {
		h(w, r)
		return
	}
	w.WriteHeader(404)
}

func says(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

// make a scenario that captures {x} from POST /x and does something with it.
func withCapture(steps, asserts string) []byte {
	return []byte(scen("setup:\n  - {id: make, as: ann, request: {method: POST, path: /x}, capture: {x: /x}}", steps, asserts))
}

// Values from the target can't lead a request elsewhere, or add to it.
func TestHostileCaptures(t *testing.T) {
	body := withCapture(`  - id: s
    as: ann
    request:
      method: POST
      path: /items/{x}/edit
      query: {q: "{x}"}
      json: {whole: "{x}", part: "a {x}"}`, oneAssert)
	header := withCapture(`  - {id: s, as: ann, request: {method: GET, path: /h, headers: {if-match: "{x}"}}}`, oneAssert)
	for _, x := range []string{
		"..", ".", ". ", "...", "../admin", "a/b", `a\b`, "%2e%2e", "%2f", "a%00", "..;", "a;b", "a?b=1", "a#b", "a\r\nX: y", "\x00", "",
		"//evil.test", "http://evil.test/", "\u2024\u2024", "\uff0e\uff0e", strings.Repeat("a", 300),
	} {
		b, _ := json.Marshal(map[string]string{"x": x})
		p := newFakeProxy(t, script{"POST /x": says(200, string(b))})
		out, _ := scan(t, t.Context(), p.input(body))
		if o := out.Outcomes[0]; o.Result != dast.Inconclusive || len(p.requests()) != 1 {
			t.Errorf("%q: %+v, %v", x, o, p.requests())
		}
	}
	for _, x := range []string{"a\r\nCookie: b", "a\nb", "é", " a", strings.Repeat("a", 2000)} {
		b, _ := json.Marshal(map[string]string{"x": x})
		p := newFakeProxy(t, script{"POST /x": says(200, string(b))})
		out, _ := scan(t, t.Context(), p.input(header))
		if o := out.Outcomes[0]; o.Result != dast.Inconclusive || len(p.requests()) != 1 {
			t.Errorf("header %q: %+v", x, o)
		}
	}
	// What may pass is escaped, and JSON keeps its type.
	for x, want := range map[string]seen{
		`"a b&c=d\"é"`: {}, // " isn't for paths
		`"a b&c=dé"`:   {uri: "/items/a%20b&c=d%C3%A9/edit?q=a+b%26c%3Dd%C3%A9", body: `{"whole":"a b&c=dé","part":"a a b&c=dé"}`},
		`12.50`:        {uri: "/items/12.50/edit?q=12.50", body: `{"whole":12.50,"part":"a 12.50"}`},
		`true`:         {uri: "/items/true/edit?q=true", body: `{"whole":true,"part":"a true"}`},
		`null`:         {}, `{"a":1}`: {}, `[1]`: {},
	} {
		p := newFakeProxy(t, script{"POST /x": says(200, `{"x":`+x+`}`)})
		scan(t, t.Context(), p.input(body))
		rs := p.requests()
		if want.uri == "" {
			if len(rs) != 1 {
				t.Errorf("%s: %v", x, rs)
			}
			continue
		}
		if len(rs) != 2 || rs[1].uri != "http://shop.invalid"+want.uri || rs[1].body != want.body {
			t.Errorf("%s: %+v", x, rs)
		}
	}
}

// Answers that show nothing about the rule are never a pass or a violation.
func TestInconclusiveAnswers(t *testing.T) {
	excludes := `  - {id: ok, step: s, body_excludes: "{x}"}`
	get := func(rest string) string {
		return "  - {id: s, as: ann, request: {method: GET, path: /s}" + rest + "}"
	}
	for _, c := range []struct {
		name, step, assert string
		answer             http.HandlerFunc
		want               dast.ScenarioResult
		reason             string
	}{
		{"refused", get(""), oneAssert, says(403, "{}"), dast.Passed, ""},
		{"allowed", get(""), oneAssert, says(200, "{}"), dast.Violated, ""},
		{"signed out", get(""), oneAssert, says(401, "{}"), dast.Inconclusive, "isn't signed in"},
		{"sign-in page", get(""), oneAssert, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "/account/login?next=/s")
			w.WriteHeader(302)
		}, dast.Inconclusive, "sign-in page"},
		{"other redirect", get(""), oneAssert, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "/x")
			w.WriteHeader(302)
		}, dast.Violated, ""},
		{"target down", get(""), oneAssert, says(503, ""), dast.Inconclusive, "the target failed"},
		{"rate limited", get(""), oneAssert, says(429, ""), dast.Inconclusive, "limits requests"},
		{"expected 500", get(""), "  - {id: ok, step: s, status: [500]}", says(500, ""), dast.Passed, ""},
		{"broken off", get(""), oneAssert, func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, dast.Inconclusive, "connection failed"},
		{"require fails", get(", require: {status: 200}"), oneAssert, says(403, ""), dast.Inconclusive, "status 403, not 200"},
		{"require json fails", get(", require: {json: {path: /a, equals: 1}}"), oneAssert, says(403, `{"a":2}`), dast.Inconclusive, "/a is 2"},
		{"no value", get(""), "  - {id: ok, step: s, json: {path: /a, equals: 1}}", says(200, `{"b":1}`), dast.Inconclusive, "/a is absent"},
		{"not json", get(""), "  - {id: ok, step: s, json: {path: /a, absent: true}}", says(200, `<html>`), dast.Inconclusive, "JSON"},
		{"two documents", get(""), "  - {id: ok, step: s, json: {path: /a, absent: true}}", says(200, `{} {"a":1}`), dast.Inconclusive, "JSON"},
		{"absent", get(""), "  - {id: ok, step: s, json: {path: /a, absent: true}}", says(200, `{}`), dast.Passed, ""},
		{"huge number", get(""), "  - {id: ok, step: s, json: {path: /a, less: 1}}", says(200, `{"a":1e999999999}`), dast.Inconclusive, "can't be compared"},
		{"exact decimals", get(""), "  - {id: ok, step: s, json: {path: /a, greater: 0.3}}", says(200, `{"a":0.30000000000000000001}`), dast.Passed, ""},
		{"amount as text", get(""), "  - {id: ok, step: s, json: {path: /a, equals: 10}}", says(200, `{"a":"10.00"}`), dast.Passed, ""},
		{"not equal", get(""), "  - {id: ok, step: s, json: {path: /a, not_equals: b}}", says(200, `{"a":"b"}`), dast.Violated, ""},
		{"no leak", get(""), excludes, says(200, "nothing"), dast.Passed, ""},
		{"leak", get(""), excludes, says(200, "it is CAPTURED!"), dast.Violated, ""},
		{"leak in escaped json", get(""), excludes, says(200, `["\u0043APTURED"]`), dast.Violated, ""},
		{"leak in html", get(""), excludes, says(200, `&#67;APTURED`), dast.Violated, ""},
		{"too long", get(""), excludes, says(200, strings.Repeat("a", maxResponseBody+1)), dast.Inconclusive, "too long"},
		{"compressed", get(""), excludes, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(200)
		}, dast.Inconclusive, "compressed"},
		{"utf-16", get(""), excludes, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=UTF-16")
			w.WriteHeader(200)
		}, dast.Inconclusive, "compressed"},
		{"nothing accepted", get(", repeat: 2"), "  - {id: ok, step: s, count: {status: 200, at_most: 1}}", says(409, ""), dast.Inconclusive, "none was answered"},
		{"none allowed", get(", repeat: 2"), "  - {id: ok, step: s, count: {status: 200, exactly: 0}}", says(409, ""), dast.Passed, ""},
		{"one failed", get(", parallel: 2"), "  - {id: ok, step: s, count: {status: 200, exactly: 0}}", says(503, ""), dast.Inconclusive, "not every request"},
		{"too many for the target", get(", parallel: 9"), "  - {id: ok, step: s, count: {status: 200, exactly: 0}}", says(409, ""), dast.Inconclusive, "limit of 4 connections"},
		{"too many and still broken", get(", parallel: 9"), "  - {id: ok, step: s, count: {status: 200, at_most: 1}}", says(200, ""), dast.Violated, ""},
	} {
		p := newFakeProxy(t, script{"POST /x": says(200, `{"x":"CAPTURED"}`), "GET /s": c.answer})
		out, raw := scan(t, t.Context(), p.input(withCapture(c.step, c.assert)))
		o := out.Outcomes[0]
		if o.Result != c.want || (o.Reason != nil) != (c.reason != "") || c.reason != "" && !strings.Contains(*o.Reason, c.reason) {
			t.Errorf("%s: %+v\n%s", c.name, o, raw)
		}
		if (len(out.Findings) > 0) != (c.want == dast.Violated) || out.Passed[[2]string{"biz.a", "ok"}] != (c.want == dast.Passed) {
			t.Errorf("%s: %+v", c.name, out)
		}
	}
}

func TestProxyRefuses(t *testing.T) {
	for why, want := range map[string]string{
		dast.BlockScope: "outside the target's paths", dast.BlockBudget: "used up", "auth": "isn't signed in",
		"halted": "stopped", "whatever": "isn't allowed",
	} {
		p := newFakeProxy(t, newShop(""))
		p.refuse = func(*http.Request) string { return why }
		out, _ := scan(t, t.Context(), p.input(Examples()[0].Body))
		if o := out.Outcomes[0]; o.Result != dast.Inconclusive || !strings.Contains(*o.Reason, want) || len(o.Leftover) > 0 {
			t.Errorf("%s: %+v %s", why, o, *o.Reason)
		}
	}
	// A wrong token.
	p := newFakeProxy(t, newShop(""))
	in := p.input(Examples()[0].Body)
	p.token = "another"
	if out, _ := scan(t, t.Context(), in); out.Outcomes[0].Result != dast.Inconclusive {
		t.Errorf("%+v", out)
	}
}

// Captured values and what looks secret stay out of the evidence.
func TestEvidenceHidesSecrets(t *testing.T) {
	secret := "s3cr3t-" + randomText(20)
	jwt := "eyJ" + strings.Repeat("a", 20) + "." + strings.Repeat("b", 20)
	answer := fmt.Sprintf(`{"x":%q,"copy":%q,"more":"see %s","session_token":"%s","jwt":%q,"pin":1234,"plain":"%s"}`,
		secret, secret, secret, secret[7:], jwt, strings.Repeat("p", 300))
	p := newFakeProxy(t, script{"POST /x": says(200, answer), "GET /s": says(200, answer)})
	out, raw := scan(t, t.Context(), p.input(withCapture(`  - {id: s, as: ann, request: {method: GET, path: /s}, capture: {later: /copy, my_token: /x}}`, `
  - {id: a, step: s, json: {path: /copy, equals: b}}
  - {id: b, step: s, json: {path: /more, equals: b}}
  - {id: c, step: s, json: {path: /session_token, equals: b}}
  - {id: d, step: s, json: {path: /jwt, equals: b}}
  - {id: e, step: s, json: {path: /pin, equals: 1}}
  - {id: f, step: s, json: {path: /plain, equals: "{x}"}}
  - {id: g, step: s, body_excludes: "{x}"}
  - {id: h, compare: {left: "{later}", equals: b}}
  - {id: i, compare: {left: "{my_token}", equals: b}}`)))
	if len(out.Findings) != 9 {
		t.Fatalf("%d findings\n%s", len(out.Findings), raw)
	}
	all, err := json.Marshal([]any{out.Findings, out.Outcomes, out.Warnings})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{secret, secret[7:], jwt, "1234", strings.Repeat("p", 100), p.token} {
		if strings.Contains(string(all), s) || strings.Contains(string(raw), s) {
			t.Errorf("%q is in\n%s", s, raw)
		}
	}
}

// Parallel requests all have their connection before the first is sent, each
// actor has its own, and nothing follows a redirect or keeps a cookie.
func TestParallelAndIsolation(t *testing.T) {
	var waiting atomic.Int32
	all := make(chan struct{})
	var once sync.Once
	target := script{
		"GET /p": func(w http.ResponseWriter, r *http.Request) {
			if waiting.Add(1) == 4 {
				once.Do(func() { close(all) })
			}
			select {
			case <-all:
				w.WriteHeader(200)
			case <-time.After(5 * time.Second):
				w.WriteHeader(409)
			}
		},
		"GET /r": func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
				w.WriteHeader(400)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "id", Value: r.Header.Get("X-Actor")})
			w.Header().Set("Location", "http://evil.invalid/")
			w.WriteHeader(302)
		},
	}
	p := newFakeProxy(t, target)
	body := `key: iso
title: t
severity: low
actors: [ann, bob]
steps:
  - {id: p, as: ann, request: {method: GET, path: /p}, parallel: 4}
  - {id: r1, as: ann, request: {method: GET, path: /r}}
  - {id: r2, as: bob, request: {method: GET, path: /r}}
  - {id: r3, as: anonymous, request: {method: GET, path: /r}}
  - {id: r4, as: ann, request: {method: GET, path: /r}, repeat: 2}
assert:
  - {id: together, step: p, count: {status: 200, exactly: 4}}
  - {id: a, step: r1, status: 302}
  - {id: b, step: r2, status: 302}
  - {id: c, step: r3, status: 302}
  - {id: d, step: r4, count: {status: 302, exactly: 2}}
`
	out, raw := scan(t, t.Context(), p.input([]byte(body)))
	if out.Outcomes[0].Result != dast.Passed || len(out.Passed) != 0 {
		t.Fatalf("%s", raw)
	}
	conns, actors := map[string]bool{}, []string{}
	for _, r := range p.requests() {
		if conns[r.conn] {
			t.Errorf("a connection was used twice: %+v", r)
		}
		conns[r.conn] = true
		if !strings.HasPrefix(r.uri, "http://shop.invalid/") {
			t.Errorf("%+v", r)
		}
		actors = append(actors, r.actor)
	}
	if want := []string{"ann", "ann", "ann", "ann", "ann", "bob", "anonymous", "ann", "ann"}; !slices.Equal(actors, want) {
		t.Errorf("%v", actors)
	}
}

// Stopping midway: the request under way may finish, what it made is removed,
// and the other scenarios don't start.
func TestStoppedMidway(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := newShop("")
	p := newFakeProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.URL.Path == "/carts" {
			cancel()
			time.Sleep(300 * time.Millisecond)
		}
		s.ServeHTTP(w, r)
	}))
	ex := Examples()
	voucher := ex[slices.IndexFunc(ex, func(d Draft) bool { return d.Key == "voucher-once" })]
	out, raw := scan(t, ctx, p.input(voucher.Body, ex[0].Body))
	for _, o := range out.Outcomes {
		if o.Result != dast.Inconclusive || !strings.Contains(*o.Reason, "stopped") || len(o.Leftover) > 0 {
			t.Errorf("%+v", o)
		}
	}
	if left := s.left(); len(left) > 0 {
		t.Errorf("left behind %v\n%s", left, raw)
	}
	var got []string
	for _, r := range p.requests() {
		got = append(got, r.method)
	}
	if !slices.Equal(got, []string{"POST", "DELETE"}) {
		t.Errorf("%v", got)
	}
}

func TestTimeUp(t *testing.T) {
	s := newShop("")
	p := newFakeProxy(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/voucher") {
			select {
			case <-r.Context().Done():
			case <-time.After(20 * time.Second):
			}
			return
		}
		s.ServeHTTP(w, r)
	}))
	ex := Examples()
	in := p.input(ex[slices.IndexFunc(ex, func(d Draft) bool { return d.Key == "voucher-once" })].Body)
	files, _ := Tool{}.Files(in)
	var run_ runInput
	_ = json.Unmarshal(files[runFile], &run_)
	run_.Seconds = 8
	var rep report
	start := time.Now()
	if err := run(t.Context(), run_, func(r report) error { rep = r; return nil }); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("took %v", d)
	}
	if r := rep.Scenarios[0]; r.result() != dast.Inconclusive || len(r.Leftover) > 0 || len(s.left()) > 0 {
		t.Errorf("%+v, left %v", r, s.left())
	}
}

func TestLeftover(t *testing.T) {
	top := "teardown:\n  - {as: ann, request: {method: DELETE, path: '/x/{x}'}}\n  - {as: ann, request: {method: DELETE, path: /gone}}\n" +
		"setup:\n  - {id: make, as: ann, request: {method: POST, path: /x}, capture: {x: /x}}"
	body := []byte(scen(top, oneStep, oneAssert))
	run := func(s script) ([]string, []string, int) {
		p := newFakeProxy(t, s)
		out, _ := scan(t, t.Context(), p.input(body))
		return out.Outcomes[0].Leftover, out.Warnings, len(p.requests())
	}
	// Cleaning up fails.
	left, warn, _ := run(script{"POST /x": says(201, `{"x":7}`), "GET /x": says(403, ""), "DELETE /x/7": says(409, "")})
	if len(left) != 1 || left[0] != "teardown-1 (DELETE /x/{x}): status 409" || len(warn) != 1 || !strings.Contains(warn[0], left[0]) {
		t.Errorf("%q %q", left, warn)
	}
	// Something may have been made, but nobody knows its id.
	if left, _, _ := run(script{"POST /x": says(201, `oops`)}); len(left) != 1 || !strings.Contains(left[0], "wasn't captured") {
		t.Errorf("%q", left)
	}
	// Nothing was made.
	if left, _, _ := run(script{"POST /x": says(400, ``)}); len(left) != 0 {
		t.Errorf("%q", left)
	}
	// A busy target gets another chance.
	var tries atomic.Int32
	left, _, n := run(script{"POST /x": says(201, `{"x":7}`), "GET /x": says(403, ""), "DELETE /x/7": func(w http.ResponseWriter, _ *http.Request) {
		if tries.Add(1) == 1 {
			w.WriteHeader(503)
		}
	}})
	if len(left) != 0 || n != 5 {
		t.Errorf("%q after %d requests", left, n)
	}
}

// Generated values differ between rounds and runs.
func TestGenerated(t *testing.T) {
	body := []byte(scen("rounds: 3\nvariables: {i: {generate: id}, e: {generate: email}, u: {generate: uuid}, n: {generate: number}}",
		`  - {id: s, as: ann, request: {method: POST, path: "/x/{i}", json: {e: "{e}", u: "{u}", n: "{n}"}}, parallel: 2}`,
		"  - {id: ok, step: s, count: {status: 404, exactly: 2}}"))
	p := newFakeProxy(t, script{})
	out, raw := scan(t, t.Context(), p.input(body))
	if out.Outcomes[0].Result != dast.Passed {
		t.Fatalf("%s", raw)
	}
	n := map[string]int{}
	for _, r := range p.requests() {
		n[r.uri+r.body]++
		var b struct {
			E, U string
			N    int
		}
		if err := json.Unmarshal([]byte(r.body), &b); err != nil || !strings.HasSuffix(b.E, "@example.com") || len(b.U) != 36 || b.N < 1e8 {
			t.Errorf("%s: %v", r.body, err)
		}
	}
	if len(n) != 3 {
		t.Errorf("%v", n)
	}
	for k, c := range n {
		if c != 2 {
			t.Errorf("%s: %d", k, c)
		}
	}
}

// Over TLS the runner trusts the scan's CA and nothing else.
func TestTLS(t *testing.T) {
	target := httptest.NewTLSServer(says(403, "{}"))
	defer target.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user, _, ok := proxyAuth(r); r.Method != "CONNECT" || r.Host != "example.com:443" || !ok || user != "scenario+ann" {
			w.Header().Set(dast.ProxyErrorHeader, dast.BlockClient)
			w.WriteHeader(403)
			return
		}
		up, err := net.Dial("tcp", target.Listener.Addr().String())
		if err != nil {
			t.Error(err)
			return
		}
		down, _, _ := w.(http.Hijacker).Hijack()
		_, _ = io.WriteString(down, "HTTP/1.1 200 OK\r\n\r\n")
		go func() { _, _ = io.Copy(up, down); _ = up.Close() }()
		_, _ = io.Copy(down, up)
		_ = down.Close()
	}))
	defer proxy.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: target.Certificate().Raw})
	p := &fakeProxy{Server: proxy, token: "x"}
	for _, c := range []struct {
		ca   []byte
		want dast.ScenarioResult
	}{{ca, dast.Passed}, {nil, dast.Inconclusive}} {
		in := p.input([]byte(scen("", oneStep, oneAssert)))
		in.Origin, in.CAPEM = dast.Origin{Scheme: "https", Host: "example.com", Port: 443}, c.ca
		if out, raw := scan(t, t.Context(), in); out.Outcomes[0].Result != c.want {
			t.Errorf("want %s: %s", c.want, raw)
		}
	}
	in := p.input([]byte(strings.Replace(strings.Replace(scen("", oneStep, oneAssert), "as: ann", "as: anonymous", 1), "[ann]", "[]", 1)))
	in.Origin, in.CAPEM = dast.Origin{Scheme: "https", Host: "example.com", Port: 443}, ca
	if out, _ := scan(t, t.Context(), in); !strings.Contains(*out.Outcomes[0].Reason, "refused by the egress proxy") {
		t.Errorf("%s", *out.Outcomes[0].Reason)
	}
}

func TestMainFails(t *testing.T) {
	dir := t.TempDir()
	token := randomText(30)
	for name, content := range map[string]string{
		"missing": "", "not json": "{" + token, "bad scenario": `{"proxy_token":"` + token + `","scenarios":[{"key":"a","body":"` + token + `"}]}`,
		"bad ca": `{"ca_pem":"` + token + `"}`,
	} {
		_ = os.Remove(dir + "/run.json")
		if content != "" {
			writeFile(t, dir+"/run.json", []byte(content))
		}
		var stderr strings.Builder
		if code := Main(t.Context(), dir, dir, &stderr); code != 1 || stderr.Len() == 0 || strings.Contains(stderr.String(), token) {
			t.Errorf("%s: %d %q", name, code, stderr.String())
		}
	}
}

// FuzzCapture: whatever a target makes us capture, a request keeps its host
// and its route however often a server decodes the path, gains no parameter,
// header or JSON member, and the value arrives unchanged.
func FuzzCapture(f *testing.F) {
	for _, s := range []string{"1", "..", "a/b", "%2e%2e%2f", `"}{`, "a&b=c", "a\r\nb: c", "\u2028", "..%00", "é", "+ +", "a:b@c", "~", "\xff"} {
		f.Add(s)
	}
	d, probs := parse([]byte(withCapture(`  - id: s
    as: ann
    request:
      method: POST
      path: /base/{x}/a-{x}/end
      query: {q: "{x}", r: "1"}
      headers: {if-match: "{x}"}
      json: {whole: "{x}", part: "<{x}>"}`, oneAssert)))
	if len(probs) > 0 {
		f.Fatal(probs)
	}
	r := d.Steps[0].Request
	pathOnly, bodyOnly := r, r
	pathOnly.Headers, pathOnly.JSON, pathOnly.Query = nil, nil, nil
	bodyOnly.Path, bodyOnly.Headers = literal("/b"), nil
	headerOnly := request{Method: "GET", Path: literal("/h"), Headers: r.Headers}
	f.Fuzz(func(t *testing.T, x string) {
		e := env{"x": {'s', x}}
		const origin = "http://shop.invalid:81"
		if req, err := e.request(pathOnly, origin); err == nil {
			if req.URL.Host != "shop.invalid:81" || req.URL.RawQuery != "" || req.URL.Fragment != "" || req.URL.User != nil {
				t.Fatalf("%q went to %s", x, req.URL)
			}
			p := req.URL.EscapedPath()
			for range 5 {
				seg := strings.Split(p, "/")
				if len(seg) != 5 || seg[1] != "base" || seg[4] != "end" || strings.Trim(seg[2], ". ") == "" || strings.ContainsAny(p, "\\;?#\x00\r\n") {
					t.Fatalf("%q changed the route: %q", x, p)
				}
				next, err := url.PathUnescape(p)
				if err != nil || next == p {
					break
				}
				p = next
			}
			if !(dast.Scope{Include: []string{"/base"}, Methods: []string{"POST"}}).Allows(req.Method, req.URL.EscapedPath()) {
				t.Fatalf("%q left the scope", x)
			}
		}
		if req, err := e.request(bodyOnly, origin); err == nil {
			if q := req.URL.Query(); len(q) != 2 || len(q["q"]) != 1 || q["q"][0] != x || q.Get("r") != "1" {
				t.Fatalf("%q: query %v", x, q)
			}
			b, _ := io.ReadAll(req.Body)
			var got map[string]string
			if err := json.Unmarshal(b, &got); err != nil || len(got) != 2 {
				t.Fatalf("%q: %s: %v", x, b, err)
			}
			if want := strings.ToValidUTF8(x, ""); want == x && (got["whole"] != x || got["part"] != "<"+x+">") {
				t.Fatalf("%q: %s", x, b)
			}
		}
		if req, err := e.request(headerOnly, origin); err == nil {
			if v := req.Header.Values("If-Match"); len(v) != 1 || v[0] != x || strings.ContainsAny(x, "\r\n\x00") || len(req.Header) != 4 {
				t.Fatalf("%q: %v", x, req.Header)
			}
		}
		// Numbers are compared within bounds.
		start := time.Now()
		for _, op := range compareOps {
			holds(op, scalar{'n', x}, scalar{'n', "1"})
		}
		if time.Since(start) > time.Second {
			t.Fatalf("comparing %q took too long", x)
		}
	})
}

func TestSecretName(t *testing.T) {
	for s, want := range map[string]bool{
		"/data/accessToken": true, "/apiKey": true, "/api_key": true, "/passwords/0": true, "sessionId": true, "/pin": true,
		"/total": false, "/key": false, "/author": false, "/shipping": false, "/items/0/id": false,
	} {
		if secretName(s) != want {
			t.Errorf("%s: %v", s, !want)
		}
	}
}

// "Must be refused; if it isn't, remove what it made" has a pass, although a
// refusal has nothing to capture. A capture anything else needs still counts.
func TestCaptureForTeardownOnly(t *testing.T) {
	doc := func(extra string) []byte {
		return []byte(`key: refused
title: t
severity: low
actors: [customer_a]
steps:
  - id: make
    as: customer_a
    request: {method: POST, path: /x, json: {n: -1}}
    capture: {made: /id}
` + extra + `teardown:
  - as: customer_a
    request: {method: DELETE, path: "/x/{made}"}
`)
	}
	const refused = "assert:\n  - {id: refused, step: make, status: [422]}\n"
	for name, c := range map[string]struct {
		extra  string
		status int
		body   string
		want   dast.ScenarioResult
		left   int
		gone   bool
	}{
		"refused":           {refused, 422, `{}`, dast.Passed, 0, false},
		"made":              {refused, 201, `{"id": 7}`, dast.Violated, 0, true},
		"made without id":   {refused, 201, `{}`, dast.Violated, 1, false},
		"an assertion's":    {"assert:\n  - {id: refused, step: make, status: [422]}\n  - {id: b, step: make, body_excludes: \"{made}\"}\n", 422, `{}`, dast.Inconclusive, 0, false},
		"a later request's": {"  - {id: look, as: customer_a, request: {method: GET, path: \"/x/{made}\"}}\n" + refused, 422, `{}`, dast.Inconclusive, 0, false},
	} {
		gone := false
		p := newFakeProxy(t, script{"POST /x": says(c.status, c.body), "DELETE /x/7": func(w http.ResponseWriter, _ *http.Request) { gone = true; w.WriteHeader(204) }})
		out, _ := scan(t, t.Context(), p.input(doc(c.extra)))
		if len(out.Outcomes) != 1 || out.Outcomes[0].Result != c.want || len(out.Outcomes[0].Leftover) != c.left || gone != c.gone {
			t.Errorf("%s: %+v, removed %v", name, out.Outcomes, gone)
		}
	}
}

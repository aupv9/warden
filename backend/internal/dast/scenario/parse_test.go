package scenario

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestExamples(t *testing.T) {
	ex := Examples()
	if len(ex) != 6 {
		t.Fatalf("%d examples", len(ex))
	}
	var cwes []string
	for _, e := range ex {
		in, probs := Parse(e.Body)
		if len(probs) > 0 {
			t.Fatalf("%s: %+v", e.Key, probs)
		}
		cwes = append(cwes, in.CWE...)
		again, probs := Parse(in.Canonical)
		if len(probs) > 0 || !reflect.DeepEqual(in, again) {
			t.Fatalf("%s: %+v\n%s", e.Key, probs, in.Canonical)
		}
	}
	slices.Sort(cwes)
	if want := []string{"CWE-20", "CWE-362", "CWE-639", "CWE-841", "CWE-841", "CWE-862"}; !slices.Equal(cwes, want) {
		t.Fatal(cwes)
	}
}

// scen builds a scenario from parts; an empty part is left out.
func scen(top, steps, asserts string) string {
	return "key: a\ntitle: A\nseverity: high\nactors: [ann]\n" + top + "\nsteps:\n" + steps + "\nassert:\n" + asserts + "\n"
}

const (
	oneStep   = "  - {id: s, as: ann, request: {method: GET, path: /x}}"
	oneAssert = "  - {id: ok, step: s, status: [403]}"
)

func TestInfo(t *testing.T) {
	in, probs := Parse([]byte("\xEF\xBB\xBF# comment\n" + `
key: full-one
title: Everything at once
description: |
  Two lines
  of text.
severity: low
cwe: [CWE-20, CWE-639]
actors: [bob, ann]
variables: {n: 10, price: 1.50, on: true, day: 2026-01-01, word: "a {b} c", run: {generate: id}, nothing: null}
rounds: 2
setup:
  - id: one
    as: ann
    request:
      method: PUT
      path: /a-b/{run}/x-{n}.json
      query: {q: "{word}", page: 2}
      headers: {If-Match: '"{run}"'}
      json: {list: [1, -2.5e3, "{n}", "{{literal}} {n}", null, true, {}], date: 2026-02-03, big: 123456789012345678901234567890}
    require: {status: 200, json: [{path: /a~1b, equals: null}, {path: /c, exists: true}]}
    capture: {tag: "header: ETag", code: status, id: /list/0}
steps:
  - {id: two, as: anonymous, request: {method: DELETE, path: "/a/{id}", form: {}}, parallel: 3}
  - {id: three, as: bob, request: {method: POST, path: /f, form: {a: "{tag}", b: 1}}, repeat: 4, require: {status: [200, 429]}}
assert:
  - {id: x, step: two, count: {status: [204], exactly: 1}}
  - {id: y, step: three, count: {status: [200], at_most: 0}}
teardown:
  - {as: bob, request: {method: DELETE, path: "/a/{id}"}}
  - {id: teardown-1, as: bob, request: {method: DELETE, path: /b}, require: {status: [204]}}
`))
	if len(probs) > 0 {
		t.Fatal(probs)
	}
	if in.Key != "full-one" || in.Title != "Everything at once" || in.Severity != "low" ||
		!slices.Equal(in.CWE, []string{"CWE-20", "CWE-639"}) || !slices.Equal(in.Actors, []string{"ann", "bob"}) ||
		!slices.Equal(in.Methods, []string{"DELETE", "POST", "PUT"}) || !slices.Equal(in.Asserts, []string{"x", "y"}) ||
		!slices.Equal(in.Paths, []string{"/a-b/{run}/x-{n}.json", "/a/{id}", "/f", "/b"}) {
		t.Fatalf("%+v", in)
	}
	for _, want := range []string{"parallel: 3", "repeat: 4", "rounds: 2", "id: teardown-1", "id: teardown-2", "form: {}",
		"1.50", "-2.5e3", `"2026-02-03"`, "{{literal}} {n}", "123456789012345678901234567890", "exactly: 1", "tag: header:etag", "a {b} c"} {
		if !strings.Contains(string(in.Canonical), want) {
			t.Errorf("no %q in\n%s", want, in.Canonical)
		}
	}
	if again, probs := Parse(in.Canonical); len(probs) > 0 || !reflect.DeepEqual(in, again) {
		t.Fatalf("%+v\n%s\n%s", probs, in.Canonical, again.Canonical)
	}
}

func TestRefused(t *testing.T) {
	step := func(rest string) string { return scen("", "  - {id: s, as: ann, "+rest+"}", oneAssert) }
	req := func(rest string) string { return step("request: {method: POST, path: /x, " + rest + "}") }
	path := func(p string) string { return step("request: {method: GET, path: '" + p + "'}") }
	jwt := "eyJ" + strings.Repeat("a", 20) + "." + strings.Repeat("b", 20)
	many := func(n int, f string) string { return strings.Repeat(f, n) }
	for _, c := range []struct{ name, body, want string }{
		{"empty", "", "empty"},
		{"only a comment", "# x", "empty"},
		{"list", "[]", "must be a mapping"},
		{"not yaml", "a: [", "invalid YAML"},
		{"two documents", scen("", oneStep, oneAssert) + "---\na: 1", "single YAML document"},
		{"not utf-8", "key: \xff", "UTF-8"},
		{"nul", "key: a\x00", "NUL"},
		{"bidi", "key: a # \u202e", "bidirectional"},
		{"zero width", scen("description: \"a\u200bb\"", oneStep, oneAssert), "unprintable"},
		{"too large", strings.Repeat("#", MaxBody+1), "limit"},
		{"too deep", req("json: " + many(40, "[") + many(40, "]")), "levels deep"},
		{"too many nodes", req("json: [" + many(6000, "1,") + "1]"), "YAML nodes"},
		{"anchor", scen("description: &a b", oneStep, oneAssert), "anchors"},
		{"alias", "a: &a b\nc: *a", "aliases"},
		{"merge", "<<: {a: b}", "merge keys"},
		{"tag", scen("description: !!str b", oneStep, oneAssert), "tags"},
		{"binary", scen("description: !!binary aGk=", oneStep, oneAssert), "tags"},
		{"duplicate", "key: a\nkey: b", `duplicate field "key"`},
		{"integer key", "1: a", "plain strings"},
		{"unknown field", scen("script: rm", oneStep, oneAssert), `unknown field "script"`},
		{"unknown step field", step("request: {method: GET, path: /x}, if: x"), `unknown field "if"`},
		{"unknown request field", req("regex: x"), `unknown field "regex"`},
		{"nothing", "{}", `missing "key"`},
		{"bad key", strings.Replace(scen("", oneStep, oneAssert), "key: a", "key: A_b", 1), "key must be"},
		{"bad severity", strings.Replace(scen("", oneStep, oneAssert), "high", "HIGH", 1), "severity must be"},
		{"bad cwe", scen("cwe: 79", oneStep, oneAssert), "cwe must be"},
		{"long title", strings.Replace(scen("", oneStep, oneAssert), "title: A", "title: "+many(300, "x"), 1), "limit is 200"},
		{"anonymous actor", scen("", oneStep, oneAssert)[:0] + strings.Replace(scen("", oneStep, oneAssert), "[ann]", "[ann, anonymous]", 1), "always there"},
		{"actor injection", strings.Replace(scen("", oneStep, oneAssert), "[ann]", "[ann, 'a:b']", 1), "an actor must be"},
		{"unused actor", strings.Replace(scen("", oneStep, oneAssert), "[ann]", "[ann, bob]", 1), "no step uses"},
		{"unknown actor", strings.Replace(scen("", oneStep, oneAssert), "as: ann", "as: bob", 1), "not one of"},
		{"no actor", scen("", "  - {id: s, request: {method: GET, path: /x}}", oneAssert), `needs "as"`},
		{"steps empty", scen("", "  []", oneAssert), "1 to 20"},
		{"steps many", scen("", many(21, oneStep+"\n"), oneAssert), "1 to 20"},
		{"same id", scen("", oneStep+"\n"+oneStep, oneAssert), "another step"},
		{"method", step("request: {method: TRACE, path: /x}"), "method must be"},
		{"method case", step("request: {method: get, path: /x}"), "method must be"},
		{"body in GET", step("request: {method: GET, path: /x, json: {}}"), "has no body"},
		{"both bodies", req("json: {}, form: {}"), "not both"},
		{"absolute url", path("https://evil.test/"), "path must"},
		{"other host", path("//evil.test/"), "path must"},
		{"dots", path("/a/../b"), "path must"},
		{"encoded dots", path("/a/%2e%2e/b"), "path must"},
		{"backslash", path(`/a\b`), "path must"},
		{"query in path", path("/a?b"), "path must"},
		{"unknown capture", path("/{nope}"), "isn't a variable"},
		{"bad capture", path("/{No}"), "after {"},
		{"brace in path", path("/{{x}}"), "braces"},
		{"open brace", req("json: '{x'"), "after {"},
		{"close brace", req("json: 'x}'"), "} without {"},
		{"own capture", step(`request: {method: GET, path: "/{me}"}, capture: {me: /id}`), "isn't a variable"},
		{"header auth", req("headers: {Authorization: x}"), "can't be set"},
		{"header cookie", req("headers: {cookie: x}"), "can't be set"},
		{"header host", req("headers: {Host: x}"), "can't be set"},
		{"header scan", req("headers: {X-Warden-Scan: x}"), "can't be set"},
		{"header proxy", req("headers: {Proxy-Authorization: x}"), "can't be set"},
		{"header method", req("headers: {X-HTTP-Method-Override: DELETE}"), "can't be set"},
		{"header length", req("headers: {Content-Length: 1}"), "can't be set"},
		{"header name injection", req(`headers: {"accept\nhost": x}`), "without braces"},
		{"header injection", req(`headers: {accept: "a\nhost: b"}`), "headers can't carry"},
		{"header twice", req("headers: {accept: a, Accept: b}"), "twice"},
		{"capture name", step(`request: {method: GET, path: /x}, capture: {A-b: /id}`), "the name"},
		{"capture cookie", step(`request: {method: GET, path: /x}, capture: {a: "header:Set-Cookie"}`), "can't be captured"},
		{"capture pointer", step(`request: {method: GET, path: /x}, capture: {a: id}`), "JSON pointer"},
		{"capture twice", scen("variables: {a: 1}", `  - {id: s, as: ann, request: {method: GET, path: /x}, capture: {a: /id}}`, oneAssert), "already defined"},
		{"brace in name", req(`json: {"{a}": 1}`), "names hold no captures"},
		{"hex number", req("json: 0x10"), "plain decimal"},
		{"infinite", req("json: .inf"), "plain decimal"},
		{"no value", req("json: {a: }"), "is missing"},
		{"jwt", req("json: " + jwt), "looks like a secret"},
		{"jwt variable", scen("variables: {a: "+jwt+"}", oneStep, oneAssert), "looks like a secret"},
		{"generator", scen("variables: {a: {generate: script}}", oneStep, oneAssert), "generate must be"},
		{"repeat and parallel", step("request: {method: GET, path: /x}, repeat: 2, parallel: 2"), "not both"},
		{"too parallel", step("request: {method: GET, path: /x}, parallel: 21"), "from 1 to 20"},
		{"parallel is text", step("request: {method: GET, path: /x}, parallel: '2'"), "from 1 to 20"},
		{"parallel capture", step("request: {method: GET, path: /x}, parallel: 2, capture: {a: /b}"), "many answers"},
		{"parallel setup", scen("setup: [{id: t, as: ann, request: {method: GET, path: /x}, parallel: 2}]", oneStep, oneAssert), `unknown field "parallel"`},
		{"rounds without race", scen("rounds: 2", oneStep, oneAssert), "rounds are for races"},
		{"too many requests", scen("rounds: 10", many(1, "  - {id: a, as: ann, request: {method: GET, path: /x}, parallel: 20}\n  - {id: b, as: ann, request: {method: GET, path: /x}, parallel: 20}\n  - {id: s, as: ann, request: {method: GET, path: /x}, repeat: 20}"), "  - {id: ok, step: s, count: {status: [200], at_most: 1}}"), "the limit is 500"},
		{"assert no step", scen("", oneStep, "  - {id: ok, step: t, status: [200]}"), "no step"},
		{"assert no kind", scen("", oneStep, "  - {id: ok, step: s}"), "needs one of"},
		{"assert two kinds", scen("", oneStep, "  - {id: ok, step: s, status: [200], json: {path: /a, exists: true}}"), "not both"},
		{"assert same id", scen("", oneStep, oneAssert+"\n"+oneAssert), "another assertion"},
		{"assert regex", scen("", oneStep, "  - {id: ok, step: s, json: {path: /a, matches: x}}"), `unknown field "matches"`},
		{"absent false", scen("", oneStep, "  - {id: ok, step: s, json: {path: /a, absent: false}}"), "must be true"},
		{"status text", scen("", oneStep, "  - {id: ok, step: s, status: [2xx]}"), "whole number"},
		{"count on one", scen("", oneStep, "  - {id: ok, step: s, count: {status: [200], at_most: 1}}"), "count is for"},
		{"excludes text", scen("", oneStep, "  - {id: ok, step: s, body_excludes: secret}"), "one {capture}"},
		{"401 unproven", scen("", oneStep, "  - {id: ok, step: s, status: [401, 403]}"), "isn't signed in"},
		{"compare constants", scen("", oneStep, "  - {id: ok, compare: {left: 1, less: 2}}"), "captured in steps"},
		{"empty require", step("request: {method: GET, path: /x}, require: {}"), "require needs"},
	} {
		in, probs := Parse([]byte(c.body))
		if !slices.ContainsFunc(probs, func(p Problem) bool { return strings.Contains(p.Message, c.want) }) {
			t.Errorf("%s: want %q, got %+v", c.name, c.want, probs)
		}
		if in.Canonical != nil {
			t.Errorf("%s: accepted", c.name)
		}
		for _, p := range probs {
			if strings.Contains(p.Message, jwt) {
				t.Errorf("%s: the problem quotes the secret", c.name)
			}
		}
	}
}

func TestProblemLine(t *testing.T) {
	_, probs := Parse([]byte("key: a\ntitle: A\nseverity: high\nsteps:\n  - id: s\n    as: anonymous\n    wait: 3\n    request: {method: GET, path: /}\nassert:\n  - {id: a, step: s, status: 200}\n"))
	if len(probs) != 1 || probs[0].Line != 7 || probs[0].Column != 5 {
		t.Fatalf("%+v", probs)
	}
}

// A 401 counts once an earlier step shows that the actor was signed in.
func TestUnauthorizedAfterSuccess(t *testing.T) {
	for _, body := range []string{
		scen("setup: [{id: in, as: ann, request: {method: GET, path: /me}}]", oneStep, "  - {id: ok, step: s, status: [401]}"),
		strings.Replace(strings.Replace(scen("", oneStep, "  - {id: ok, step: s, status: [401]}"), "as: ann", "as: anonymous", 1), "[ann]", "[]", 1),
	} {
		if _, probs := Parse([]byte(body)); len(probs) > 0 {
			t.Errorf("%+v\n%s", probs, body)
		}
	}
}

// FuzzParse: parsing is quick and never panics; what is accepted keeps to the
// limits, and its canonical form parses to exactly the same scenario.
func FuzzParse(f *testing.F) {
	for _, e := range Examples() {
		f.Add(e.Body)
	}
	f.Add([]byte(scen("variables: {a: ' x', b: \"\\ta\\n\\n\", c: 1e3, d: 0.10, e: No}\ncwe: CWE-1", oneStep, oneAssert)))
	f.Add([]byte(scen("description: \"\\n a\\n  b\"", `  - {id: s, as: ann, request: {method: POST, path: /x, json: {a: "x\n y", b: ["{{", 1E400, ~]}, headers: {accept: a}}, repeat: 3}`, "  - {id: ok, step: s, count: {status: 200, exactly: 1}}")))
	f.Fuzz(func(t *testing.T, body []byte) {
		start := time.Now()
		in, probs := Parse(body)
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("took %v on %d bytes", d, len(body))
		}
		if len(probs) > 0 {
			for _, p := range probs {
				if p.Message == "" || p.Line < 0 || p.Column < 0 {
					t.Fatalf("problem %+v", p)
				}
			}
			if !reflect.DeepEqual(in, Info{}) || len(probs) > maxProblems {
				t.Fatal("refused, and yet something came back")
			}
			return
		}
		d, _ := parse(body)
		requests := 0
		for _, s := range d.all() {
			requests += s.times() * d.Rounds
			if s.Parallel > maxParallel || s.Repeat > maxRepeat || s.As == "" || s.ID == "" {
				t.Fatalf("step %+v", s)
			}
		}
		if requests > maxRequests || len(d.Setup)+len(d.Steps)+len(d.Teardown) > 3*maxSteps || len(d.Asserts) > maxAsserts || len(in.Canonical) > MaxBody {
			t.Fatalf("over the limits: %+v", d)
		}
		d2, probs := parse(in.Canonical)
		if len(probs) > 0 || !reflect.DeepEqual(d, d2) {
			t.Fatalf("the canonical form differs: %+v\n%s\n%+v\n%+v", probs, in.Canonical, d, d2)
		}
		again, _ := Parse(in.Canonical)
		if !reflect.DeepEqual(in, again) {
			t.Fatalf("not idempotent:\n%s\n%s", in.Canonical, again.Canonical)
		}
	})
}

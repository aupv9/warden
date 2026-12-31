// Package scenario parses, checks and runs business scenarios: rules of the
// business, written as data, that no scanner could guess.
//
// A scenario is YAML. It is hostile input like an org's scan rules
// (internal/rules): it is decoded into a typed subset, checked, and rendered
// again from that; nothing a user wrote runs as written. There is no script,
// regular expression, condition or loop in it, only bounded repetition.
//
//	key: voucher-once
//	title: A voucher can be used once
//	severity: high
//	cwe: CWE-841
//	actors: [customer]                # credentials of the target, by name
//	variables:
//	  code: TEST10
//	  buyer: {generate: email}        # or id, uuid, number; new in every round
//	rounds: 1                         # run it all again, for races
//	setup:                            # preparation; each step must succeed
//	  - id: cart
//	    as: customer                  # or anonymous
//	    request: {method: POST, path: /carts, json: {email: "{buyer}"}}
//	    capture: {cart_id: /id}       # a JSON pointer, header:<name> or status
//	steps:
//	  - id: first
//	    as: customer
//	    request: {method: POST, path: "/carts/{cart_id}/voucher", json: {code: "{code}"}}
//	    require: {status: [200]}      # a premise: false makes the result inconclusive
//	  - id: second
//	    as: customer
//	    request: {method: POST, path: "/carts/{cart_id}/voucher", json: {code: "{code}"}}
//	assert:
//	  - {id: rejected, step: second, status: [409, 422]}
//	teardown:                         # always runs
//	  - as: customer
//	    request: {method: DELETE, path: "/carts/{cart_id}"}
//
// A capture that finds nothing makes the result inconclusive, unless it is one
// of steps and only the teardown uses it: a request that has to be refused
// captures what to remove if it isn't.
//
// A step may have "repeat: N" (one after another) or "parallel: N" (released
// together). An assertion is one of:
//
//	status: [403, 404]
//	json: {path: /total, equals: "{total}"}     # or not_equals, less, greater,
//	                                            # at_most, at_least, exists: true, absent: true
//	body_excludes: "{email}"
//	count: {status: [200], at_most: 1}          # or exactly; for repeat and parallel
//	compare: {left: "{after}", at_most: "{before}"}  # no step; captures of two steps
package scenario

import (
	"bytes"
	"slices"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/domain/severity"
)

// MaxBody bounds a scenario as submitted and as rendered.
const MaxBody = 64 << 10

// Problem is one reason a scenario is refused.
type Problem struct {
	Line, Column int // 1-based, 0 when unknown
	Message      string
}

// Info is what the API and the database need to know of a parsed scenario.
type Info struct {
	Key      string
	Title    string
	Severity severity.Severity
	CWE      []string
	Actors   []string // sorted, without dast.Anonymous
	Methods  []string // sorted
	Paths    []string // of its requests, with {captures}
	Asserts  []string
	// Requests are the setup's and main steps', which all went out if the
	// scenario has a result.
	Requests []Request
	// Canonical is the scenario rendered again from what was parsed; it is
	// what is stored and run, and parses to the same scenario.
	Canonical []byte
}

// Parse reads a scenario; problems is empty exactly when it is valid.
func Parse(body []byte) (Info, []Problem) {
	d, probs := parse(body)
	if len(probs) > 0 {
		return Info{}, probs
	}
	canonical, err := d.render()
	if err != nil {
		return Info{}, []Problem{{Message: "the scenario can't be rendered"}}
	}
	if len(canonical) > MaxBody {
		return Info{}, []Problem{{Message: "the scenario is too large once rendered"}}
	}
	in := Info{
		Key: d.Key, Title: d.Title, Severity: d.Severity, CWE: append([]string{}, d.CWE...),
		Actors: append([]string{}, d.Actors...), Canonical: canonical,
	}
	for _, s := range d.all() {
		if !slices.Contains(in.Methods, s.Request.Method) {
			in.Methods = append(in.Methods, s.Request.Method)
		}
		if p := s.Request.Path.source(); !slices.Contains(in.Paths, p) {
			in.Paths = append(in.Paths, p)
		}
	}
	for _, s := range slices.Concat(d.Setup, d.Steps) {
		in.Requests = append(in.Requests, Request{Step: s.ID, Method: s.Request.Method, Path: s.Request.Path.source()})
	}
	slices.Sort(in.Methods)
	for _, a := range d.Asserts {
		in.Asserts = append(in.Asserts, a.ID)
	}
	return in, nil
}

func parse(body []byte) (*doc, []Problem) {
	var p problems
	if len(body) > MaxBody {
		p.add(0, 0, "the scenario is %d bytes; the limit is %d", len(body), MaxBody)
		return nil, p.list
	}
	body = bytes.TrimPrefix(body, []byte{0xEF, 0xBB, 0xBF}) // a UTF-8 byte order mark
	if !checkBytes(&p, body) {
		return nil, p.list
	}
	root := decodeYAML(&p, body)
	if root == nil || !checkTree(&p, root) {
		return nil, p.list
	}
	d := (&parser{problems: &p}).doc(root)
	if len(p.list) > 0 {
		return nil, p.list
	}
	return d, nil
}

// Limits of one scenario. The target's own limits (requests, rate,
// connections) hold besides, in the egress proxy.
const (
	maxText        = 4096
	maxTitle       = 200
	maxDescription = 2000
	maxCWE         = 5
	maxActors      = 8
	maxVariables   = 20
	maxSteps       = 20 // of each of setup, steps and teardown
	maxAsserts     = 20
	maxParams      = 30 // query, headers, form, capture
	maxStatuses    = 20
	maxChecks      = 10
	maxRepeat      = 20
	maxParallel    = 20
	maxRounds      = 10
	maxRequests    = 500 // of the whole scenario, all rounds
)

type doc struct {
	Key, Title, Description, Remediation string
	Severity                             severity.Severity
	CWE                                  []string
	Actors                               []string // sorted
	Vars                                 []variable
	Rounds                               int
	Setup, Steps                         []step
	Asserts                              []assertion
	Teardown                             []step
}

// variable is a literal, or generated anew for every round so that two runs
// never collide.
type variable struct {
	Name     string
	Value    scalar
	Float    bool   // YAML tag of a number
	Generate string // id, email, uuid or number
}

var generators = []string{"id", "email", "uuid", "number"}

type step struct {
	ID, As   string
	Request  request
	Captures []capture
	Require  *require
	Repeat   int // 1 unless given
	Parallel int
}

type request struct {
	Method         string
	Path           text
	Query, Headers []param
	JSON           *value
	Form           []param // nil without a form
}

type param struct {
	name  string
	value text
}

// capture takes a value out of an answer: From is a JSON pointer, "status",
// or "header:" and a lower-case name.
type capture struct{ Name, From string }

type require struct {
	Status []int // sorted
	JSON   []check
}

const (
	opEquals    = "equals"
	opNotEquals = "not_equals"
	opLess      = "less"
	opGreater   = "greater"
	opAtMost    = "at_most"
	opAtLeast   = "at_least"
	opExists    = "exists"
	opAbsent    = "absent"
	opExactly   = "exactly" // count only
)

var compareOps = []string{opEquals, opNotEquals, opLess, opGreater, opAtMost, opAtLeast}

type check struct {
	Path string // JSON pointer
	Op   string
	Want value // not for exists and absent
}

// assertion holds exactly one of Status, JSON, Excludes, Count and Compare.
type assertion struct {
	ID       string
	Step     string // for Compare the step that captured the later operand
	Status   []int
	JSON     *check
	Excludes string // a variable's or capture's name
	Count    *count
	Compare  *comparison
}

type count struct {
	Status []int
	Op     string // at_most or exactly
	N      int
}

type comparison struct {
	Left  value
	Op    string
	Right value
}

// onlyTeardown: no step and no assertion needs the capture.
func (d *doc) onlyTeardown(name string) bool {
	uses := func(refs []string) bool { return slices.Contains(refs, name) }
	for _, s := range slices.Concat(d.Setup, d.Steps) {
		if uses(s.Request.refs()) {
			return false
		}
		if s.Require != nil {
			for _, c := range s.Require.JSON {
				if uses(c.Want.text.refs()) {
					return false
				}
			}
		}
	}
	for _, a := range d.Asserts {
		if a.Excludes == name || a.JSON != nil && uses(a.JSON.Want.text.refs()) ||
			a.Compare != nil && (uses(a.Compare.Left.text.refs()) || uses(a.Compare.Right.text.refs())) {
			return false
		}
	}
	return true
}

func (d *doc) all() []step {
	return slices.Concat(d.Setup, d.Steps, d.Teardown)
}

// race: a parallel step's outcome depends on timing, so a clean run doesn't
// prove the scenario's rule holds.
func (d *doc) race() bool {
	return slices.ContainsFunc(d.Steps, func(s step) bool { return s.Parallel > 1 })
}

func (s step) times() int { return max(s.Repeat, s.Parallel) }

func (d *doc) step(id string) *step {
	for i := range d.Steps {
		if d.Steps[i].ID == id {
			return &d.Steps[i]
		}
	}
	return nil
}

// expected are the statuses the author reckons with for a step; others that
// show the target or the sign-in failing make a result inconclusive.
func (d *doc) expected(s *step) []int {
	var out []int
	if s.Require != nil {
		out = append(out, s.Require.Status...)
	}
	for _, a := range d.Asserts {
		if a.Step != s.ID {
			continue
		}
		out = append(out, a.Status...)
		if a.Count != nil {
			out = append(out, a.Count.Status...)
		}
	}
	return out
}

func (s step) signedIn() bool { return s.As != dast.Anonymous }

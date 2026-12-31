package scenario

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/dast"
)

const (
	runFile    = "run.json"
	reportFile = "scenario.json"
	maxRunFile = 32 << 20
	// cleanupTime is a round's budget for teardown, kept free at the end of the
	// run and still granted when the run is stopped. Whoever stops the
	// container has to wait this long between SIGTERM and SIGKILL.
	cleanupTime = 25 * time.Second
	// scenarioTime keeps one slow scenario from starving the ones after it.
	scenarioTime = 15 * time.Minute
)

// raceQuiet is changed by tests.
var raceQuiet = 1100 * time.Millisecond

var errStopped = errors.New("the scan was stopped")

// Main runs the scenarios of dir src's run.json and writes the report to out.
// Cancelling ctx (SIGTERM) stops the running scenario, cleans up after it, and
// still writes the report. It returns the exit code.
func Main(ctx context.Context, src, out string, stderr io.Writer) int {
	fail := func(what string) int {
		fmt.Fprintln(stderr, "warden-scenario:", what) // never the file's content: it holds the token
		return 1
	}
	f, err := os.Open(filepath.Join(src, runFile))
	if err != nil {
		return fail("can't open " + runFile)
	}
	defer f.Close()
	var in runInput
	if json.NewDecoder(io.LimitReader(f, maxRunFile)).Decode(&in) != nil {
		return fail("can't read " + runFile)
	}
	write := func(r report) error {
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		tmp := filepath.Join(out, "."+reportFile)
		if err := os.WriteFile(tmp, b, 0o644); err != nil { // read by the worker's user
			return err
		}
		return os.Rename(tmp, filepath.Join(out, reportFile))
	}
	if err := run(ctx, in, write); err != nil {
		return fail(err.Error())
	}
	return 0
}

// run writes the report before the first scenario and again after each, so
// that a killed runner leaves what it knew.
func run(ctx context.Context, in runInput, write func(report) error) error {
	roots := x509.NewCertPool()
	if in.CAPEM != "" && !roots.AppendCertsFromPEM([]byte(in.CAPEM)) {
		return errors.New("the scan's CA can't be read")
	}
	end := time.Now().Add(time.Duration(max(in.Seconds, 1)) * time.Second)
	docs := make([]*doc, len(in.Scenarios))
	var rep report
	for i, s := range in.Scenarios {
		d, probs := parse([]byte(s.Body))
		if len(probs) > 0 || d.Key != s.Key {
			return errors.New("a scenario isn't valid")
		}
		docs[i] = d
		rep.Scenarios = append(rep.Scenarios, d.inconclusive(s.Version, "it didn't run"))
	}
	if err := write(rep); err != nil {
		return errors.New("can't write the report")
	}
	for i, s := range in.Scenarios {
		rep.Scenarios[i] = runDoc(ctx, &in, roots, docs[i], s.Version, end)
		if err := write(rep); err != nil {
			return errors.New("can't write the report")
		}
	}
	return nil
}

func (d *doc) inconclusive(version int, reason string) scenarioReport {
	r := scenarioReport{Key: d.Key, Version: version, Reason: reason, Steps: []stepReport{}, Leftover: []stepReport{}}
	for _, a := range d.Asserts {
		r.Asserts = append(r.Asserts, assertReport{ID: a.ID, Result: dast.Inconclusive})
	}
	return r
}

// runDoc runs a scenario's rounds until one breaks the rule or can't tell.
func runDoc(ctx context.Context, in *runInput, roots *x509.CertPool, d *doc, version int, end time.Time) scenarioReport {
	// A short run keeps at least half of its time for the steps.
	until := end.Add(-min(cleanupTime, time.Until(end)/2))
	if t := time.Now().Add(scenarioTime); t.Before(until) {
		until = t
	}
	ctx, cancel := context.WithDeadlineCause(ctx, until, errors.New("the time was up"))
	defer cancel()
	var rep scenarioReport
	var leftover []stepReport
	for range d.Rounds {
		if ctx.Err() != nil {
			if rep.Key == "" {
				rep = d.inconclusive(version, stopReason(ctx))
				break
			}
			// Fewer rounds than asked for is less than was asked for.
			rep.Reason = stopReason(ctx)
			for i := range rep.Asserts {
				rep.Asserts[i].Result = dast.Inconclusive
			}
			break
		}
		r := &round{doc: d, in: in, roots: roots, env: env{}, clients: map[string]*client{}, state: map[string]stepState{}}
		rep = r.run(ctx, version)
		leftover = append(leftover, r.teardown(ctx, end)...)
		if rep.result() != dast.Passed {
			break
		}
	}
	rep.Leftover = append([]stepReport{}, leftover[:min(len(leftover), maxSteps)]...)
	return rep
}

func stopReason(ctx context.Context) string {
	if errors.Is(context.Cause(ctx), context.Canceled) {
		return errStopped.Error()
	}
	return context.Cause(ctx).Error()
}

func (r scenarioReport) result() dast.ScenarioResult {
	var rs []dast.ScenarioResult
	for _, a := range r.Asserts {
		rs = append(rs, a.Result)
	}
	return result(rs)
}

// round is one pass through a scenario, with its own variables, captures and
// connections.
type round struct {
	doc     *doc
	in      *runInput
	roots   *x509.CertPool
	env     env
	from    map[string]string // capture: where it came from
	clients map[string]*client
	answers map[string][]answer // of steps, by id
	state   map[string]stepState
	// doubt is a reason not to believe a pass, though the steps went on.
	doubt string
}

// stepState tells teardown whether a step may have created something.
type stepState int

const (
	notSent  stepState = iota
	refused            // it never arrived, or was answered with a 4xx status
	mayExist           // it succeeded, or nobody knows
)

func (r *round) variables() {
	for _, v := range r.doc.Vars {
		switch v.Generate {
		case "":
			r.env[v.Name] = v.Value
		case "id":
			r.env[v.Name] = scalar{'s', "wd" + randomText(14)}
		case "email":
			// example.com is reserved and takes no mail.
			r.env[v.Name] = scalar{'s', "warden-" + randomText(14) + "@example.com"}
		case "uuid":
			r.env[v.Name] = scalar{'s', uuid.NewString()}
		case "number":
			n, _ := rand.Int(rand.Reader, big.NewInt(900_000_000)) // never fails
			r.env[v.Name] = scalar{'n', strconv.FormatInt(n.Int64()+100_000_000, 10)}
		}
	}
}

func (r *round) run(ctx context.Context, version int) scenarioReport {
	r.variables()
	r.answers, r.from = map[string][]answer{}, map[string]string{}
	rep := r.doc.inconclusive(version, "")
	for i, s := range slices.Concat(r.doc.Setup, r.doc.Steps) {
		setup := i < len(r.doc.Setup)
		sr, err := r.step(ctx, &s, setup)
		rep.Steps = append(rep.Steps, sr)
		if err != nil {
			rep.Reason = fmt.Sprintf("step %s: %s", s.ID, err)
			return rep
		}
	}
	for i, a := range r.doc.Asserts {
		rep.Asserts[i].Result, rep.Asserts[i].Actual = r.assert(a)
		if rep.Asserts[i].Result == dast.Passed && r.doubt != "" {
			rep.Asserts[i].Result = dast.Inconclusive
		}
		if rep.Asserts[i].Result == dast.Inconclusive && rep.Reason == "" {
			if rep.Reason = r.doubt; rep.Reason == "" {
				rep.Reason = fmt.Sprintf("assertion %s: %s", a.ID, rep.Asserts[i].Actual)
			}
		}
	}
	return rep
}

func (r *round) client(actor string) (*client, error) {
	if c := r.clients[actor]; c != nil {
		return c, nil
	}
	c, err := r.in.client(r.roots, actor)
	if err == nil {
		r.clients[actor] = c
	}
	return c, err
}

// step sends a step's requests. An error ends the round: its premises don't hold.
func (r *round) step(ctx context.Context, s *step, setup bool) (stepReport, error) {
	sr := stepReport{ID: s.ID, Actual: "not sent"}
	if ctx.Err() != nil {
		return sr, errors.New(stopReason(ctx))
	}
	req, err := r.env.request(s.Request, r.in.Origin.String())
	if err != nil {
		return sr, err
	}
	c, err := r.client(s.As)
	if err != nil {
		return sr, err
	}
	if s.Parallel > 1 {
		r.quiet(ctx)
	}
	answers := r.sendAll(ctx, s, c, req)
	r.answers[s.ID] = answers
	r.state[s.ID] = refused
	for _, a := range answers {
		if !a.refused && (a.status < 400 || a.status >= 500) {
			r.state[s.ID] = mayExist
		}
		sr.Status = a.status
	}
	sr.Actual = describe(answers)
	expected, whole := r.doc.expected(s), true
	for _, a := range answers {
		if t := a.trouble(s, expected); t != "" {
			if s.times() == 1 {
				return sr, errors.New(t)
			}
			// The others still show whether the rule was broken, but not that
			// it holds.
			r.doubt = fmt.Sprintf("step %s: not every request was answered properly: %s", s.ID, t)
			whole = false
			continue
		}
		if s.Require != nil && len(s.Require.Status) > 0 && !slices.Contains(s.Require.Status, a.status) {
			return sr, fmt.Errorf("status %d, not %s", a.status, list(s.Require.Status))
		}
		if setup && (s.Require == nil || len(s.Require.Status) == 0) && a.status > 299 {
			return sr, fmt.Errorf("status %d, not 2xx", a.status)
		}
	}
	for _, l := range []struct {
		n    int
		what string
	}{{r.in.MaxRPS, "requests a second"}, {r.in.MaxConnections, "connections"}} {
		if s.Parallel > l.n && l.n > 0 {
			r.doubt = fmt.Sprintf("step %s: the target's limit of %d %s kept its %d requests from running together", s.ID, l.n, l.what, s.Parallel)
			whole = false
		}
	}
	if s.times() > 1 {
		sr.OK = whole
		return sr, nil
	}
	a := answers[0]
	if s.Require != nil {
		for _, c := range s.Require.JSON {
			res, actual := r.check(a, c)
			if sr.Actual += "; " + actual; res != dast.Passed {
				return sr, fmt.Errorf("expected that %s; %s", c, actual)
			}
		}
	}
	for _, c := range s.Captures {
		v, err := a.capture(c)
		if err != nil {
			if !setup && r.doc.onlyTeardown(c.Name) {
				// "It must be refused, and if it isn't, remove what it made":
				// refused means there is nothing to capture. The teardown
				// reports it if there may be (made).
				continue
			}
			return sr, err
		}
		r.env[c.Name], r.from[c.Name] = v, c.From
	}
	sr.OK = true
	return sr, nil
}

// quiet waits until the second before a race was free of requests. The egress
// proxy lets max_rps of them go in any second: earlier ones would make it hold
// some of the race's back, and spread it out.
func (r *round) quiet(ctx context.Context) {
	if r.in.MaxRPS < 1 {
		return
	}
	select {
	case <-ctx.Done():
	case <-time.After(raceQuiet):
	}
}

func (r *round) sendAll(ctx context.Context, s *step, c *client, req *http.Request) []answer {
	send := func(ready func()) answer {
		q := req.Clone(ctx)
		if req.GetBody != nil {
			q.Body, _ = req.GetBody() // a strings.Reader: can't fail
		}
		return c.send(ctx, q, ready)
	}
	out := make([]answer, 0, s.times())
	if s.Parallel <= 1 {
		for range s.Repeat {
			out = append(out, send(nil))
			if ctx.Err() != nil {
				break
			}
		}
		for len(out) < s.Repeat {
			out = append(out, answer{problem: stopReason(ctx)})
		}
		return out
	}
	out = out[:s.Parallel]
	b := newBarrier(s.Parallel)
	var wg sync.WaitGroup
	for i := range out {
		wg.Go(func() {
			var once sync.Once
			arrive := func() { once.Do(b.arrive) }
			defer arrive()
			out[i] = send(func() {
				arrive()
				<-b.open // every other request arrives, or fails within its dial timeout
			})
		})
	}
	wg.Wait()
	return out
}

// describe sums answers up: "status 200", or "10 answers: 1 × 200, 9 × 409".
func describe(as []answer) string {
	one := func(a answer) string {
		if a.problem != "" {
			return a.problem
		}
		return strconv.Itoa(a.status)
	}
	if len(as) == 1 {
		if as[0].problem != "" {
			return as[0].problem
		}
		return "status " + one(as[0])
	}
	n := map[string]int{}
	var keys []string
	for _, a := range as {
		if k := one(a); n[k] == 0 {
			keys = append(keys, k)
			n[k] = 1
		} else {
			n[k]++
		}
	}
	slices.Sort(keys)
	for i, k := range keys {
		keys[i] = fmt.Sprintf("%d × %s", n[k], k)
	}
	return fmt.Sprintf("%d requests: %s", len(as), strings.Join(keys, ", "))
}

func verdict(ok bool) dast.ScenarioResult {
	if ok {
		return dast.Passed
	}
	return dast.Violated
}

// check looks at one JSON value. A missing or incomparable one is no verdict:
// an error page has no /total either.
func (r *round) check(a answer, c check) (dast.ScenarioResult, string) {
	if !a.isJSON {
		return dast.Inconclusive, "the answer isn't readable JSON"
	}
	path := shorten(c.Path, 80)
	v, found := pointer(a.json, c.Path)
	switch c.Op {
	case opExists, opAbsent:
		if found {
			return verdict(c.Op == opExists), path + " is there"
		}
		return verdict(c.Op == opAbsent), path + " is absent"
	}
	if !found {
		return dast.Inconclusive, path + " is absent"
	}
	got, plain := scalarOf(v)
	if !plain {
		return dast.Inconclusive, path + " is a list or an object"
	}
	want, err := c.Want.scalar(r.env)
	if err != nil {
		return dast.Inconclusive, err.Error()
	}
	res, ok := holds(c.Op, got, want)
	if !ok {
		return dast.Inconclusive, path + " can't be compared: " + r.show(c.Path, got)
	}
	return verdict(res), path + " is " + r.show(c.Path, got)
}

// minExcluded: shorter values turn up in any page by chance.
const minExcluded = 4

func (r *round) assert(a assertion) (dast.ScenarioResult, string) {
	if c := a.Compare; c != nil {
		left, err1 := c.Left.scalar(r.env)
		right, err2 := c.Right.scalar(r.env)
		if err := errors.Join(err1, err2); err != nil {
			return dast.Inconclusive, "a value is missing"
		}
		actual := c.Left.source() + " is " + r.showValue(c.Left, left) + ", " + c.Right.source() + " is " + r.showValue(c.Right, right)
		res, ok := holds(c.Op, left, right)
		if !ok {
			return dast.Inconclusive, "can't be compared: " + actual
		}
		return verdict(res), actual
	}
	answers := r.answers[a.Step]
	if len(answers) == 0 {
		return dast.Inconclusive, "the step wasn't sent"
	}
	ans := answers[0]
	switch {
	case a.JSON != nil:
		return r.check(ans, *a.JSON)
	case a.Excludes != "":
		v, err := r.env.get(a.Excludes)
		if err != nil || len(v.text()) < minExcluded {
			return dast.Inconclusive, "{" + a.Excludes + "} is too short to look for"
		}
		if ans.contains(v.text()) {
			return dast.Violated, "the body contains {" + a.Excludes + "}"
		}
		if ans.cut {
			return dast.Inconclusive, "the body is too long, cut off or compressed"
		}
		return dast.Passed, "the body doesn't contain it"
	case a.Count != nil:
		n := 0
		for _, x := range answers {
			if x.problem == "" && slices.Contains(a.Count.Status, x.status) {
				n++
			}
		}
		actual := describe(answers)
		switch {
		case n > a.Count.N:
			return dast.Violated, actual
		case n == 0 && a.Count.N > 0 && a.Count.Op == opAtMost:
			// Nothing worked even once, so the limit was never tried.
			return dast.Inconclusive, "none was answered with status " + list(a.Count.Status) + ": " + actual
		case n < a.Count.N && a.Count.Op == opExactly:
			if r.doubt != "" {
				return dast.Inconclusive, actual
			}
			return dast.Violated, actual
		}
		return dast.Passed, actual
	}
	return verdict(slices.Contains(a.Status, ans.status)), describe(answers)
}

func (r *round) showValue(w value, v scalar) string {
	name := ""
	if w.kind == 's' {
		if name = w.text.whole(); name == "" {
			name = strings.Join(w.text.refs(), " ")
		}
	}
	return r.show(name+" "+r.from[name], v)
}

// show makes a value fit to be kept as evidence. Anything that may be secret,
// by its name or its look, and any text that was captured, is described
// instead.
func (r *round) show(name string, v scalar) string {
	if v.kind == 'b' || v.kind == 0 {
		return v.text()
	}
	withheld := fmt.Sprintf("a value of %d characters (not shown)", len([]rune(v.s)))
	if secretName(name) || looksSecret(v.s) {
		return withheld
	}
	if v.kind == 's' {
		if _, numeric := v.number(); numeric {
			return strconv.Quote(v.s)
		}
	}
	for n, c := range r.env {
		if _, captured := r.from[n]; captured && c.kind == 's' && len(c.s) >= minExcluded && strings.Contains(v.s, c.s) {
			if c.s == v.s {
				return "the value of {" + n + "}"
			}
			return withheld
		}
	}
	if v.kind == 'n' {
		return shorten(v.s, 64)
	}
	return strconv.Quote(shorten(v.s, 80))
}

// teardown runs every cleaning step, however far the round got, and returns
// the ones that failed. It has its own time, also when ctx has ended.
func (r *round) teardown(ctx context.Context, end time.Time) (left []stepReport) {
	if !slices.Contains(slices.Collect(maps.Values(r.state)), mayExist) {
		return nil // nothing was done that needs undoing
	}
	until := time.Now().Add(cleanupTime)
	if end.Before(until) {
		until = end
	}
	ctx, cancel := context.WithDeadlineCause(context.WithoutCancel(ctx), until, errors.New("the time was up"))
	defer cancel()
	for _, s := range r.doc.Teardown {
		if made, missing := r.made(s); missing {
			if made {
				left = append(left, stepReport{ID: s.ID, Actual: "what it cleans up may exist, but wasn't captured"})
			}
			continue
		}
		var sr stepReport
		for try := range 3 {
			if try > 0 {
				select {
				case <-ctx.Done():
				case <-time.After(time.Duration(try) * time.Second):
				}
			}
			var again bool
			if sr, again = r.clean(ctx, &s); sr.OK || !again {
				break
			}
		}
		if !sr.OK {
			left = append(left, sr)
		}
	}
	return left
}

// made: whether a teardown step's captures are missing, and whether the steps
// that should have made them may have created something all the same.
func (r *round) made(s step) (made, missing bool) {
	for _, n := range s.Request.refs() {
		if _, ok := r.env[n]; ok {
			continue
		}
		missing = true
		for _, o := range r.doc.all() {
			if r.state[o.ID] == mayExist && slices.ContainsFunc(o.Captures, func(c capture) bool { return c.Name == n }) {
				made = true
			}
		}
	}
	return made, missing
}

func (r *round) clean(ctx context.Context, s *step) (sr stepReport, again bool) {
	sr = stepReport{ID: s.ID, Actual: "not sent"}
	if ctx.Err() != nil {
		sr.Actual = "not sent: " + stopReason(ctx)
		return sr, false
	}
	req, err := r.env.request(s.Request, r.in.Origin.String())
	if err != nil {
		sr.Actual = err.Error()
		return sr, false
	}
	c, err := r.client(s.As)
	if err != nil {
		sr.Actual = err.Error()
		return sr, false
	}
	a := c.send(ctx, req, nil)
	sr.Status, sr.Actual = a.status, describe([]answer{a})
	switch {
	case a.refused:
		return sr, false
	case a.problem != "":
		return sr, s.Request.Method != http.MethodPost
	case s.Require != nil && len(s.Require.Status) > 0:
		sr.OK = slices.Contains(s.Require.Status, a.status)
	default:
		// Already gone is as good as cleaned up.
		sr.OK = a.status < 300 || a.status == http.StatusNotFound || a.status == http.StatusGone
	}
	if sr.OK {
		for _, x := range s.Captures {
			if v, err := a.capture(x); err == nil {
				r.env[x.Name], r.from[x.Name] = v, x.From
			}
		}
	}
	return sr, a.status == http.StatusTooManyRequests || a.status == http.StatusServiceUnavailable
}

func (r request) refs() []string {
	out := r.Path.refs()
	for _, p := range slices.Concat(r.Query, r.Headers, r.Form) {
		out = append(out, p.value.refs()...)
	}
	if r.JSON != nil {
		r.JSON.refs(func(n string) { out = append(out, n) })
	}
	return out
}

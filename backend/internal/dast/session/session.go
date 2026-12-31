// Package session is the worker's end of the egress proxy's protocol
// (dast.Command, dast.Event).
package session

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
)

const (
	// startTimeout covers a proxy that starts slowly, a target that has to
	// be tried again and actors that wait for their next one-time code.
	startTimeout = 5 * time.Minute
	stopTimeout  = 20 * time.Second
)

// Session drives one proxy and pings it until Stop.
type Session struct {
	proc   sandbox.EgressProc
	policy *dast.EgressPolicy
	cmds   chan []byte   // to the writer
	over   chan struct{} // closed when the session ends: no more pings
	ended  sync.Once

	ready    chan struct{} // the CA is there and every actor has a state
	halted   chan struct{}
	reported chan struct{}
	gone     chan struct{} // the reader is done

	mu     sync.Mutex
	ca     []byte
	auth   map[string]dast.AuthState
	reason string
	refuse string // why the proxy refused the policy
	report *dast.EgressReport
}

// Start sends the policy and waits until the proxy is ready and every actor
// has signed in or failed to. On error the proxy is closed; an error the
// target or its credentials caused is an *Error.
//
// Credentials are such a cause (dast.ErrAuthFailed) when an actor that a client
// is bound to can't sign in, or none can. When a client may choose its actor
// and only some fail, Auth tells which: the proxy refuses requests as those.
func Start(ctx context.Context, proc sandbox.EgressProc, policy dast.EgressPolicy) (*Session, error) {
	line, err := json.Marshal(dast.Command{Type: dast.CmdPolicy, Policy: &policy})
	if err == nil && len(line) >= dast.MaxMessage {
		err = errors.New("the policy is too large")
	}
	if err != nil {
		_ = proc.Close()
		return nil, fmt.Errorf("session: %w", err)
	}
	s := &Session{
		proc: proc, policy: &policy, cmds: make(chan []byte, 4), over: make(chan struct{}),
		ready: make(chan struct{}), halted: make(chan struct{}), reported: make(chan struct{}), gone: make(chan struct{}),
		auth: map[string]dast.AuthState{},
	}
	s.cmds <- append(line, '\n')
	go s.write()
	go s.read()
	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	select {
	case <-s.ready:
		if s.authFailed() {
			err = &Error{Code: dast.ErrAuthFailed}
		}
	case <-s.halted:
		var seen *dast.TLSInfo
		if s.Reason() == dast.ErrTargetTLS {
			seen = s.lastTLS(ctx)
		}
		s.mu.Lock()
		switch {
		case s.refuse != "":
			err = fmt.Errorf("session: the egress proxy refused the policy: %s", s.refuse)
		case s.reason == dast.ErrEgress:
			err = errors.New("session: the egress proxy ended")
		case s.reason == dast.CutAuthLost:
			err = &Error{Code: dast.ErrAuthFailed}
		case s.reason == dast.CutTime || s.reason == dast.CutRequests:
			err = errors.New("session: the scan's limits were used up before it began")
		default:
			err = &Error{Code: s.reason, TLS: seen}
		}
		s.mu.Unlock()
	case <-ctx.Done():
		err = fmt.Errorf("session: waiting for the egress proxy: %w", ctx.Err())
	}
	if err != nil {
		s.Kill()
		return nil, err
	}
	return s, nil
}

func (s *Session) authFailed() bool {
	auth := s.Auth()
	failed := func(name string) bool { return auth[name] != dast.AuthOK }
	if len(auth) > 0 && !slices.ContainsFunc(slices.Collect(maps.Keys(auth)), func(n string) bool { return !failed(n) }) {
		return true
	}
	return slices.ContainsFunc(s.policy.Clients, func(c dast.EgressClient) bool { return c.Actor != "" && !c.AnyActor && failed(c.Actor) })
}

// Error carries a dast.Err* code.
type Error struct {
	Code string
	// TLS is what the proxy saw of a target whose TLS it doesn't accept
	// (dast.ErrTargetTLS); nil if it didn't tell.
	TLS *dast.TLSInfo
}

func (e *Error) Error() string { return e.Code }

// haltReport is how long the report of a proxy that halted before the scan
// began is waited for: it comes right after "halted". Tests shorten it.
var haltReport = 5 * time.Second

// lastTLS waits for the report a proxy sends as it halts.
func (s *Session) lastTLS(ctx context.Context) *dast.TLSInfo {
	ctx, cancel := context.WithTimeout(ctx, haltReport)
	defer cancel()
	select {
	case <-s.reported:
	case <-s.gone: // comes right after reported as well, so it doesn't tell
	case <-ctx.Done():
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.report == nil {
		return nil
	}
	return s.report.TLS
}

func (s *Session) CA() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.ca)
}

// Auth is the actors' state so far.
func (s *Session) Auth() map[string]dast.AuthState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.auth)
}

// Halted is closed once the proxy stopped forwarding by itself or was lost;
// Reason then says why (a dast.Cut* or Err* code).
func (s *Session) Halted() <-chan struct{} { return s.halted }

func (s *Session) Reason() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reason
}

// Stop ends the traffic, collects the report and closes the proxy. The report
// of a lost proxy has Halted set to dast.ErrEgress.
func (s *Session) Stop(ctx context.Context) dast.EgressReport {
	ctx, cancel := context.WithTimeout(ctx, stopTimeout)
	defer cancel()
	// Pings go on meanwhile: the proxy may need longer than PingTimeout.
	stop, _ := json.Marshal(dast.Command{Type: dast.CmdStop})
	select {
	case s.cmds <- append(stop, '\n'):
	case <-s.reported:
	case <-s.gone:
	case <-ctx.Done():
	}
	select {
	case <-s.reported:
	case <-s.gone:
	case <-ctx.Done():
	}
	s.end()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.report != nil {
		return *s.report
	}
	return dast.EgressReport{Halted: dast.ErrEgress, Blocked: map[string]int64{}, Endpoints: []dast.Endpoint{}, Auth: maps.Clone(s.auth)}
}

// Kill closes the proxy at once, without a report: the kill switch. Halted
// then closes too, with dast.ErrInterrupted.
func (s *Session) Kill() {
	s.halt(dast.ErrInterrupted)
	s.end()
}

func (s *Session) end() {
	s.ended.Do(func() {
		close(s.over)
		_ = s.proc.Close()
	})
}

func (s *Session) halt(reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reason == "" {
		s.reason = reason
		close(s.halted)
	}
}

// write has stdin to itself: a write that blocks must not hold up Kill, and
// closing the process ends it.
func (s *Session) write() {
	ping, _ := json.Marshal(dast.Command{Type: dast.CmdPing})
	ping = append(ping, '\n')
	t := time.NewTicker(dast.PingEvery)
	defer t.Stop()
	for {
		var line []byte
		select {
		case <-s.over:
			return
		case <-s.gone:
			return
		case line = <-s.cmds:
		case <-t.C:
			line = ping
		}
		if _, err := s.proc.Stdin().Write(line); err != nil {
			return // the reader notices the end, and says so
		}
	}
}

// read takes in what the proxy says. The proxy is Warden's own, but it is what
// a hostile target talks to: nothing it says is believed beyond what it could
// honestly say under this policy, and a proxy that says anything else is lost.
func (s *Session) read() {
	defer close(s.gone)
	sc := bufio.NewScanner(s.proc.Stdout())
	sc.Buffer(make([]byte, 0, 64<<10), dast.MaxMessage)
	for sc.Scan() {
		var e dast.Event
		if json.Unmarshal(sc.Bytes(), &e) != nil || !s.take(e) {
			break
		}
		if e.Type == dast.EventReport {
			close(s.reported)
			return
		}
	}
	s.halt(dast.ErrEgress)
	// A proxy that talks nonsense may still be sending.
	s.end()
}

// haltReasons are all a proxy may give.
var haltReasons = []string{
	dast.CutRequests, dast.CutTime, dast.CutTargetErrors, dast.CutAuthLost,
	dast.ErrUnreachable, dast.ErrTargetBlocked, dast.ErrTargetTLS, dast.ErrEgress,
}

func (s *Session) take(e dast.Event) bool {
	switch e.Type {
	case dast.EventReady:
		if !validCA(e.CAPEM) {
			return false
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.ca != nil {
			return false
		}
		s.ca = []byte(e.CAPEM)
		s.settle()
	case dast.EventAuth:
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.ca == nil || !s.validAuth(e.Actor, e.State) {
			return false
		}
		s.auth[e.Actor] = e.State
		s.settle()
	case dast.EventHalted:
		if !slices.Contains(haltReasons, e.Reason) {
			return false
		}
		s.halt(e.Reason)
	case dast.EventError:
		s.mu.Lock()
		s.refuse = printable(e.Reason, 200)
		s.mu.Unlock()
		return false
	case dast.EventReport:
		if !s.validReport(e.Report) {
			return false
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.report = e.Report
		s.auth = maps.Clone(e.Report.Auth)
	default:
		return false
	}
	return true
}

// settle closes ready once everything Start waits for is known. Needs s.mu.
func (s *Session) settle() {
	select {
	case <-s.ready:
	default:
		if s.ca != nil && len(s.auth) == len(s.policy.Actors) {
			close(s.ready)
		}
	}
}

func (s *Session) validAuth(actor string, state dast.AuthState) bool {
	return slices.Contains([]dast.AuthState{dast.AuthOK, dast.AuthFailed, dast.AuthLost}, state) &&
		slices.ContainsFunc(s.policy.Actors, func(a dast.EgressActor) bool { return a.Name == actor })
}

func validCA(text string) bool {
	if len(text) > 16<<10 {
		return false
	}
	b, rest := pem.Decode([]byte(text))
	if b == nil || b.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) > 0 || len(b.Headers) > 0 {
		return false
	}
	c, err := x509.ParseCertificate(b.Bytes)
	return err == nil && c.IsCA
}

func printable(v string, limit int) string {
	v = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(v, ""))
	if len(v) > limit {
		v = strings.ToValidUTF8(v[:limit], "")
	}
	return v
}

var blockReasons = []string{dast.BlockClient, dast.BlockOrigin, dast.BlockScope, dast.BlockAddress, dast.BlockBudget, dast.BlockRequest}

const maxPath = 1024 // issue.http_path

func (s *Session) validReport(r *dast.EgressReport) bool {
	if r == nil || r.Requests < 0 || r.Dropped < 0 || len(r.Endpoints) > dast.MaxEndpoints ||
		r.Halted != "" && !slices.Contains(haltReasons, r.Halted) || r.Halted != "" && s.Reason() == "" {
		return false
	}
	for k, n := range r.Blocked {
		if n < 0 || !slices.Contains(blockReasons, k) {
			return false
		}
	}
	// Every actor is accounted for, and one that was lost stays lost.
	s.mu.Lock()
	before := maps.Clone(s.auth)
	s.mu.Unlock()
	if len(r.Auth) != len(s.policy.Actors) {
		return false
	}
	for a, st := range r.Auth {
		if !s.validAuth(a, st) || st == dast.AuthOK && before[a] != dast.AuthOK {
			return false
		}
	}
	type key struct{ client, method, path string }
	seen := make(map[key]bool, len(r.Endpoints))
	var sum int64
	for _, e := range r.Endpoints {
		k := key{e.Client, e.Method, e.Path}
		if seen[k] || e.Requests < 1 || e.Requests > r.Requests || e.Last != 0 && (e.Last < 200 || e.Last > 599) ||
			!slices.ContainsFunc(s.policy.Clients, func(c dast.EgressClient) bool { return c.Name == e.Client }) ||
			!slices.Contains(s.policy.Scope.Methods, e.Method) ||
			!strings.HasPrefix(e.Path, "/") || len(e.Path) > maxPath || !utf8.ValidString(e.Path) || printable(e.Path, maxPath) != e.Path {
			return false
		}
		if len(e.Params) > dast.MaxParams || len(e.Params) > 0 && !e.Normal || slices.ContainsFunc(e.Params, func(n string) bool {
			return n == "" || len(n) > dast.MaxParamName || printable(n, dast.MaxParamName) != n
		}) {
			return false
		}
		seen[k] = true
		sum += e.Requests
	}
	if sum > r.Requests {
		return false
	}
	if t := r.TLS; t != nil {
		if s.policy.Origin.Scheme != "https" || !slices.Contains([]string{"", "expired", "not_yet_valid", "name_mismatch", "untrusted"}, t.VerifyError) ||
			t.KeyBits < 0 || len(t.OldVersions) > 2 || len(t.OldVersions) == 2 && t.OldVersions[0] == t.OldVersions[1] {
			return false
		}
		if t.OldVersions == nil {
			t.OldVersions = []string{}
		}
		for _, v := range t.OldVersions {
			if v != "TLS 1.0" && v != "TLS 1.1" {
				return false
			}
		}
		for _, f := range []*string{&t.Version, &t.Cipher, &t.Subject, &t.Issuer, &t.KeyType, &t.Signature} {
			*f = printable(*f, 512)
		}
	}
	if r.Endpoints == nil {
		r.Endpoints = []dast.Endpoint{}
	}
	for i := range r.Endpoints {
		if r.Endpoints[i].Params == nil {
			r.Endpoints[i].Params = []string{}
		}
	}
	if r.Blocked == nil {
		r.Blocked = map[string]int64{}
	}
	if r.Auth == nil {
		r.Auth = map[string]dast.AuthState{}
	}
	return true
}

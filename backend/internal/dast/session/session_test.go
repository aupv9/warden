package session

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
)

var testCA = func() string {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, _ := x509.CreateCertificate(rand.Reader, c, c, k.Public(), k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}()

// fakeProc is a proxy that says what a test wants.
type fakeProc struct {
	inR, outR *io.PipeReader
	inW, outW *io.PipeWriter
	done      chan struct{}
	once      sync.Once
	cmds      chan dast.Command
}

func newProc(deaf bool) *fakeProc {
	p := &fakeProc{done: make(chan struct{}), cmds: make(chan dast.Command, 100)}
	p.inR, p.inW = io.Pipe()
	p.outR, p.outW = io.Pipe()
	if !deaf {
		go func() {
			sc := bufio.NewScanner(p.inR)
			sc.Buffer(nil, dast.MaxMessage)
			for sc.Scan() {
				var c dast.Command
				_ = json.Unmarshal(sc.Bytes(), &c)
				p.cmds <- c
			}
		}()
	}
	return p
}

func (p *fakeProc) Stdin() io.WriteCloser  { return p.inW }
func (p *fakeProc) Stdout() io.Reader      { return p.outR }
func (p *fakeProc) Ref() sandbox.EgressRef { return sandbox.EgressRef{} }
func (p *fakeProc) Done() <-chan struct{}  { return p.done }
func (p *fakeProc) Err() error             { return nil }
func (p *fakeProc) Close() error {
	p.once.Do(func() { close(p.done); _ = p.outW.Close(); _ = p.inR.Close() })
	return nil
}

func (p *fakeProc) say(es ...any) {
	for _, e := range es {
		b, ok := e.(string)
		if !ok {
			j, _ := json.Marshal(e)
			b = string(j)
		}
		_, _ = io.WriteString(p.outW, b+"\n")
	}
}

func (p *fakeProc) closed() bool {
	select {
	case <-p.done:
		return true
	case <-time.After(5 * time.Second):
		return false
	}
}

func policy() dast.EgressPolicy {
	return dast.EgressPolicy{
		Origin:  dast.Origin{Scheme: "https", Host: "a.example", Port: 443},
		Scope:   dast.Scope{Include: []string{"/"}, Methods: []string{"GET"}},
		Clients: []dast.EgressClient{{Name: "zap", Actor: "alice"}, {Name: "scenario", AnyActor: true}},
		Actors:  []dast.EgressActor{{Name: "alice"}, {Name: "bob"}},
	}
}

var ready = dast.Event{Type: dast.EventReady, CAPEM: testCA}

func auth(actor string, s dast.AuthState) dast.Event {
	return dast.Event{Type: dast.EventAuth, Actor: actor, State: s}
}

func report() *dast.EgressReport {
	return &dast.EgressReport{
		Requests: 5, Blocked: map[string]int64{"scope": 1}, Auth: map[string]dast.AuthState{"alice": "ok", "bob": "ok"},
		Endpoints: []dast.Endpoint{{Client: "zap", Method: "GET", Path: "/a", Requests: 3, Last: 200, Normal: true, Params: []string{"id", "tags[0]"}}},
		TLS:       &dast.TLSInfo{Version: "TLS 1.3", Subject: "CN=a\x1b[31m"},
	}
}

func start(t *testing.T, p *fakeProc, say ...any) (*Session, error) {
	go p.say(say...)
	return Start(t.Context(), p, policy())
}

func TestSession(t *testing.T) {
	p := newProc(false)
	s, err := start(t, p, ready, auth("alice", dast.AuthOK), auth("bob", dast.AuthFailed))
	if err != nil {
		t.Fatal(err) // bob is nobody's only actor
	}
	if c := <-p.cmds; c.Type != dast.CmdPolicy || c.Policy == nil || len(c.Policy.Clients) != 2 {
		t.Errorf("%+v came first", c)
	}
	if string(s.CA()) != testCA || s.Auth()["alice"] != dast.AuthOK || s.Auth()["bob"] != dast.AuthFailed || s.Reason() != "" {
		t.Errorf("%v %q", s.Auth(), s.Reason())
	}
	if c := <-p.cmds; c.Type != dast.CmdPing {
		t.Errorf("%+v, not a ping", c)
	}
	go func() {
		for c := range p.cmds {
			if c.Type == dast.CmdStop {
				r := report()
				r.Auth["bob"] = dast.AuthFailed
				p.say(dast.Event{Type: dast.EventReport, Report: r})
			}
		}
	}()
	r := s.Stop(t.Context())
	if len(r.Endpoints[0].Params) != 2 || r.TLS.OldVersions == nil {
		t.Errorf("%+v %+v", r.Endpoints, r.TLS)
	}
	if r.Halted != "" || r.Requests != 5 || r.TLS.Subject != "CN=a[31m" || !p.closed() {
		t.Errorf("%+v", r)
	}
	select {
	case <-s.Halted():
		t.Error("a stop isn't a halt")
	default:
	}
}

func TestStartFails(t *testing.T) {
	halted := func(why string) dast.Event { return dast.Event{Type: dast.EventHalted, Reason: why} }
	for name, c := range map[string]struct {
		say  []any
		code string // "": not an *Error
	}{
		"blocked":       {[]any{halted(dast.ErrTargetBlocked)}, dast.ErrTargetBlocked},
		"unreachable":   {[]any{halted(dast.ErrUnreachable)}, dast.ErrUnreachable},
		"bound actor":   {[]any{ready, auth("bob", dast.AuthOK), auth("alice", dast.AuthFailed)}, dast.ErrAuthFailed},
		"all actors":    {[]any{ready, auth("bob", dast.AuthFailed), auth("alice", dast.AuthFailed)}, dast.ErrAuthFailed},
		"lost meantime": {[]any{ready, auth("bob", dast.AuthOK), halted(dast.CutAuthLost)}, dast.ErrAuthFailed},
		"policy":        {[]any{dast.Event{Type: dast.EventError, Reason: "origin\x00 is odd"}}, ""},
		"unknown code":  {[]any{halted("<b>")}, ""},
		"no CA":         {[]any{dast.Event{Type: dast.EventReady, CAPEM: "x"}}, ""},
		"a key as CA":   {[]any{dast.Event{Type: dast.EventReady, CAPEM: testCA + "more"}}, ""},
		"unknown actor": {[]any{ready, auth("eve", dast.AuthOK)}, ""},
		"unknown state": {[]any{ready, auth("alice", "fine")}, ""},
		"auth first":    {[]any{auth("alice", dast.AuthOK)}, ""},
		"unknown event": {[]any{`{"type":"exec"}`}, ""},
		"garbage":       {[]any{"\x1b[2J"}, ""},
		"endless line":  {[]any{strings.Repeat("a", dast.MaxMessage+1)}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			p := newProc(false)
			_, err := start(t, p, c.say...)
			var e *Error
			if err == nil || errors.As(err, &e) != (c.code != "") || e != nil && e.Code != c.code || strings.ContainsAny(err.Error(), "\x00<") {
				t.Errorf("%v, want %s", err, c.code)
			}
			if !p.closed() {
				t.Error("the proxy goes on")
			}
		})
	}
	p := newProc(true) // reads nothing, says nothing
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := Start(ctx, p, policy()); !errors.Is(err, context.DeadlineExceeded) || !p.closed() {
		t.Error(err)
	}
}

// The certificate that kept a scan from starting is told, once the proxy's
// report passed the checks every report must pass.
func TestStartTellsTLS(t *testing.T) {
	old := haltReport
	haltReport = 300 * time.Millisecond
	defer func() { haltReport = old }()
	halted := dast.Event{Type: dast.EventHalted, Reason: dast.ErrTargetTLS}
	rep := func(mutate func(*dast.EgressReport)) dast.Event {
		r := &dast.EgressReport{Halted: dast.ErrTargetTLS, Auth: map[string]dast.AuthState{"alice": dast.AuthFailed, "bob": dast.AuthFailed},
			TLS: &dast.TLSInfo{VerifyError: "expired", Subject: "CN=a\x1b[31m"}}
		mutate(r)
		return dast.Event{Type: dast.EventReport, Report: r}
	}
	for name, c := range map[string]struct {
		say  []any
		told bool
	}{
		"expired":     {[]any{halted, rep(func(*dast.EgressReport) {})}, true},
		"no report":   {[]any{halted}, false},
		"no TLS":      {[]any{halted, rep(func(r *dast.EgressReport) { r.TLS = nil })}, false},
		"nonsense":    {[]any{halted, rep(func(r *dast.EgressReport) { r.TLS.VerifyError = "<b>" })}, false},
		"other cause": {[]any{dast.Event{Type: dast.EventHalted, Reason: dast.ErrUnreachable}, rep(func(r *dast.EgressReport) { r.Halted = dast.ErrUnreachable })}, false},
	} {
		p := newProc(false)
		_, err := start(t, p, c.say...)
		var e *Error
		if !errors.As(err, &e) || (e.TLS != nil) != c.told {
			t.Errorf("%s: %v %+v", name, err, e)
			continue
		}
		if c.told && (e.Code != dast.ErrTargetTLS || e.TLS.VerifyError != "expired" || e.TLS.Subject != "CN=a[31m") {
			t.Errorf("%+v %+v", e, e.TLS)
		}
		if !p.closed() {
			t.Errorf("%s: the proxy lives", name)
		}
	}
}

func TestHaltAndLoss(t *testing.T) {
	p := newProc(false)
	s, err := start(t, p, ready, auth("alice", dast.AuthOK), auth("bob", dast.AuthOK))
	if err != nil {
		t.Fatal(err)
	}
	r := report()
	r.Halted = dast.CutRequests
	p.say(dast.Event{Type: dast.EventHalted, Reason: dast.CutRequests}, dast.Event{Type: dast.EventReport, Report: r})
	<-s.Halted()
	if got := s.Stop(t.Context()); s.Reason() != dast.CutRequests || got.Halted != dast.CutRequests || got.Requests != 5 || !p.closed() {
		t.Errorf("%s %+v", s.Reason(), got)
	}

	p = newProc(false)
	if s, err = start(t, p, ready, auth("alice", dast.AuthOK), auth("bob", dast.AuthOK)); err != nil {
		t.Fatal(err)
	}
	_ = p.outW.Close()
	<-s.Halted()
	if got := s.Stop(t.Context()); s.Reason() != dast.ErrEgress || got.Halted != dast.ErrEgress || got.Auth["alice"] != dast.AuthOK {
		t.Errorf("%s %+v", s.Reason(), got)
	}

	p = newProc(true) // Kill must not wait for a write that blocks
	p2 := make(chan *Session, 1)
	go func() {
		s, _ := start(t, p, ready, auth("alice", dast.AuthOK), auth("bob", dast.AuthOK))
		p2 <- s
	}()
	s = <-p2
	begin := time.Now()
	s.Kill()
	s.Kill()
	<-s.Halted()
	if s.Reason() != dast.ErrInterrupted || time.Since(begin) > 500*time.Millisecond || !p.closed() {
		t.Error(s.Reason(), time.Since(begin))
	}
}

func TestReportsRefused(t *testing.T) {
	for name, change := range map[string]func(*dast.EgressReport){
		"client":     func(r *dast.EgressReport) { r.Endpoints[0].Client = "x" },
		"method":     func(r *dast.EgressReport) { r.Endpoints[0].Method = "DELETE" },
		"path":       func(r *dast.EgressReport) { r.Endpoints[0].Path = "a" },
		"long path":  func(r *dast.EgressReport) { r.Endpoints[0].Path = "/" + strings.Repeat("a", 1024) },
		"control":    func(r *dast.EgressReport) { r.Endpoints[0].Path = "/a\x00" },
		"status":     func(r *dast.EgressReport) { r.Endpoints[0].Last = 1000 },
		"negative":   func(r *dast.EgressReport) { r.Endpoints[0].Requests = -1 },
		"sum":        func(r *dast.EgressReport) { r.Requests = 2 },
		"twice":      func(r *dast.EgressReport) { r.Endpoints = append(r.Endpoints, r.Endpoints[0]) },
		"block":      func(r *dast.EgressReport) { r.Blocked["x"] = 1 },
		"halted":     func(r *dast.EgressReport) { r.Halted = "x" },
		"unsaid":     func(r *dast.EgressReport) { r.Halted = dast.CutTime },
		"actor":      func(r *dast.EgressReport) { r.Auth["eve"] = dast.AuthOK },
		"no actor":   func(r *dast.EgressReport) { delete(r.Auth, "bob") },
		"found":      func(r *dast.EgressReport) { r.Auth["bob"] = dast.AuthOK },
		"tls error":  func(r *dast.EgressReport) { r.TLS.VerifyError = "x" },
		"tls old":    func(r *dast.EgressReport) { r.TLS.OldVersions = []string{"SSL"} },
		"tls twice":  func(r *dast.EgressReport) { r.TLS.OldVersions = []string{"TLS 1.0", "TLS 1.0"} },
		"no name":    func(r *dast.EgressReport) { r.Endpoints[0].Params = []string{""} },
		"odd name":   func(r *dast.EgressReport) { r.Endpoints[0].Params = []string{"a\x1b"} },
		"long name":  func(r *dast.EgressReport) { r.Endpoints[0].Params = []string{strings.Repeat("a", dast.MaxParamName+1)} },
		"many names": func(r *dast.EgressReport) { r.Endpoints[0].Params = make([]string, dast.MaxParams+1) },
		"unproven":   func(r *dast.EgressReport) { r.Endpoints[0].Normal = false },
		"no report":  nil,
		"many paths": func(r *dast.EgressReport) { r.Endpoints = make([]dast.Endpoint, dast.MaxEndpoints+1) },
	} {
		p := newProc(false)
		s, err := start(t, p, ready, auth("alice", dast.AuthOK), auth("bob", dast.AuthFailed))
		if err != nil {
			t.Fatal(err)
		}
		r := report()
		r.Auth["bob"] = dast.AuthFailed
		if change == nil {
			r = nil
		} else {
			change(r)
		}
		p.say(dast.Event{Type: dast.EventReport, Report: r})
		if got := s.Stop(t.Context()); got.Halted != dast.ErrEgress || len(got.Endpoints) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// FuzzReport: a report that is accepted is one the policy could lead to, and
// can be stored.
func FuzzReport(f *testing.F) {
	b, _ := json.Marshal(dast.Event{Type: dast.EventReport, Report: report()})
	f.Add(string(b))
	f.Add(strings.Replace(string(b), `"/a"`, `"/\u0000"`, 1))
	f.Add(strings.Replace(string(b), `"id"`, `"\u001b"`, 1))
	f.Add(strings.Replace(string(b), `["id","tags[0]"]`, `null`, 1))
	f.Add(strings.Replace(string(b), `"requests":5`, `"requests":-5`, 1))
	f.Fuzz(func(t *testing.T, line string) {
		pol := policy()
		s := &Session{policy: &pol, ca: []byte(testCA), auth: map[string]dast.AuthState{"alice": dast.AuthOK, "bob": dast.AuthLost},
			ready: make(chan struct{}), halted: make(chan struct{})}
		var e dast.Event
		if json.Unmarshal([]byte(line), &e) != nil || e.Type != dast.EventReport || !s.take(e) {
			return
		}
		r := s.report
		if r.Auth["bob"] == dast.AuthOK || len(r.Auth) != 2 || r.Halted != "" || r.Requests < 0 || r.Endpoints == nil || r.Blocked == nil {
			t.Fatalf("%+v", r)
		}
		var sum int64
		for _, e := range r.Endpoints {
			if e.Method != "GET" || e.Client != "zap" && e.Client != "scenario" || e.Path == "" || e.Path[0] != '/' || len(e.Path) > 1024 || strings.ContainsRune(e.Path, 0) {
				t.Fatalf("%+v", e)
			}
			if e.Params == nil || len(e.Params) > dast.MaxParams || len(e.Params) > 0 && !e.Normal {
				t.Fatalf("%+v", e)
			}
			for _, n := range e.Params {
				if n == "" || len(n) > dast.MaxParamName || !utf8.ValidString(n) || strings.ContainsFunc(n, func(r rune) bool { return r < ' ' || r == 0x7f }) {
					t.Fatalf("the name %q", n)
				}
			}
			sum += e.Requests
		}
		if sum > r.Requests || sum < 0 {
			t.Fatalf("%d of %d requests", sum, r.Requests)
		}
	})
}

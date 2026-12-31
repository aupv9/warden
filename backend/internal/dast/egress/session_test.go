package egress

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aupv9/warden/backend/internal/dast"
	worker "github.com/aupv9/warden/backend/internal/dast/session"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
)

// inProcess runs the proxy where the worker would have a container.
type inProcess struct {
	in   *io.PipeWriter
	out  *io.PipeReader
	addr string
	done chan struct{}
	once sync.Once
}

func (p *inProcess) Stdin() io.WriteCloser  { return p.in }
func (p *inProcess) Stdout() io.Reader      { return p.out }
func (p *inProcess) Ref() sandbox.EgressRef { return sandbox.EgressRef{Addr: p.addr} }
func (p *inProcess) Done() <-chan struct{}  { return p.done }
func (p *inProcess) Err() error             { return nil }
func (p *inProcess) Close() error           { p.once.Do(func() { _ = p.in.Close() }); return nil }

func newInProcess(t *testing.T) *inProcess {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	p := &inProcess{in: inW, out: outR, addr: ln.Addr().String(), done: make(chan struct{})}
	go func() {
		run(inR, outW, io.Discard, hooks{allow: netip.Addr.IsLoopback, listen: func() (net.Listener, error) { return ln, nil }})
		_ = outW.Close()
		close(p.done)
	}()
	return p
}

// Both ends of the protocol, together.
func TestWithSession(t *testing.T) {
	pass := secret()
	a := newApp(t, map[string]string{"alice": pass})
	proc := newInProcess(t)
	s, err := worker.Start(t.Context(), proc, appPolicy(t, a, loginActor("alice", "alice", pass)))
	if err != nil {
		t.Fatal(err)
	}
	if got := get(t, (&rig{t: t, addr: proc.addr}).client("zap"), a.URL+"/private"); got.body != "for alice" {
		t.Errorf("%+v", got)
	}
	r := s.Stop(t.Context())
	if r.Halted != "" || len(r.Endpoints) != 1 || !r.Endpoints[0].Normal || r.Auth["alice"] != dast.AuthOK || len(s.CA()) == 0 {
		t.Errorf("%+v", r)
	}
	<-proc.done

	proc = newInProcess(t)
	_, err = worker.Start(t.Context(), proc, appPolicy(t, a, loginActor("alice", "alice", "not"+pass)))
	var e *worker.Error
	if !errors.As(err, &e) || e.Code != dast.ErrAuthFailed {
		t.Error(err)
	}
	<-proc.done
}

// Without a client nobody gets through, but the proxy still looks at the
// target's TLS, all of it, however soon the worker says stop (the retest of a
// TLS issue), and signs an actor in (the test of a credential).
func TestWithoutClients(t *testing.T) {
	for old, minVersion := range map[string]uint16{"[TLS 1.0 TLS 1.1]": tls.VersionTLS10, "[]": tls.VersionTLS12} {
		var hits atomic.Int32
		target := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
		target.Listener = slowListener{target.Listener}
		target.TLS = &tls.Config{MinVersion: minVersion}
		target.StartTLS()
		defer target.Close()
		p := testPolicy(t, target.URL)
		p.Clients, p.InsecureTLS = []dast.EgressClient{}, true
		proc := newInProcess(t)
		s, err := worker.Start(t.Context(), proc, p)
		if err != nil {
			t.Fatal(err)
		}
		if old == "[]" { // the other one is stopped at once
			r := &rig{t: t, addr: proc.addr}
			for _, auth := range []string{"", proxyAuth("zap"), "Proxy-Authorization: Basic Og==\r\n"} { // ":"
				if got := r.raw("CONNECT " + target.Listener.Addr().String() + " HTTP/1.1\r\nHost: x\r\n" + auth + "\r\n"); got.status != http.StatusProxyAuthRequired {
					t.Errorf("%q: %+v", auth, got)
				}
			}
		}
		r := s.Stop(t.Context())
		if r.Halted != "" || r.TLS == nil || r.TLS.VerifyError != "untrusted" || fmt.Sprint(r.TLS.OldVersions) != old || !r.TLS.OldChecked || r.Requests != 0 || hits.Load() != 0 {
			t.Errorf("%+v %+v, %d requests", r, r.TLS, hits.Load())
		}
		<-proc.done
	}

	pass := secret()
	a := newApp(t, map[string]string{"alice": pass})
	for given, want := range map[string]dast.AuthState{pass: dast.AuthOK, "not" + pass: dast.AuthFailed} {
		p := appPolicy(t, a, loginActor("alice", "alice", given))
		p.Clients = nil
		s, err := worker.Start(t.Context(), newInProcess(t), p)
		var e *worker.Error
		if want == dast.AuthOK && (err != nil || s.Auth()["alice"] != want) || want == dast.AuthFailed && (!errors.As(err, &e) || e.Code != dast.ErrAuthFailed) {
			t.Errorf("%s: %v", want, err)
		}
		if err == nil {
			s.Kill()
		}
	}
}

// slowListener is a target that isn't next door.
type slowListener struct{ net.Listener }

func (l slowListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	time.Sleep(50 * time.Millisecond)
	return c, err
}

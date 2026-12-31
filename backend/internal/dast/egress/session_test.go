package egress

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"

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

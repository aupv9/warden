package egress

import (
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/aupv9/warden/backend/internal/dast"
)

// A TLS target that reads nothing more, with full buffers, can't delay the end.
func TestKillAStalledTLSTarget(t *testing.T) {
	ca, err := newAuthority(dast.Origin{Scheme: "https", Host: "127.0.0.1", Port: 1}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	stalled := make(chan struct{}, 10)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.(*net.TCPConn).SetReadBuffer(4096)
			go func() {
				s := tls.Server(c, ca.serve("127.0.0.1"))
				if s.Handshake() == nil {
					if _, err := io.ReadFull(s, make([]byte, 16)); err == nil {
						stalled <- struct{}{}
					}
				}
			}()
		}
	}()
	base := "https://" + ln.Addr().String()
	p := testPolicy(t, base)
	p.InsecureTLS = true
	r := startRig(t, p, hooks{allow: netip.Addr.IsLoopback}).ready()
	go func() { _, _ = r.client("zap").Post(base+"/", "text/plain", &endless{n: maxReqBody}) }()
	<-stalled
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	_ = r.in.Close()
	<-r.exit
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %v", d)
	}
}

type endless struct{ n int }

func (e *endless) Read(b []byte) (int, error) {
	if e.n == 0 {
		return 0, io.EOF
	}
	n := min(len(b), e.n)
	e.n -= n
	return n, nil
}

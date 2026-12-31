package egress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aupv9/warden/backend/internal/dast"
)

const testScan = "0b0e7f3a-1c2d-4e5f-8a9b-0c1d2e3f4a5b"

// rig is a proxy driven the way a worker drives it, over pipes.
type rig struct {
	t      *testing.T
	in     *io.PipeWriter
	addr   string
	ca     *x509.CertPool
	stderr *syncBuffer
	exit   chan int

	mu     sync.Mutex
	events []dast.Event
	stdout bytes.Buffer
	cond   *sync.Cond
	quiet  bool // stop pinging
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func token(name string) string { return name + "-" + strings.Repeat("t", minToken) }

func origin(t testing.TB, raw string) dast.Origin {
	t.Helper()
	o, err := dast.ParseBaseURL(raw)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func testPolicy(t testing.TB, target string) dast.EgressPolicy {
	return dast.EgressPolicy{
		ScanID: testScan, Origin: origin(t, target),
		Scope:  dast.Scope{Include: []string{"/"}, Exclude: []string{"/admin"}, Methods: []string{"GET", "HEAD", "POST"}},
		MaxRPS: 500, MaxConnections: 8, MaxRequests: 100_000, Deadline: time.Now().Add(time.Minute),
		Clients: []dast.EgressClient{{Name: "zap", Token: token("zap")}, {Name: "scenario", Token: token("scenario"), AnyActor: true}},
	}
}

func startRig(t *testing.T, p dast.EgressPolicy, h hooks) *rig {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if h.allow == nil {
		h.allow = func(ip netip.Addr) bool { return ip.Unmap().IsLoopback() }
	}
	h.listen = func() (net.Listener, error) { return ln, nil }
	tune := h.tune
	h.tune = func(p *proxy) {
		p.retryDelay = 20 * time.Millisecond
		p.probeWaits = []time.Duration{0, 20 * time.Millisecond, 20 * time.Millisecond}
		if tune != nil {
			tune(p)
		}
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	r := &rig{t: t, in: inW, addr: ln.Addr().String(), stderr: &syncBuffer{}, exit: make(chan int, 1)}
	r.cond = sync.NewCond(&r.mu)
	go func() {
		code := run(inR, outW, r.stderr, h)
		_ = outW.Close()
		_ = inR.Close()
		r.exit <- code
	}()
	go func() {
		sc := bufio.NewScanner(outR)
		sc.Buffer(nil, dast.MaxMessage)
		for sc.Scan() {
			var e dast.Event
			if json.Unmarshal(sc.Bytes(), &e) != nil {
				t.Errorf("not an event: %q", sc.Text())
			}
			r.mu.Lock()
			r.stdout.Write(sc.Bytes())
			r.events = append(r.events, e)
			r.cond.Broadcast()
			r.mu.Unlock()
		}
	}()
	r.send(dast.Command{Type: dast.CmdPolicy, Policy: &p})
	go func() {
		for {
			time.Sleep(500 * time.Millisecond)
			r.mu.Lock()
			q := r.quiet
			r.mu.Unlock()
			if q {
				return
			}
			if _, err := inW.Write([]byte(`{"type":"ping"}` + "\n")); err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { _ = inW.Close(); _ = ln.Close() })
	return r
}

func (r *rig) send(c dast.Command) {
	b, _ := json.Marshal(c)
	_, _ = r.in.Write(append(b, '\n'))
}

// wait returns the first event f accepts.
func (r *rig) wait(f func(dast.Event) bool) dast.Event {
	r.t.Helper()
	stop := time.AfterFunc(40*time.Second, func() { r.cond.Broadcast() })
	defer stop.Stop()
	end := time.Now().Add(40 * time.Second)
	r.mu.Lock()
	defer r.mu.Unlock()
	for {
		for _, e := range r.events {
			if f(e) {
				return e
			}
		}
		if time.Now().After(end) {
			r.t.Fatalf("no such event in %+v; log:\n%s", r.events, r.stderr)
		}
		r.cond.Wait()
	}
}

func (r *rig) event(typ string) dast.Event {
	r.t.Helper()
	return r.wait(func(e dast.Event) bool { return e.Type == typ })
}

func (r *rig) auth(actor string) dast.Event {
	r.t.Helper()
	return r.wait(func(e dast.Event) bool { return e.Type == dast.EventAuth && e.Actor == actor })
}

func (r *rig) ready() *rig {
	r.t.Helper()
	e := r.event(dast.EventReady)
	r.ca = x509.NewCertPool()
	if !r.ca.AppendCertsFromPEM([]byte(e.CAPEM)) {
		r.t.Fatal("no CA")
	}
	return r
}

func (r *rig) report() dast.EgressReport {
	r.t.Helper()
	r.send(dast.Command{Type: dast.CmdStop})
	return *r.event(dast.EventReport).Report
}

// client is an ordinary HTTP client that uses the proxy as user.
func (r *rig) client(user string) *http.Client {
	name, _, _ := strings.Cut(user, "+")
	tr := &http.Transport{
		Proxy:           http.ProxyURL(&url.URL{Scheme: "http", Host: r.addr, User: url.UserPassword(user, token(name))}),
		TLSClientConfig: &tls.Config{RootCAs: r.ca}, DisableCompression: true, MaxIdleConnsPerHost: 50,
	}
	r.t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 40 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

type reply struct {
	status int
	header http.Header
	body   string
}

// why is the ProxyErrorHeader.
func (r reply) why() string { return r.header.Get(dast.ProxyErrorHeader) }

func do(t testing.TB, c *http.Client, method, u, body string, header ...string) reply {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, u, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Errorf("%s %s: %v", method, u, err)
		return reply{}
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Errorf("%s %s: %v", method, u, err)
	}
	return reply{resp.StatusCode, resp.Header, string(b)}
}

func get(t testing.TB, c *http.Client, u string, header ...string) reply {
	t.Helper()
	return do(t, c, "GET", u, "", header...)
}

func proxyAuth(user string) string {
	name, _, _ := strings.Cut(user, "+")
	return "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+token(name))) + "\r\n"
}

// raw sends bytes to the proxy and returns the first answer, status 0 if none.
func (r *rig) raw(msg string) reply {
	r.t.Helper()
	c, err := net.Dial("tcp", r.addr)
	if err != nil {
		r.t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	go func() { _, _ = io.WriteString(c, msg) }()
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return reply{}
	}
	b, _ := io.ReadAll(resp.Body)
	return reply{resp.StatusCode, resp.Header, string(b)}
}

// recorder is a target that remembers what reached it.
type recorder struct {
	*httptest.Server
	mu   sync.Mutex
	seen []*http.Request
}

func newRecorder(t *testing.T, h http.HandlerFunc) *recorder {
	r := &recorder{}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.mu.Lock()
		r.seen = append(r.seen, q)
		r.mu.Unlock()
		if h != nil {
			h(w, q)
		}
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *recorder) requests() []*http.Request {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*http.Request(nil), r.seen...)
}

func (r *recorder) host() string { return strings.TrimPrefix(r.URL, "http://") }

func port(t testing.TB, raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Port()
}

type fakeDNS func(host string) []netip.Addr

func (f fakeDNS) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if ips := f(strings.TrimSuffix(host, ".")); len(ips) > 0 {
		return ips, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func itoa(n int) string { return strconv.Itoa(n) }

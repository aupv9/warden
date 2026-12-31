package scenario

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aupv9/warden/backend/internal/dast"
)

const (
	requestTimeout = 30 * time.Second
	// stopGrace: a request already sent may finish when the run is stopped, so
	// that what it created can be captured and cleaned up.
	stopGrace       = 3 * time.Second
	maxResponseBody = 1 << 20
	maxURL          = 8 << 10
	maxCapture      = 4096
)

// client sends one actor's requests of one scenario. Every request has its own
// connection to the proxy: nothing is shared between actors, and Go never
// repeats a request by itself, as it does on a reused connection that broke.
type client struct {
	origin    string
	transport *http.Transport
}

func (in *runInput) client(roots *x509.CertPool, actor string) (*client, error) {
	addr, err := netip.ParseAddrPort(in.ProxyAddr)
	if err != nil {
		return nil, errors.New("the proxy's address is not ip:port")
	}
	proxy := &url.URL{Scheme: "http", Host: addr.String(), User: url.UserPassword(dast.ToolScenario+"+"+actor, in.ProxyToken)}
	return &client{origin: in.Origin.String(), transport: &http.Transport{
		Proxy:                  http.ProxyURL(proxy),
		DialContext:            (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		TLSClientConfig:        &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		TLSNextProto:           map[string]func(string, *tls.Conn) http.RoundTripper{}, // HTTP/2 would share a connection
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 64 << 10,
		OnProxyConnectResponse: func(_ context.Context, _ *url.URL, _ *http.Request, res *http.Response) error {
			if res.StatusCode != http.StatusOK {
				return refusal(res.Header.Get(proxyErrorHeader))
			}
			return nil
		},
	}}, nil
}

// proxyErrorHeader is on every answer the egress proxy made itself: a refusal
// must not be taken for the target's 403.
const proxyErrorHeader = "X-Warden-Error"

// refusal is the proxy's reason, a dast.Block* or its own.
type refusal string

func (r refusal) Error() string {
	why := map[refusal]string{
		dast.BlockScope:   "it is outside the target's paths or methods",
		dast.BlockBudget:  "the scan's requests or time are used up",
		dast.BlockAddress: "the target's address may not be reached",
		"auth":            "the actor isn't signed in",
		"target":          "the target gave no usable answer",
		"halted":          "the scan was stopped",
	}[r]
	if why == "" {
		why = "it isn't allowed"
	}
	return "refused by the egress proxy: " + why
}

// answer is one response, or problem says why there is none.
type answer struct {
	status  int
	header  http.Header
	body    []byte
	cut     bool // the body couldn't be read, or not all of it
	problem string
	refused bool // by the proxy: the target never saw the request
	json    any
	isJSON  bool
}

func (e env) request(r request, origin string) (*http.Request, error) {
	path, err := e.path(r.Path)
	if err != nil {
		return nil, err
	}
	q, err := e.query(r.Query)
	if err != nil {
		return nil, err
	}
	target := origin + path
	if q != "" {
		target += "?" + q
	}
	if len(target) > maxURL {
		return nil, errors.New("the URL is too long")
	}
	var body, contentType string
	switch {
	case r.JSON != nil:
		b, err := r.JSON.appendJSON(nil, e)
		if err != nil {
			return nil, err
		}
		body, contentType = string(b), "application/json"
	case r.Form != nil:
		if body, err = e.query(r.Form); err != nil {
			return nil, err
		}
		contentType = "application/x-www-form-urlencoded"
	}
	if len(body) > maxRequestBody {
		return nil, errors.New("the request body is too large")
	}
	var rd io.Reader
	if contentType != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(r.Method, target, rd)
	if err != nil {
		return nil, errors.New("the request can't be built")
	}
	req.Header.Set("User-Agent", "warden-scenario")
	req.Header.Set("Accept", "application/json, */*;q=0.8")
	req.Header.Set("Accept-Encoding", "identity") // compressed bodies aren't read
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for _, h := range r.Headers {
		v, err := e.header(h.value)
		if err != nil {
			return nil, err
		}
		req.Header.Set(h.name, v)
	}
	return req, nil
}

// send makes one request, without following redirects. ready, if any, is
// called once the connection stands, before anything is written to it.
func (c *client) send(ctx context.Context, req *http.Request, ready func()) (a answer) {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), requestTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { time.AfterFunc(stopGrace, cancel) })
	defer stop()
	if ready != nil {
		rctx = httptrace.WithClientTrace(rctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { ready() }})
	}
	res, err := c.transport.RoundTrip(req.Clone(rctx))
	if err != nil {
		// The error's own text may quote the proxy's or the target's answer.
		var ref refusal
		switch {
		case errors.As(err, &ref):
			a.problem, a.refused = ref.Error(), true
		case ctx.Err() != nil:
			a.problem = "stopped before the answer"
		case errors.Is(err, context.DeadlineExceeded):
			a.problem = fmt.Sprintf("no answer within %s", requestTimeout)
		default:
			a.problem = "the connection failed"
		}
		return a
	}
	defer res.Body.Close()
	if v := res.Header.Get(proxyErrorHeader); v != "" {
		a.problem, a.refused = refusal(v).Error(), v != "target"
		return a
	}
	a.status, a.header = res.StatusCode, res.Header
	a.body, err = io.ReadAll(io.LimitReader(res.Body, maxResponseBody+1))
	if len(a.body) > maxResponseBody || err != nil {
		a.cut = true
		a.body = a.body[:min(len(a.body), maxResponseBody)]
	}
	if !readable(res.Header) {
		a.cut = true // nothing can be said to be missing from it
	}
	if !a.cut {
		dec := json.NewDecoder(strings.NewReader(string(a.body)))
		dec.UseNumber()
		var v any
		if dec.Decode(&v) == nil {
			if _, err := dec.Token(); errors.Is(err, io.EOF) {
				a.json, a.isJSON = v, true
			}
		}
	}
	return a
}

// readable: the body is neither compressed, though that was asked for, nor in
// an encoding that text can't be looked for in.
func readable(h http.Header) bool {
	if enc := h.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		return false
	}
	ct := strings.ToLower(h.Get("Content-Type"))
	_, charset, ok := strings.Cut(ct, "charset=")
	if !ok {
		return true
	}
	charset, _, _ = strings.Cut(charset, ";")
	return slices.Contains([]string{"utf-8", "utf8", "us-ascii", "iso-8859-1", "windows-1252"}, strings.Trim(charset, " \"'"))
}

// trouble says why an answer shows nothing about the rule: no answer, a
// target that is failing, or an actor that isn't signed in. expected lists the
// statuses the author named, which are answers after all.
func (a answer) trouble(s *step, expected []int) string {
	if a.problem != "" {
		return a.problem
	}
	if slices.Contains(expected, a.status) {
		return ""
	}
	switch {
	case a.status == 401 && s.signedIn():
		return "status 401: " + s.As + " isn't signed in"
	case a.status == 429:
		return "status 429: the target limits requests"
	case a.status >= 500 || a.status < 200:
		return fmt.Sprintf("status %d: the target failed", a.status)
	case a.status >= 300 && a.status < 400 && s.signedIn() && loginPage(a.header.Get("Location")):
		return fmt.Sprintf("status %d to a sign-in page: %s isn't signed in", a.status, s.As)
	}
	return ""
}

func loginPage(location string) bool {
	u, err := url.Parse(location)
	if err != nil {
		return false
	}
	for _, seg := range strings.Split(strings.ToLower(u.Path), "/") {
		seg, _, _ = strings.Cut(seg, ".")
		switch seg {
		case "login", "log-in", "log_in", "signin", "sign-in", "sign_in", "sso", "auth", "oauth", "oauth2", "authorize":
			return true
		}
	}
	return false
}

// contains looks for s in the body as sent, in its JSON strings and in its
// HTML text: a leak written "caf\u00e9" is still a leak.
func (a answer) contains(s string) bool {
	body := string(a.body)
	if strings.Contains(body, s) || strings.Contains(html.UnescapeString(body), s) {
		return true
	}
	var in func(v any) bool
	in = func(v any) bool {
		switch x := v.(type) {
		case string:
			return strings.Contains(x, s)
		case map[string]any:
			for k, e := range x {
				if strings.Contains(k, s) || in(e) {
					return true
				}
			}
		case []any:
			for _, e := range x {
				if in(e) {
					return true
				}
			}
		}
		return false
	}
	return in(a.json)
}

// capture takes c's value out of an answer.
func (a answer) capture(c capture) (scalar, error) {
	fail := func(why string) (scalar, error) { return scalar{}, fmt.Errorf("{%s} wasn't captured: %s", c.Name, why) }
	if c.From == "status" {
		return scalar{'n', fmt.Sprint(a.status)}, nil
	}
	if h, ok := strings.CutPrefix(c.From, "header:"); ok {
		vs := a.header.Values(h)
		if len(vs) != 1 || vs[0] == "" || len(vs[0]) > maxCapture {
			return fail("the answer has no such header, or several")
		}
		return scalar{'s', vs[0]}, nil
	}
	if !a.isJSON {
		return fail("the answer isn't JSON")
	}
	v, ok := pointer(a.json, c.From)
	if !ok {
		return fail("the answer has nothing there")
	}
	s, ok := scalarOf(v)
	if !ok || s.kind == 0 || s.s == "" || len(s.s) > maxCapture {
		return fail("the value is empty, too long, a list or an object")
	}
	return s, nil
}

// barrier releases n requests together once each has its connection.
type barrier struct {
	mu   sync.Mutex
	left int
	open chan struct{}
}

func newBarrier(n int) *barrier { return &barrier{left: n, open: make(chan struct{})} }

// arrive counts one request in; it must be called once for each, also for one
// that failed to connect.
func (b *barrier) arrive() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.left--; b.left == 0 {
		close(b.open)
	}
}

func randomText(n int) string {
	const alphabet = "abcdefghjkmnpqrstvwxyz23456789"
	b := make([]byte, n)
	_, _ = rand.Read(b) // never fails
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

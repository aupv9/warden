package verify

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/aupv9/warden/backend/internal/dast"
)

const token = "abcdefghijklmnopqrstuvwxyz234567"

// dnsServer answers TXT and A queries from its maps, NXDOMAIN otherwise.
func dnsServer(t *testing.T, txt map[string][]string, a map[string][]string) (string, *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	var asked atomic.Int32
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:n]) != nil || len(m.Questions) != 1 {
				continue
			}
			asked.Add(1)
			q := m.Questions[0]
			name := strings.TrimSuffix(q.Name.String(), ".")
			m.Response, m.RecursionAvailable, m.Additionals = true, true, nil
			h := dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 1, Type: q.Type}
			_, known := a[name]
			switch q.Type {
			case dnsmessage.TypeTXT:
				for _, v := range txt[name] {
					m.Answers = append(m.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.TXTResource{TXT: []string{v}}})
				}
			case dnsmessage.TypeA:
				for _, v := range a[name] {
					m.Answers = append(m.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AResource{A: netip.MustParseAddr(v).As4()}})
				}
			}
			if len(m.Answers) == 0 && !known {
				m.RCode = dnsmessage.RCodeNameError
			}
			out, err := m.Pack()
			if err == nil {
				_, _ = pc.WriteTo(out, from)
			}
		}
	}()
	return pc.LocalAddr().String(), &asked
}

func local(ip netip.Addr) bool { return ip == netip.MustParseAddr("127.0.0.1") }

func origin(t *testing.T, srv *httptest.Server, host string) dast.Origin {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(u.Port())
	return dast.Origin{Scheme: u.Scheme, Host: host, Port: port}
}

func serve(t *testing.T, h http.HandlerFunc) *httptest.Server {
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func TestDNS(t *testing.T) {
	addr, _ := dnsServer(t, map[string][]string{
		"_warden-verify.ok.example":     {"v=spf1 -all", dast.VerifyTXTPrefix + strings.Repeat("a", 32), dast.VerifyTXTPrefix + token},
		"_warden-verify.wrong.example":  {dast.VerifyTXTPrefix + strings.Repeat("a", 32)},
		"_warden-verify.bare.example":   {token},
		"_warden-verify.parent.example": {dast.VerifyTXTPrefix + token},
	}, nil)
	c := &Checker{Resolvers: []string{addr}, allow: local}
	for host, want := range map[string]Result{
		"ok.example":    {Method: DNS},
		"wrong.example": {Error: Mismatch}, // although nothing answers over HTTP
		"bare.example":  {Error: Unreachable},
		// A parent's proof isn't the host's.
		"app.parent.example": {Error: Unreachable},
	} {
		if got := c.Check(t.Context(), dast.Origin{Scheme: "http", Host: host, Port: 80}, token, false); got != want {
			t.Errorf("%s: %+v", host, got)
		}
	}
	if got := c.Check(t.Context(), dast.Origin{Scheme: "http", Host: "ok.example", Port: 80}, "", false); got.Method != "" {
		t.Errorf("empty token: %+v", got)
	}
}

func TestHTTP(t *testing.T) {
	addr, _ := dnsServer(t, nil, map[string][]string{"shop.example": {"127.0.0.1"}, "rebind.example": {"169.254.169.254", "10.0.0.1"}})
	c := &Checker{Resolvers: []string{addr}, allow: local}
	var elsewhere atomic.Int32
	other := serve(t, func(w http.ResponseWriter, _ *http.Request) { elsewhere.Add(1); _, _ = w.Write([]byte(token)) })
	var h http.HandlerFunc
	srv := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != dast.VerifyPath || r.Method != "GET" || r.Header.Get("Authorization") != "" {
			t.Errorf("%s %s", r.Method, r.URL)
		}
		h(w, r)
	})
	body := func(s string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(s)) }
	}
	status := func(n int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(n); _, _ = w.Write([]byte(token)) }
	}
	for name, x := range map[string]struct {
		h    http.HandlerFunc
		want Result
	}{
		"exact":     {body(token), Result{Method: HTTP}},
		"newline":   {body(token + "\n"), Result{Method: HTTP}},
		"crlf":      {body(token + "\r\n"), Result{Method: HTTP}},
		"in a page": {body("<html>" + token + "</html>"), Result{Error: Mismatch}},
		"padded":    {body(token + strings.Repeat("\n", 5000)), Result{Error: Mismatch}},
		"empty":     {body(""), Result{Error: Mismatch}},
		// A site that answers every path with a page and an error status.
		"404 with the token": {status(404), Result{Error: NotFound}},
		"500":                {status(500), Result{Error: Unreachable}},
		// An open redirect on the target proves nothing about its host.
		"redirect": {func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, http.StatusFound) }, Result{Error: NotFound}},
		"endless": {func(w http.ResponseWriter, _ *http.Request) {
			for i := 0; i < 1<<20; i++ {
				if _, err := w.Write([]byte(strings.Repeat("x", 4096))); err != nil {
					return
				}
			}
			t.Error("the whole body was read")
		}, Result{Error: Mismatch}},
	} {
		h = x.h
		for _, host := range []string{"shop.example", "127.0.0.1"} {
			if got := c.Check(t.Context(), origin(t, srv, host), token, false); got != x.want {
				t.Errorf("%s at %s: %+v", name, host, got)
			}
		}
	}
	if elsewhere.Load() != 0 {
		t.Error("a redirect was followed")
	}
	h = body(token)
	// Refused addresses, by name and as a literal, whatever is served there.
	if got := c.Check(t.Context(), origin(t, srv, "rebind.example"), token, false); got.Error != Blocked {
		t.Errorf("%+v", got)
	}
	strict := &Checker{Resolvers: []string{addr}}
	for _, host := range []string{"127.0.0.1", "shop.example", "169.254.169.254", "::1"} {
		if got := strict.Check(t.Context(), origin(t, srv, host), token, false); got.Error != Blocked {
			t.Errorf("%s: %+v", host, got)
		}
	}
}

// An address has no TXT record, and nothing asks a resolver about one.
func TestAddressIsNotLookedUp(t *testing.T) {
	addr, asked := dnsServer(t, nil, nil)
	srv := serve(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(token)) })
	c := &Checker{Resolvers: []string{addr}, allow: local}
	if got := c.Check(t.Context(), origin(t, srv, "127.0.0.1"), token, false); got.Method != HTTP || asked.Load() != 0 {
		t.Errorf("%+v, %d queries", got, asked.Load())
	}
}

func TestTLS(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(token)) }))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	c := &Checker{allow: local}
	if got := c.Check(t.Context(), origin(t, srv, "127.0.0.1"), token, false); got.Error != Unreachable {
		t.Errorf("a certificate nobody trusts: %+v", got)
	}
	if got := c.Check(t.Context(), origin(t, srv, "127.0.0.1"), token, true); got.Method != HTTP {
		t.Errorf("allow_invalid_tls: %+v", got)
	}
}

func TestSilentHost(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close() // accepts, never answers
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	c := &Checker{allow: local}
	o := dast.Origin{Scheme: "http", Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port}
	if got := c.Check(ctx, o, token, false); got.Error != Unreachable {
		t.Errorf("%+v", got)
	}
}

// Only the token itself verifies, whatever the host sends around it.
func FuzzMatch(f *testing.F) {
	f.Add("", "")
	f.Add("", "\n")
	f.Add("<p>", "</p>")
	f.Add(dast.VerifyTXTPrefix, "\r\n")
	f.Fuzz(func(t *testing.T, before, after string) {
		body := before + token + after
		plain := before == "" && (after == "" || after == "\n" || after == "\r\n" || after == "\r")
		if matchBody([]byte(body), token) != plain {
			t.Fatalf("body %q", body)
		}
		if matchBody([]byte(before+after), token) && !strings.Contains(before+after, token) {
			t.Fatalf("body without the token %q", before+after)
		}
		if got := matchTXT([]string{body}, token); (got == "") != (body == dast.VerifyTXTPrefix+token) {
			t.Fatalf("record %q: %q", body, got)
		}
	})
}

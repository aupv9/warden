// Package verify checks that an org controls a target's host: a TXT record at
// _warden-verify.<host>, or the token served at /.well-known/warden-verify.
package verify

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/aupv9/warden/backend/internal/dast"
)

// Methods and errors, as stored (dast_target.verified_method, verify_error).
const (
	DNS  = "dns"
	HTTP = "http"

	NotFound    = "not_found"
	Mismatch    = "mismatch"
	Unreachable = "unreachable"
	Blocked     = "blocked"
)

const (
	// timeout bounds each of the two methods, name resolution included.
	timeout = 5 * time.Second
	maxBody = 1 << 10
	// minToken: a caller that lost the token must not verify an empty file.
	minToken = 16
)

type Result struct {
	Method string // DNS or HTTP when verified, else ""
	Error  string // one of the errors when not
}

// Checker is used by the API and, before every scan, by the worker.
type Checker struct {
	Address   dast.AddressPolicy
	Resolvers []string // ip:port; empty: the system's

	allow func(netip.Addr) bool // tests: replaces Address, which never allows loopback
}

// Check looks for the token: DNS first, then HTTP. It follows no redirect,
// uses no proxy, dials only allowed addresses and never verifies a target
// whose TLS doesn't check out unless insecure (Config.AllowInvalidTLS).
func (c *Checker) Check(ctx context.Context, origin dast.Origin, token string, insecure bool) Result {
	if len(token) < minToken {
		return Result{Error: Mismatch}
	}
	byName := NotFound
	if _, err := netip.ParseAddr(origin.Host); err != nil { // an address has no TXT record
		if byName = c.dns(ctx, origin.Host, token); byName == "" {
			return Result{Method: DNS}
		}
	}
	byHTTP := c.http(ctx, origin, token, insecure)
	switch {
	case byHTTP == "":
		return Result{Method: HTTP}
	case byName == Mismatch:
		// Someone published a token, a wrong one: that is what to fix.
		return Result{Error: Mismatch}
	}
	return Result{Error: byHTTP}
}

var errRefused = errors.New("refused address")

func (c *Checker) allowed(ip netip.Addr) bool {
	if c.allow != nil {
		return c.allow(ip)
	}
	return c.Address.Allows(ip)
}

// resolver is Go's own: cgo's would ignore the context and Resolvers.
func (c *Checker) resolver() *net.Resolver {
	r := &net.Resolver{PreferGo: true}
	if len(c.Resolvers) > 0 {
		var n atomic.Uint32
		r.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, c.Resolvers[int(n.Add(1)-1)%len(c.Resolvers)])
		}
	}
	return r
}

// dns returns "" when a TXT record holds the token.
func (c *Checker) dns(ctx context.Context, host, token string) string {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// Fully qualified: a search domain must not answer for the host.
	records, err := c.resolver().LookupTXT(ctx, dast.VerifyDNSLabel+"."+host+".")
	if err != nil {
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			return NotFound
		}
		return Unreachable
	}
	return matchTXT(records, token)
}

func matchTXT(records []string, token string) string {
	out := NotFound
	for _, r := range records {
		v, ok := strings.CutPrefix(r, dast.VerifyTXTPrefix)
		if !ok {
			continue // someone else's record
		}
		if equal(v, token) {
			return ""
		}
		out = Mismatch
	}
	return out
}

func equal(got, token string) bool {
	return subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
}

// matchBody: the token is the whole body, but for the line break editors add.
func matchBody(body []byte, token string) bool {
	s := strings.TrimSuffix(string(body), "\n")
	return equal(strings.TrimSuffix(s, "\r"), token)
}

func (c *Checker) http(ctx context.Context, origin dast.Origin, token string, insecure bool) string {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tr := &http.Transport{
		Proxy:                  nil, // a proxy would connect in our place, unchecked
		DialContext:            c.dial,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: insecure},
		TLSHandshakeTimeout:    timeout,
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: 16 << 10,
		DisableKeepAlives:      true,
		DisableCompression:     true,
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.String()+dast.VerifyPath, nil)
	if err != nil {
		return Unreachable
	}
	req.Header.Set("User-Agent", "Warden-Verify/1")
	// The transport alone: http.Client is what would follow redirects, to a
	// host nobody proved anything about.
	resp, err := tr.RoundTrip(req)
	if errors.Is(err, errRefused) {
		return Blocked
	}
	if err != nil {
		return Unreachable
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode >= 500:
		return Unreachable
	case resp.StatusCode != http.StatusOK:
		return NotFound
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return Unreachable
	}
	if len(body) > maxBody || !matchBody(body, token) {
		return Mismatch
	}
	return ""
}

// dial resolves the host itself and connects only to allowed addresses. The
// socket's own check is on the address really dialled.
func (c *Checker) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip}
	} else if ips, err = c.resolver().LookupNetIP(ctx, "ip", host+"."); err != nil {
		return nil, err
	}
	d := &net.Dialer{Control: func(_, address string, _ syscall.RawConn) error {
		if ap, err := netip.ParseAddrPort(address); err != nil || !c.allowed(ap.Addr()) {
			return errRefused
		}
		return nil
	}}
	last := error(&net.DNSError{Err: "no addresses", Name: host, IsNotFound: true})
	refused := false
	for _, ip := range ips {
		if !c.allowed(ip) {
			refused = true
			continue
		}
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		if err == nil {
			return conn, nil
		}
		last = err
	}
	if refused {
		return nil, errRefused // say so: it explains the failure better than a timeout
	}
	return nil, last
}

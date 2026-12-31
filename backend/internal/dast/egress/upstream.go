package egress

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aupv9/warden/backend/internal/dast"
)

const (
	dialTimeout   = 10 * time.Second
	answerTimeout = 60 * time.Second // of one request, from the connection to the last byte
	headTimeout   = 30 * time.Second // to the end of the answer's headers
	idleLimit     = 30 * time.Second
	unsafeIdle    = 2 * time.Second
	maxAnswerHead = 128 << 10
)

// Failures to get an answer. They carry no text of the target's: these end up
// in the log.
var (
	errAddress = errors.New("the target's address is refused")
	errConnect = errors.New("can't connect to the target")
	errTLS     = errors.New("the target's TLS isn't acceptable")
	errAnswer  = errors.New("no usable answer")
)

type resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// upstream is the only code that connects to anything, and only to the origin.
type upstream struct {
	origin   dast.Origin
	resolver resolver
	// allowed judges an address right before the connect and again on the
	// socket, so what a name resolved to earlier doesn't matter.
	allowed  func(netip.Addr) bool
	insecure bool
	roots    *x509.CertPool // nil: the system's

	slots chan struct{} // requests at a time
	mu    sync.Mutex
	open  int // connections, idle ones too: never more than slots
	idle  []*upConn
	info  *dast.TLSInfo
	old   []string // versions, for info
	// oldChecked: old is the whole answer.
	oldChecked bool
	down       bool
}

// newResolver asks servers (ip:port), or those of /etc/resolv.conf. In Go,
// not libc: nothing to configure around it.
func newResolver(servers []string) *net.Resolver {
	r := &net.Resolver{PreferGo: true}
	if len(servers) > 0 {
		var mu sync.Mutex
		next := 0
		r.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			mu.Lock()
			s := servers[next%len(servers)]
			next++
			mu.Unlock()
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, s)
		}
	}
	return r
}

func (u *upstream) dial(ctx context.Context) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(u.origin.Host); err == nil {
		ips = []netip.Addr{ip}
	} else {
		name := u.origin.Host
		if strings.Contains(name, ".") {
			name += "." // the name itself, never with a search domain added
		}
		if ips, err = u.resolver.LookupNetIP(ctx, "ip", name); err != nil {
			return nil, errConnect
		}
	}
	d := &net.Dialer{Control: func(_, address string, _ syscall.RawConn) error {
		if ap, err := netip.ParseAddrPort(address); err != nil || !u.allowed(ap.Addr()) {
			return errAddress
		}
		return nil
	}}
	refused := false
	for _, ip := range ips {
		if !u.allowed(ip) {
			refused = true
			continue
		}
		conn, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(ip.Unmap(), uint16(u.origin.Port)).String())
		if err == nil {
			return conn, nil
		}
		refused = refused || errors.Is(err, errAddress)
	}
	if refused {
		return nil, errAddress
	}
	return nil, errConnect
}

// limited makes a hostile answer end: n is what may still be read.
type limited struct {
	r io.Reader
	n int64
}

func (l *limited) Read(b []byte) (int, error) {
	if l.n <= 0 {
		return 0, errAnswer
	}
	n, err := l.r.Read(b[:min(int64(len(b)), l.n)])
	l.n -= int64(n)
	return n, err
}

type upConn struct {
	net.Conn          // TLS or not
	raw      net.Conn // the socket
	lr       *limited
	br       *bufio.Reader
	pool     string
	since    time.Time
	quiet    chan error
	once     sync.Once
	u        *upstream
}

// Close cuts the socket. tls.Conn's own Close would first say goodbye, and wait
// for a target that doesn't read.
func (c *upConn) Close() error {
	err := c.raw.Close()
	c.once.Do(func() {
		c.u.mu.Lock()
		c.u.open--
		c.u.mu.Unlock()
	})
	return err
}

// park watches an idle connection: a byte that no request asked for, or its
// end, makes it useless.
func (c *upConn) park() {
	c.since = time.Now()
	c.lr.n = 1
	c.quiet = make(chan error, 1)
	go func() {
		_, err := c.br.Peek(1)
		c.quiet <- err
	}()
}

func (c *upConn) wake() bool {
	_ = c.SetReadDeadline(time.Unix(1, 0))
	err := <-c.quiet
	return errors.Is(err, os.ErrDeadlineExceeded) && time.Since(c.since) < idleLimit && c.SetReadDeadline(time.Time{}) == nil
}

// take returns an idle connection of the pool, or nil. Pools are per actor: a
// target that mixes up answers on one connection must not hand one actor's
// answer to another.
func (u *upstream) take(pool string, maxIdle time.Duration) *upConn {
	for {
		u.mu.Lock()
		i := slices.IndexFunc(u.idle, func(c *upConn) bool { return c.pool == pool })
		if i < 0 {
			u.mu.Unlock()
			return nil
		}
		c := u.idle[i]
		u.idle = slices.Delete(u.idle, i, i+1)
		u.mu.Unlock()
		if c.wake() && time.Since(c.since) < maxIdle {
			return c
		}
		_ = c.Close()
	}
}

func (u *upstream) put(c *upConn) {
	c.park()
	u.mu.Lock()
	if u.down {
		u.mu.Unlock()
		_ = c.Close()
		return
	}
	u.idle = append(u.idle, c)
	u.mu.Unlock()
}

// connect opens a connection, giving up an idle one if there are too many.
func (u *upstream) connect(ctx context.Context, pool string) (*upConn, error) {
	u.mu.Lock()
	var old *upConn
	if u.open >= cap(u.slots) && len(u.idle) > 0 {
		old = u.idle[0]
		u.idle = slices.Delete(u.idle, 0, 1)
	}
	u.open++
	u.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	raw, err := u.dial(ctx)
	conn := raw
	if err == nil && u.origin.Scheme == "https" {
		if conn, err = u.handshake(ctx, raw, u.tlsConfig()); err != nil {
			_ = raw.Close()
		}
	}
	if err != nil {
		u.mu.Lock()
		u.open--
		u.mu.Unlock()
		return nil, err
	}
	lr := &limited{r: conn}
	return &upConn{Conn: conn, raw: raw, lr: lr, br: bufio.NewReaderSize(lr, 16<<10), pool: pool, u: u}, nil
}

func (u *upstream) handshake(ctx context.Context, raw net.Conn, cfg *tls.Config) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	c := tls.Client(raw, cfg)
	if err := c.HandshakeContext(ctx); err != nil {
		return nil, errTLS
	}
	return c, nil
}

// tlsConfig checks the certificate itself, so that what is wrong with it is
// recorded even where the target's settings accept it.
func (u *upstream) tlsConfig() *tls.Config {
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // VerifyConnection does it
		NextProtos:         []string{"http/1.1"},
		VerifyConnection: func(cs tls.ConnectionState) error {
			info := u.describe(cs)
			u.mu.Lock()
			if u.info == nil {
				u.info = info
			}
			u.mu.Unlock()
			if info.VerifyError != "" && !u.insecure {
				return errTLS
			}
			return nil
		},
	}
	if _, err := netip.ParseAddr(u.origin.Host); err != nil {
		cfg.ServerName = u.origin.Host
	}
	if u.insecure {
		cfg.MinVersion, cfg.CipherSuites = tls.VersionTLS10, allCiphers()
	}
	return cfg
}

func allCiphers() (ids []uint16) {
	for _, s := range slices.Concat(tls.CipherSuites(), tls.InsecureCipherSuites()) {
		ids = append(ids, s.ID)
	}
	return ids
}

func (u *upstream) describe(cs tls.ConnectionState) *dast.TLSInfo {
	leaf := cs.PeerCertificates[0]
	i := &dast.TLSInfo{
		Version: tls.VersionName(cs.Version), Cipher: tls.CipherSuiteName(cs.CipherSuite),
		Subject: short(leaf.Subject.String()), Issuer: short(leaf.Issuer.String()), NotAfter: leaf.NotAfter.UTC(),
		KeyType: leaf.PublicKeyAlgorithm.String(), Signature: leaf.SignatureAlgorithm.String(),
	}
	switch k := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		i.KeyBits = k.N.BitLen()
	case *ecdsa.PublicKey:
		i.KeyBits = k.Curve.Params().BitSize
	case ed25519.PublicKey:
		i.KeyBits = 256
	}
	now := time.Now()
	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	switch {
	case now.After(leaf.NotAfter):
		i.VerifyError = "expired"
	case now.Before(leaf.NotBefore):
		i.VerifyError = "not_yet_valid"
	case leaf.VerifyHostname(u.origin.Host) != nil:
		i.VerifyError = "name_mismatch"
	default:
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: u.roots, Intermediates: inter}); err != nil {
			i.VerifyError = "untrusted"
		}
	}
	return i
}

// short makes text of a certificate fit to print.
func short(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	return strings.ToValidUTF8(s[:min(len(s), 512)], "")
}

const oldTries = 3

// oldVersions asks whether the target still speaks TLS 1.0 and 1.1. A probe
// without a clear answer is repeated; if it stays without one, so does the
// question (TLSInfo.OldChecked).
//
// Some servers refuse a version by hanging up, which a rate limit does too. It
// is taken for an answer when it happens every time while a handshake with a
// newer version, right after it, works every time.
func (u *upstream) oldVersions(ctx context.Context, retry time.Duration) {
	clear := true
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		var got probed
		dropped := 0
		for try := 0; try < oldTries && got != speaks && got != refuses; try++ {
			if try > 0 && sleep(ctx, retry) != nil || !enter(ctx, u.slots) {
				return
			}
			if got = u.probe(ctx, v, v); got == hangsUp && u.probe(ctx, tls.VersionTLS12, 0) == speaks {
				dropped++
			}
			<-u.slots
		}
		clear = clear && (got == speaks || got == refuses || dropped == oldTries)
		if got == speaks {
			u.mu.Lock()
			u.old = append(u.old, tls.VersionName(v))
			u.mu.Unlock()
		}
	}
	u.mu.Lock()
	u.oldChecked = clear
	u.mu.Unlock()
}

type probed int

const (
	silent  probed = iota // no connection, or no answer in time
	hangsUp               // the connection ended, or the answer isn't about the version
	refuses               // in TLS's own words
	speaks
)

// probe tries a handshake with the versions from low to high (0: the newest).
func (u *upstream) probe(ctx context.Context, low, high uint16) probed {
	cfg := &tls.Config{MinVersion: low, MaxVersion: high, CipherSuites: allCiphers(), InsecureSkipVerify: true} // sends nothing
	if _, err := netip.ParseAddr(u.origin.Host); err != nil {
		cfg.ServerName = u.origin.Host
	}
	raw, err := u.dial(ctx)
	if err != nil {
		return silent
	}
	defer raw.Close()
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	if err = tls.Client(raw, cfg).HandshakeContext(ctx); err == nil {
		return speaks
	}
	if ctx.Err() != nil {
		return silent
	}
	const handshakeFailure, protocolVersion = tls.AlertError(40), tls.AlertError(70)
	var alert *net.OpError // crypto/tls has no exported type for an alert it got
	if errors.As(err, &alert) && alert.Op == "remote error" &&
		(alert.Err.Error() == handshakeFailure.Error() || alert.Err.Error() == protocolVersion.Error()) {
		return refuses
	}
	return hangsUp // other alerts too: "internal error" may be an overloaded server's
}

func (u *upstream) tlsInfo() *dast.TLSInfo {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.info == nil {
		return nil
	}
	i := *u.info
	i.OldVersions, i.OldChecked = append([]string{}, u.old...), u.oldChecked
	return &i
}

// shut closes idle connections for good; those in use end with their context.
func (u *upstream) shut() {
	u.mu.Lock()
	idle := u.idle
	u.idle, u.down = nil, true
	u.mu.Unlock()
	for _, c := range idle {
		_ = c.Close()
	}
}

// answer is a response taken apart, decoded.
type answer struct {
	status   int
	header   http.Header
	body     []byte
	cut      bool // the body is only the beginning
	withheld bool // the body is in an encoding we can't read
}

// partial: what isn't in the body may still have been in the answer.
func (a *answer) partial() bool { return a.cut || a.withheld }

// send does one request: raw is its head, body its body. The slot is taken
// before; ctx ends everything, connections included.
func (u *upstream) send(ctx context.Context, pool, method string, raw, body []byte, grow func() bool) (*answer, error) {
	ctx, cancel := context.WithTimeout(ctx, answerTimeout)
	defer cancel()
	safe := slices.Contains(dast.SafeMethods, method)
	idle := idleLimit
	if !safe {
		idle = unsafeIdle // it can't be repeated if the target closes just now
	}
	for c := u.take(pool, idle); c != nil; c = u.take(pool, idle) {
		a, silent, err := u.exchange(ctx, c, method, raw, body, grow)
		if err != nil && silent && safe && ctx.Err() == nil {
			continue
		}
		return a, err
	}
	c, err := u.connect(ctx, pool)
	if err != nil {
		return nil, err
	}
	a, _, err := u.exchange(ctx, c, method, raw, body, grow)
	return a, err
}

// exchange returns silent when the connection ended without a byte of answer.
func (u *upstream) exchange(ctx context.Context, c *upConn, method string, raw, body []byte, grow func() bool) (_ *answer, silent bool, err error) {
	stop := context.AfterFunc(ctx, func() { _ = c.raw.Close() })
	keep := false
	defer func() {
		if stop() && keep {
			u.put(c)
		} else {
			_ = c.Close()
		}
	}()
	c.lr.n = maxAnswerHead
	_ = c.SetDeadline(time.Now().Add(headTimeout))
	// One write, so a small request is one packet: races are won by those.
	_, werr := c.Write(slices.Concat(raw, body))
	if werr != nil && len(body) == 0 {
		return nil, true, errAnswer
	}
	// An answer may come before the body was read whole (413).
	if _, err := c.br.Peek(1); err != nil {
		return nil, true, errAnswer
	}
	var resp *http.Response
	for range 5 {
		resp, err = http.ReadResponse(c.br, &http.Request{Method: method})
		if err != nil {
			return nil, false, errAnswer
		}
		if resp.StatusCode < 100 || resp.StatusCode >= 200 {
			break
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 599 {
		return nil, false, errAnswer // among them 101: we asked for no upgrade
	}
	_ = c.SetDeadline(time.Now().Add(headTimeout))
	c.lr.n = 4 * maxAnswer // chunks have an overhead
	a := &answer{status: resp.StatusCode, header: resp.Header}
	received, more, rerr := readCapped(resp.Body, maxAnswer, grow)
	keep = werr == nil && rerr == nil && !more && !resp.Close && resp.ProtoAtLeast(1, 1) && c.br.Buffered() == 0 && c.SetDeadline(time.Time{}) == nil
	if method == "HEAD" {
		return a, false, nil
	}
	var ok, cut bool
	a.body, cut, ok = decode(received, resp.Header.Values("Content-Encoding"), grow)
	a.cut, a.withheld = cut || more || rerr != nil, !ok
	return a, false, nil
}

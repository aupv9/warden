package egress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aupv9/warden/backend/internal/dast"
)

const (
	waitTimeout  = 90 * time.Second // between a client's requests
	readTimeout  = 15 * time.Second // of a request's head, and again of its body
	writeTimeout = 30 * time.Second
	maxConns     = 512
	maxConnsPeer = 256
	bigBodies    = 4
	maxSeen      = 128
	maxSeenForms = 8 // of one token
)

// hooks change what a test can't otherwise reach: loopback addresses, a fake
// DNS. They have no exported way in, neither from the policy nor from the
// command: Main passes none.
type hooks struct {
	allow    func(netip.Addr) bool
	resolver resolver
	roots    *x509.CertPool
	listen   func() (net.Listener, error)
	tune     func(*proxy)
}

type client struct {
	name  string
	token [32]byte
	actor *actor
	any   bool
}

// identity is who a request comes from and goes out as.
type identity struct {
	client string
	actor  *actor // nil: nobody
	any    bool
}

type proxy struct {
	policy  *dast.EgressPolicy
	ca      *authority
	up      *upstream
	lim     *limiter
	health  *health
	cov     *coverage
	actors  []*actor
	clients []client
	log     *log.Logger
	emit    func(dast.Event)
	listen  func() (net.Listener, error)
	// ctx carries all traffic: its end is the end of every connection.
	ctx  context.Context
	stop context.CancelFunc
	// big bounds the bodies over smallBody in memory. The proxy's own requests
	// have places apart: a client's may hold one while it waits for those.
	big, bigOwn chan struct{}
	// turn is held by whoever sends next, until the limits let it: requests
	// keep their order, and probe holds everyone back.
	turn chan struct{}

	checkEvery, keepTick, retryDelay, pingTimeout time.Duration
	probeWaits                                    []time.Duration

	// nobody is what the auth check says without signing in, which must be
	// signedOut; set before start.
	nobody verdict

	scrub atomic.Pointer[scrubbers]

	mu    sync.Mutex
	fixed []string // the configured secrets
	// held are the secrets of each actor's sessions in use. They are apart from
	// seen, which any page full of tokens fills up.
	held     map[*actor][]string
	seen     []string // tokens that came by in answers, the latest last
	requests int64
	blocked  map[string]int64
	reason   string        // why it halted
	halted   chan struct{} // closed when it halts by itself
	ending   bool          // no new requests of clients
	active   int
	conns    map[net.Conn]string
	peers    map[string]int
	ln       net.Listener
	down     bool
}

type scrubbers struct{ text, names *scrubber }

func newProxy(policy *dast.EgressPolicy, logger *log.Logger, emit func(dast.Event), h hooks) (*proxy, error) {
	if err := checkPolicy(policy, time.Now()); err != nil {
		return nil, err
	}
	ca, err := newAuthority(policy.Origin, policy.Deadline)
	if err != nil {
		return nil, errors.New("can't make a CA")
	}
	p := &proxy{
		policy: policy, ca: ca, log: logger, emit: emit,
		lim: newLimiter(policy.MaxRPS), health: newHealth(), cov: newCoverage(),
		big: make(chan struct{}, bigBodies), bigOwn: make(chan struct{}, 2), turn: make(chan struct{}, 1), blocked: map[string]int64{}, halted: make(chan struct{}),
		conns: map[net.Conn]string{}, peers: map[string]int{}, held: map[*actor][]string{}, nobody: signedOut,
		checkEvery: checkEvery, keepTick: 5 * time.Second, retryDelay: 2 * time.Second, pingTimeout: dast.PingTimeout,
		probeWaits: []time.Duration{0, 5 * time.Second, 10 * time.Second},
		listen:     func() (net.Listener, error) { return net.Listen("tcp", ":"+strconv.Itoa(dast.EgressPort)) },
	}
	p.ctx, p.stop = context.WithDeadline(context.Background(), policy.Deadline)
	own := ownAddresses()
	p.up = &upstream{
		origin: policy.Origin, insecure: policy.InsecureTLS, slots: make(chan struct{}, policy.MaxConnections), resolver: newResolver(policy.Resolvers),
		allowed: func(ip netip.Addr) bool { return policy.Address.Allows(ip) && !own[ip.Unmap()] },
	}
	if h.allow != nil {
		p.up.allowed = h.allow
	}
	if h.resolver != nil {
		p.up.resolver = h.resolver
	}
	if h.listen != nil {
		p.listen = h.listen
	}
	p.up.roots = h.roots
	byName := map[string]*actor{}
	for _, c := range policy.Actors {
		a := newActor(p, c)
		p.actors = append(p.actors, a)
		byName[c.Name] = a
		p.fixed = append(p.fixed, a.configured()...)
	}
	for _, c := range policy.Clients {
		a := byName[c.Actor]
		if a != nil && !c.AnyActor {
			a.lead = true
		}
		p.clients = append(p.clients, client{name: c.Name, token: sha256.Sum256([]byte(c.Token)), actor: a, any: c.AnyActor})
	}
	p.rebuild()
	if h.tune != nil {
		h.tune(p)
	}
	return p, nil
}

// ownAddresses: a target that resolves to this container would make the proxy
// talk to itself.
func ownAddresses() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	as, _ := net.InterfaceAddrs()
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out[p.Addr().Unmap()] = true
		}
	}
	return out
}

// learn replaces what is held for a and adds to the tokens seen, of which the
// oldest are forgotten.
func (p *proxy) learn(a *actor, held, seen []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	changed := !slices.Equal(p.held[a], held)
	p.held[a] = held
	for _, v := range seen {
		forms := secretForms(v)
		for _, f := range forms[:min(len(forms), maxSeenForms)] {
			if len(f) < shortSecret || slices.Contains(p.fixed, f) {
				continue
			}
			i := slices.Index(p.seen, f)
			if i >= 0 {
				p.seen = slices.Delete(p.seen, i, i+1)
			}
			p.seen = append(p.seen, f)
			changed = changed || i < 0
		}
	}
	if changed {
		p.seen = p.seen[max(0, len(p.seen)-maxSeen):]
		p.rebuild()
	}
}

// rebuild needs p.mu, or nobody else around.
func (p *proxy) rebuild() {
	own := slices.Clone(p.fixed)
	for _, vs := range p.held {
		for _, v := range vs {
			for _, f := range secretForms(v) {
				if len(f) >= shortSecret {
					own = append(own, f)
				}
			}
		}
	}
	s := newScrubber(own, p.seen)
	p.scrub.Store(&scrubbers{s, s.folded()})
}

func (p *proxy) block(reason string) {
	p.mu.Lock()
	p.blocked[reason]++
	p.mu.Unlock()
}

// halt ends the traffic, for the first reason given.
func (p *proxy) halt(reason string) {
	p.mu.Lock()
	first := p.reason == "" && !p.down
	if first {
		p.reason = reason
	}
	p.mu.Unlock()
	if first {
		p.cut()
		close(p.halted)
	}
}

// cut closes every connection to the target. What is on its way there is lost.
func (p *proxy) cut() {
	p.stop()
	p.up.shut()
}

// close ends everything, clients included.
func (p *proxy) close() {
	p.mu.Lock()
	p.down = true
	ln := p.ln
	conns := make([]net.Conn, 0, len(p.conns))
	for c := range p.conns {
		conns = append(conns, c)
	}
	p.mu.Unlock()
	p.cut()
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
}

// drain refuses new requests and waits a moment for those under way, then asks
// a last time whether the actors were signed in all along.
func (p *proxy) drain(d time.Duration) {
	p.mu.Lock()
	p.ending = true
	p.mu.Unlock()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		p.mu.Lock()
		n := p.active
		p.mu.Unlock()
		if n == 0 {
			break
		}
		_ = sleep(p.ctx, 20*time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(p.ctx, d)
	defer cancel()
	var wg sync.WaitGroup
	for _, a := range p.actors {
		a.mu.Lock()
		gen, due := a.gen, len(a.pending.m) > 0
		a.mu.Unlock()
		if due {
			wg.Go(func() { a.recheck(ctx, gen, time.Now()) })
		}
	}
	wg.Wait()
}

func (p *proxy) report() *dast.EgressReport {
	r := &dast.EgressReport{Blocked: map[string]int64{}, Auth: map[string]dast.AuthState{}, TLS: p.up.tlsInfo()}
	r.Endpoints, r.Dropped = p.cov.report()
	for i := range r.Endpoints { // again: a secret may have become known later
		r.Endpoints[i].Params = p.shown(r.Endpoints[i].Params)
	}
	for _, a := range p.actors {
		r.Auth[a.cfg.Name] = a.status()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	r.Requests, r.Halted = p.requests, p.reason
	for k, n := range p.blocked {
		r.Blocked[k] = n
	}
	return r
}

// run finds the target, opens for clients and signs the actors in.
func (p *proxy) run() {
	if code := p.reach(); code != "" {
		if p.ctx.Err() == nil {
			p.log.Printf("target: %s", code)
			p.halt(code)
		}
		return
	}
	ln, err := p.listen()
	if err != nil {
		p.log.Print("can't listen")
		p.halt(dast.ErrEgress)
		return
	}
	p.mu.Lock()
	p.ln = ln
	down := p.down
	p.mu.Unlock()
	if down {
		_ = ln.Close()
		return
	}
	go p.accept(ln)
	if p.policy.Origin.Scheme == "https" {
		// Under way like a request, from before the worker may say stop: a
		// session without clients ends at once, and drain has to wait for this.
		p.mu.Lock()
		p.active++
		p.mu.Unlock()
		go func() {
			p.up.oldVersions(p.ctx, p.retryDelay)
			p.mu.Lock()
			p.active--
			p.mu.Unlock()
		}()
	}
	p.emit(dast.Event{Type: dast.EventReady, CAPEM: string(p.ca.pem)})
	if len(p.actors) == 0 {
		return
	}
	// A check that anyone passes would call every lost session a good one, so
	// the question needs an answer.
	if p.policy.AuthCheck != nil {
		s := &session{jar: newJar(p.policy.Origin.Host)}
		nobody := &actor{p: p, next: s}
		p.nobody = unknown
		for try := 0; try < signInTries && p.nobody == unknown; try++ {
			if try > 0 {
				_ = sleep(p.ctx, time.Duration(try)*p.retryDelay)
			}
			p.nobody = nobody.check(p.ctx, s)
		}
	}
	for _, a := range p.actors {
		go func() {
			defer p.recovered()
			a.start(p.ctx)
			a.keep(p.ctx)
		}()
	}
}

// reach connects once, and returns an error code if that can't be done.
func (p *proxy) reach() string {
	code := ""
	for try := range 3 {
		if try > 0 {
			_ = sleep(p.ctx, p.retryDelay)
		}
		c, err := p.up.connect(p.ctx, "")
		switch {
		case err == nil:
			p.up.put(c)
			return ""
		case errors.Is(err, errAddress):
			return dast.ErrTargetBlocked
		case errors.Is(err, errTLS):
			code = dast.ErrTargetTLS
			if i := p.up.tlsInfo(); i != nil && i.VerifyError != "" {
				return code
			}
		default:
			code = dast.ErrUnreachable
		}
	}
	return code
}

// recovered keeps one bad message from ending the scan. The panic's value may
// quote the message, so only the place is logged.
func (p *proxy) recovered() {
	if recover() != nil {
		p.log.Printf("panic at\n%s", debug.Stack())
	}
}

func (p *proxy) accept(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if p.isDown() {
				return
			}
			time.Sleep(50 * time.Millisecond) // out of descriptors, most likely
			continue
		}
		peer, _, _ := net.SplitHostPort(c.RemoteAddr().String())
		p.mu.Lock()
		full := p.down || len(p.conns) >= maxConns || p.peers[peer] >= maxConnsPeer
		if !full {
			p.conns[c] = peer
			p.peers[peer]++
		}
		p.mu.Unlock()
		if full {
			_ = c.Close()
			continue
		}
		go func() {
			defer func() {
				p.recovered()
				_ = c.Close()
				p.mu.Lock()
				delete(p.conns, c)
				if p.peers[peer]--; p.peers[peer] == 0 {
					delete(p.peers, peer)
				}
				p.mu.Unlock()
			}()
			p.serve(c, bufio.NewReaderSize(c, 16<<10), nil)
		}()
	}
}

func (p *proxy) isDown() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.down
}

// memory is one request's place among places, taken once it needs it. The wait
// is bounded: who reads an answer holds a slot to the target, which the holder
// of a place may be waiting for. Without a place an answer is cut short.
type memory struct {
	places chan struct{}
	ctx    context.Context
	held   bool
}

const placeWait = 10 * time.Second

func (m *memory) grow() bool {
	if !m.held {
		ctx, cancel := context.WithTimeout(m.ctx, placeWait)
		defer cancel()
		m.held = enter(ctx, m.places)
	}
	return m.held
}

func (m *memory) release() {
	if m.held {
		m.held = false
		<-m.places
	}
}

// identify returns nil for a client it doesn't know.
func (p *proxy) identify(auth string) *identity {
	kind, cred, _ := strings.Cut(auth, " ")
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cred))
	if !strings.EqualFold(kind, "Basic") || err != nil {
		return nil
	}
	user, token, _ := strings.Cut(string(b), ":")
	name, as, named := strings.Cut(user, "+")
	sum := sha256.Sum256([]byte(token))
	var found *client
	for i := range p.clients {
		c := &p.clients[i]
		if subtle.ConstantTimeCompare(c.token[:], sum[:])&subtle.ConstantTimeCompare([]byte(c.name), []byte(name)) == 1 {
			found = c
		}
	}
	switch {
	case found == nil:
		return nil
	case !named:
		return &identity{found.name, found.actor, found.any}
	case !found.any:
		return nil
	case as == dast.Anonymous:
		return &identity{found.name, nil, true}
	}
	for _, a := range p.actors {
		if a.cfg.Name == as {
			return &identity{found.name, a, true}
		}
	}
	return nil
}

// serve handles a client's requests one after the other. who is set in a
// tunnel, whose CONNECT request said it.
func (p *proxy) serve(c net.Conn, br *bufio.Reader, who *identity) {
	tunnel := who != nil
	for {
		_ = c.SetReadDeadline(time.Now().Add(waitTimeout))
		if _, err := br.Peek(1); err != nil {
			return
		}
		_ = c.SetReadDeadline(time.Now().Add(readTimeout))
		head, err := readHead(br)
		if err != nil {
			if errors.Is(err, errRequest) || errors.Is(err, errTooBig) {
				p.malformed(head, who)
				_ = p.refuse(c, "", http.StatusBadRequest, dast.BlockRequest, true)
			}
			return
		}
		r, connect, err := parseHead(head, tunnel)
		if err != nil {
			p.malformed(head, who)
			_ = p.refuse(c, "", http.StatusBadRequest, dast.BlockRequest, true)
			return
		}
		hasBody := r.chunked || r.length > 0
		// refuse answers before the body is read. The connection goes on if
		// the body is short, since closing it could lose the answer.
		refuse := func(status int, why string) bool {
			end := r.close || r.expect || r.chunked || r.length > smallBody
			if !end && r.length > 0 {
				if _, err := io.CopyN(io.Discard, br, r.length); err != nil {
					return false
				}
			}
			return p.refuse(c, r.method, status, why, end) == nil && !end
		}
		if !tunnel {
			who = nil
			if len(r.auth) > 0 {
				who = p.identify(r.auth[0])
			}
			if who == nil {
				if len(r.auth) > 0 { // without one it only asks for the challenge
					p.block(dast.BlockClient)
				}
				if !refuse(http.StatusProxyAuthRequired, dast.BlockClient) {
					return
				}
				continue
			}
		}
		o := p.policy.Origin
		if connect {
			if o.Scheme != "https" || r.authority != o.HostPort() || r.host != "" && !sameOrigin(r.host, o) {
				p.block(dast.BlockOrigin)
				_ = p.refuse(c, "", http.StatusForbidden, dast.BlockOrigin, true)
				return
			}
			if hasBody {
				p.block(dast.BlockRequest)
				_ = p.refuse(c, "", http.StatusBadRequest, dast.BlockRequest, true)
				return
			}
			p.tunnel(c, br, who)
			return
		}
		if !tunnel && (r.scheme != o.Scheme || !sameOrigin(r.authority, o)) || r.host != "" && !sameOrigin(r.host, o) {
			p.block(dast.BlockOrigin)
			if !refuse(http.StatusForbidden, dast.BlockOrigin) {
				return
			}
			continue
		}
		if !p.handle(c, br, who, r) || r.close {
			return
		}
	}
}

// malformed counts a request that can't be read, and makes a guess at the
// endpoint it was for: an attack may have been in it.
func (p *proxy) malformed(head []byte, who *identity) {
	p.block(dast.BlockRequest)
	line, fields, _ := strings.Cut(string(head), "\n")
	method, target, _ := strings.Cut(line, " ")
	target, _, _ = strings.Cut(target, "?")
	target, _, _ = strings.Cut(strings.TrimSpace(target), " ")
	if _, rest, ok := strings.Cut(target, "://"); ok {
		_, path, _ := strings.Cut(rest, "/")
		target = "/" + path
	}
	for _, l := range strings.Split(fields, "\n") {
		if name, value, _ := strings.Cut(l, ":"); who == nil && strings.EqualFold(name, "Proxy-Authorization") {
			who = p.identify(strings.TrimSpace(value))
		}
	}
	if who != nil {
		p.cov.lose(p.endpoint(who, method, target), loss{all: true})
		return
	}
	// Whoever it was: the credentials may stand after what can't be read.
	for _, c := range p.clients {
		p.cov.lose(p.endpoint(&identity{client: c.name}, method, target), loss{all: true})
	}
}

func (p *proxy) endpoint(who *identity, method, path string) endpointKey {
	return endpointKey{who.client, method, dast.Template(path, p.policy.Templates)}
}

// buffered reads what br already took from the connection first.
type buffered struct {
	net.Conn
	br *bufio.Reader
}

func (b buffered) Read(p []byte) (int, error) { return b.br.Read(p) }

func (p *proxy) tunnel(c net.Conn, br *bufio.Reader, who *identity) {
	_ = c.SetDeadline(time.Now().Add(readTimeout))
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] != 0x16 { // not a TLS handshake
		p.block(dast.BlockRequest)
		return
	}
	t := tls.Server(buffered{c, br}, p.ca.serve(p.policy.Origin.Host))
	if err := t.Handshake(); err != nil {
		switch {
		case errors.Is(err, errSNI):
			p.block(dast.BlockOrigin)
		case errors.Is(err, errALPN):
			p.block(dast.BlockRequest)
		}
		return
	}
	_ = c.SetDeadline(time.Time{})
	p.serve(t, bufio.NewReaderSize(t, 16<<10), who)
	_ = t.SetWriteDeadline(time.Now().Add(time.Second))
	_ = t.Close()
}

// handle reads the rest of a request, forwards it and answers. It returns
// false when the connection can't be used any more.
func (p *proxy) handle(c net.Conn, br *bufio.Reader, who *identity, r *request) bool {
	if r.expect && (r.chunked || r.length > 0) {
		_ = c.SetWriteDeadline(time.Now().Add(writeTimeout))
		if _, err := io.WriteString(c, "HTTP/1.1 100 Continue\r\n\r\n"); err != nil {
			return false
		}
	}
	mem := &memory{places: p.big, ctx: p.ctx}
	defer mem.release()
	_ = c.SetReadDeadline(time.Now().Add(readTimeout))
	if err := r.readBody(br, mem.grow); err != nil {
		if errors.Is(err, errRequest) || errors.Is(err, errTooBig) {
			p.block(dast.BlockRequest)
			p.cov.lose(p.endpoint(who, r.method, r.path), loss{all: true})
			_ = p.refuse(c, r.method, http.StatusBadRequest, dast.BlockRequest, true)
		}
		return false
	}
	p.mu.Lock()
	over := p.ending || p.reason != "" || p.down
	if !over {
		p.active++
	}
	p.mu.Unlock()
	if over {
		p.block(dast.BlockBudget)
		return p.refuse(c, r.method, http.StatusServiceUnavailable, dast.ProxyErrorHalted, r.close) == nil
	}
	a, status, why := p.forward(who, r, mem)
	p.mu.Lock()
	p.active--
	p.mu.Unlock()
	if a == nil {
		return p.refuse(c, r.method, status, why, r.close) == nil
	}
	return p.reply(c, r, a) == nil
}

// forward decides about a request and sends it. Without an answer it returns
// the status and the ProxyErrorHeader of a refusal.
func (p *proxy) forward(who *identity, r *request, mem *memory) (*answer, int, string) {
	ep := p.endpoint(who, r.method, r.path)
	why, lost := r.refused(p.policy.Scope)
	p.cov.lose(ep, lost)
	switch why {
	case "":
	case dast.BlockRequest:
		p.block(why)
		return nil, http.StatusBadRequest, why
	default:
		p.block(why)
		return nil, http.StatusForbidden, why
	}
	key := p.health.key(ep.method, ep.path)
	a := who.actor
	pool := ""
	if a != nil {
		pool = a.cfg.Name
	}
	for again := false; ; again = true {
		fields, gen := r.fields, 0
		if a != nil {
			var ok bool
			if fields, gen, ok = a.apply(p.ctx, r); !ok {
				if p.ctx.Err() != nil {
					return nil, http.StatusServiceUnavailable, dast.ProxyErrorHalted
				}
				return nil, http.StatusServiceUnavailable, dast.ProxyErrorAuth
			}
		}
		ans, err := p.do(p.ctx, pool, r, fields, who.any, mem.grow)
		if p.ctx.Err() != nil {
			return nil, http.StatusServiceUnavailable, dast.ProxyErrorHalted
		}
		if err != nil {
			p.cov.add(ep, 0, false, nil)
			if p.health.result(key, 0, !errors.Is(err, errAnswer), nil) {
				p.probe()
			}
			if errors.Is(err, errAddress) {
				p.block(dast.BlockAddress)
				return nil, http.StatusForbidden, dast.BlockAddress
			}
			return nil, http.StatusBadGateway, dast.ProxyErrorTarget
		}
		if a != nil {
			came := time.Now()
			cleared, changed := a.absorb(ans, r.path, gen)
			out := a.looksSignedOut(ans, who.any)
			// Without a check a scanner would compare the answers of two
			// sessions, one of them nobody's, and find an injection.
			own, full := a.ownDoing(ep)
			strict := who.any || cleared || out && !own && !full
			if cleared || changed || out {
				if !strict {
					came = came.Add(-checkAge)
				}
				// No place is held while waiting for the check: few pages that
				// get here are this long. But some applications give the
				// session a new value with every answer, and those must
				// be seen whole. The check has places of its own.
				if (cleared || out) && len(r.body) <= smallBody && mem.held {
					if len(ans.body) > smallBody {
						ans.body, ans.cut = bytes.Clone(ans.body[:smallBody]), true
					}
					mem.release()
				}
				ok, fresh := a.recheck(p.ctx, gen, came)
				if !ok {
					return nil, http.StatusServiceUnavailable, dast.ProxyErrorAuth
				}
				if out && strict {
					a.itsOwn(ep, gen, came)
				}
				// The target refused this one because the session was over, so
				// it had no effect; a page that clears the session itself did.
				// A page that always answers so gave its answer: sent again,
				// a sign-in form's token no longer fits the new session.
				if fresh && !again && out && !cleared && !own {
					continue
				}
			}
		}
		p.sanitize(ans)
		// Who saw half of a page can't say that nothing is wrong with it.
		isNormal := normal(ans.status) && !ans.partial()
		var names []string
		if isNormal {
			names = p.shown(r.names)
		}
		if isNormal && a != nil {
			isNormal = a.normal(ep, gen, names)
		}
		p.cov.add(ep, ans.status, isNormal, names)
		var good *probe
		if r.method == "GET" && ans.status < 400 {
			good = &probe{r.path + r.query, a}
		}
		if p.health.result(key, ans.status, false, good) {
			p.probe()
		}
		return ans, 0, ""
	}
}

// do sends one request when limits allow, whoever it is from.
func (p *proxy) do(ctx context.Context, pool string, r *request, fields []field, burst bool, grow func() bool) (*answer, error) {
	if !enter(ctx, p.turn) {
		return nil, ctx.Err()
	}
	if !enter(ctx, p.up.slots) {
		<-p.turn
		return nil, ctx.Err()
	}
	defer func() { <-p.up.slots }()
	err := p.lim.wait(ctx, burst)
	<-p.turn
	if err != nil {
		return nil, err
	}
	return p.spend(ctx, pool, r, fields, grow)
}

func enter(ctx context.Context, c chan struct{}) bool {
	select {
	case c <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (p *proxy) spend(ctx context.Context, pool string, r *request, fields []field, grow func() bool) (*answer, error) {
	p.mu.Lock()
	// The last look at the sessions, once clients are done, is always possible.
	over := p.requests >= int64(p.policy.MaxRequests) && !p.ending
	if !over {
		p.requests++
	}
	p.mu.Unlock()
	if over {
		p.block(dast.BlockBudget)
		p.halt(dast.CutRequests)
		return nil, context.Canceled
	}
	a, err := p.up.send(ctx, pool, r.method, r.head(p.policy.Origin, p.policy.ScanID, fields), r.body, grow)
	switch {
	case err != nil:
	case a.status == http.StatusTooManyRequests, a.status == http.StatusServiceUnavailable && p.health.hasWorked(p.health.key(r.method, dast.Template(r.path, p.policy.Templates))):
		p.lim.slower(a.header.Get("Retry-After"))
	case a.status < 500:
		p.lim.fine()
	}
	return a, err
}

// probe finds out whether the target is broken (see health). Nobody else sends
// meanwhile: a target in trouble gets a rest.
func (p *proxy) probe() {
	try := func() error { // without a request that worked, a connection must do
		c, err := p.up.connect(p.ctx, "")
		if err == nil {
			err = c.Close()
		}
		return err
	}
	if good := p.health.probe(); good != nil {
		r := &request{method: "GET", length: -1}
		r.path, r.query, _ = strings.Cut(good.target, "?")
		if r.query != "" {
			r.query = "?" + r.query
		}
		pool := ""
		if good.actor != nil {
			pool = good.actor.cfg.Name
			// Before the turn: this may wait for a sign-in, which needs it.
			r.fields, _, _ = good.actor.apply(p.ctx, r)
		}
		mem := &memory{places: p.bigOwn, ctx: p.ctx}
		defer mem.release()
		try = func() error {
			a, err := p.spend(p.ctx, pool, r, r.fields, mem.grow)
			if err == nil && a.status >= 500 {
				err = errAnswer
			}
			return err
		}
	}
	if !enter(p.ctx, p.turn) {
		return
	}
	defer func() { <-p.turn }()
	for _, d := range p.probeWaits {
		if sleep(p.ctx, d) != nil || !enter(p.ctx, p.up.slots) {
			return
		}
		err := try()
		<-p.up.slots
		if err == nil {
			p.health.falseAlarm()
			return
		}
	}
	if p.ctx.Err() == nil {
		p.log.Print("the target keeps failing")
		p.halt(dast.CutTargetErrors)
	}
}

// sanitize takes out what a scanner must not see. An answer made to be
// expensive to search is withheld.
func (p *proxy) sanitize(a *answer) {
	s := p.scrub.Load()
	if a.withheld {
		a.body = nil
	}
	w := &work{ctx: p.ctx, left: 1<<20 + perByte*len(a.body)}
	var ok bool
	if a.header, ok = s.text.cleanHeader(a.header, s.names, w); ok {
		a.body, ok = s.text.clean(a.body, w)
	}
	if !ok {
		a.header, a.body, a.withheld = http.Header{}, nil, true
		return
	}
	if a.cut { // the end may hold the beginning of a secret
		a.body = a.body[:max(0, len(a.body)-s.text.longest)]
	}
}

// shown are the names without a secret in them.
func (p *proxy) shown(names []string) []string {
	s := p.scrub.Load()
	out := make([]string, 0, len(names))
	for _, n := range names {
		if c, ok := s.text.cleanString(n, &work{left: 1 << 20}); ok && c == n {
			out = append(out, n)
		}
	}
	return out
}

func (p *proxy) reply(c net.Conn, r *request, a *answer) error {
	var b bytes.Buffer
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", a.status, statusText(a.status))
	names := make([]string, 0, len(a.header))
	for n := range a.header {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		for _, v := range a.header[n] {
			b.WriteString(n + ": " + v + "\r\n")
		}
	}
	body := a.body
	if r.method == "HEAD" || a.status == http.StatusNoContent || a.status == http.StatusNotModified {
		body = nil
	} else {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
	}
	if r.close {
		b.WriteString("Connection: close\r\n")
	}
	b.WriteString("\r\n")
	return write(c, b.Bytes(), body)
}

func write(c net.Conn, parts ...[]byte) error {
	_ = c.SetWriteDeadline(time.Now().Add(writeTimeout))
	for _, b := range parts {
		if _, err := c.Write(b); err != nil {
			return err
		}
	}
	return nil
}

func statusText(n int) string {
	if t := http.StatusText(n); t != "" {
		return t
	}
	return "Status"
}

// refuse answers in the proxy's own name.
func (p *proxy) refuse(c net.Conn, method string, status int, why string, end bool) error {
	body := "warden-egress: " + why + "\n"
	h := fmt.Sprintf("HTTP/1.1 %d %s\r\n%s: %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n", status, statusText(status), dast.ProxyErrorHeader, why, len(body))
	if status == http.StatusProxyAuthRequired {
		h += "Proxy-Authenticate: Basic realm=\"warden\"\r\n"
	}
	if end {
		h += "Connection: close\r\n"
	}
	if method == "HEAD" {
		body = ""
	}
	return write(c, []byte(h+"\r\n"+body))
}

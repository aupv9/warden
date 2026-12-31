package egress

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/html"

	"github.com/aupv9/warden/backend/internal/dast"
)

const (
	checkEvery = time.Minute
	// checkAge: an answer that looks signed out is believed to be the page's
	// own doing when a check succeeded this shortly before and the page gave
	// such an answer to a session that held. Many pages always answer 401.
	checkAge = 5 * time.Second
	// maxOwn bounds the pages known to do so, and with them the checks: all
	// other pages are believed like those then.
	maxOwn = 300
	// Signing in again: some at once, then one per reloginEvery. A page that
	// signs out under another name is visited once or more by each of a
	// scanner's rules. These sign-ins all worked, so they lock no account:
	// the first that is refused ends it.
	maxRelogins  = 30
	reloginEvery = 30 * time.Second
	signInTries  = 3
	maxRedirects = 3
	maxTokenLen  = 8 << 10
	maxSignIn    = 64 << 10 // bytes of tokens in the answers to one sign-in
	userAgent    = "Warden-DAST"
)

// actor is one identity. The proxy signs it in and out of the scanners' sight:
// they name an actor, or are given one, and never learn more.
type actor struct {
	p    *proxy
	cfg  dast.EgressActor
	lead bool // a client is bound to it: the scan is pointless without

	signing sync.Mutex // one check or sign-in at a time

	mu      sync.Mutex // guards the rest
	state   dast.AuthState
	told    bool // state went out as an event
	sess    *session
	prev    *session      // before sess: its last answers may still come
	next    *session      // being signed in, or the last that failed to
	gen     int           // counts sessions
	busy    chan struct{} // closed when the sign-in under way ends; nil without one
	checked time.Time     // when the last check that succeeded began
	used    bool          // since then
	// own are the pages that answer as if signed out though the session holds.
	own map[endpointKey]bool
	// pending are endpoints that answered normally since then. Were they
	// still signed in? The next check tells; until it does, they prove nothing.
	pending  *pending
	relogins int
	refilled time.Time
	totpUsed int64 // the last step a code was used of: servers take each once
}

// session is what signing in gave.
type session struct {
	jar   *jar
	auth  *field    // a header to add
	renew time.Time // zero: never
	// tokens are secrets signing in gave, besides the jar's.
	tokens []string
}

// keep takes in the tokens of an answer to the sign-in and returns those that
// are too many: the others are held back from scanners as long as the session
// is in use.
func (s *session) keep(tokens []string) (over []string) {
	size := 0
	for _, t := range s.tokens {
		size += len(t)
	}
	for _, t := range tokens {
		if size += len(t); size > maxSignIn {
			over = append(over, t)
		} else {
			s.tokens = append(s.tokens, t)
		}
	}
	return over
}

func (s *session) secrets() []string {
	if s == nil {
		return nil
	}
	return slices.Concat(s.tokens, s.jar.secrets(), s.jar.old)
}

// learn tells the proxy what to take out of answers: the secrets of the
// sessions in use, and seen, tokens that merely came by. Needs a.mu, so that
// two calls can't overtake each other.
func (a *actor) learn(seen []string) {
	a.p.learn(a, slices.Concat(a.next.secrets(), a.sess.secrets(), a.prev.secrets()), seen)
}

// begin: s is about to be signed in. What it gets is secret from then on.
func (a *actor) begin(s *session) {
	a.mu.Lock()
	defer a.mu.Unlock()
	over := a.next.secrets()
	a.next = s
	a.learn(over)
}

// install makes s the session in use. Needs a.mu.
func (a *actor) install(s *session) {
	over := a.prev.secrets()
	a.prev, a.sess, a.next = a.sess, s, nil
	a.gen++
	a.learn(over)
}

// Why signing in failed (Event.Reason).
var (
	errRejected  = errors.New("rejected")
	errNoToken   = errors.New("no_token")
	errNoCSRF    = errors.New("no_csrf")
	errCheck     = errors.New("check_failed")
	errCheckOpen = errors.New("check_passes_signed_out")
	errNoAnswer  = errors.New("unreachable")
)

func newActor(p *proxy, cfg dast.EgressActor) *actor {
	return &actor{p: p, cfg: cfg, state: "", pending: newPending(), own: map[endpointKey]bool{}, relogins: maxRelogins, refilled: time.Now()}
}

// configured are the secrets of the credential itself.
func (a *actor) configured() (out []string) {
	s := a.cfg.Secret
	for _, v := range []string{s.Value, s.Password, s.ClientSecret, s.TOTPSecret} {
		if v != "" {
			out = append(out, secretForms(v)...)
		}
	}
	if a.cfg.Kind == dast.CredBasic {
		out = append(out, basic(s.Username, s.Password))
	}
	if a.cfg.Kind == dast.CredOAuth2 {
		out = append(out, basic(url.QueryEscape(s.ClientID), url.QueryEscape(s.ClientSecret)))
	}
	return out
}

func basic(user, password string) string {
	return base64.StdEncoding.EncodeToString([]byte(user + ":" + password))
}

// fields are a client's header fields with the session's in place of its own.
func (s *session) fields(client []field, path string) []field {
	out := make([]field, 0, len(client)+2)
	var cookies []string
	for _, f := range client {
		switch {
		case norm(f.name) == "cookie":
			cookies = append(cookies, f.value)
		case s.auth != nil && norm(f.name) == norm(s.auth.name):
		default:
			out = append(out, f)
		}
	}
	if s.auth != nil {
		out = append(out, *s.auth)
	}
	if c := s.jar.header(cookies, path, time.Now()); c != "" {
		out = append(out, field{"Cookie", c})
	}
	return out
}

// apply returns the fields to send as this actor and which session they are
// of; ok is false when it isn't signed in. It waits for a sign-in under way.
func (a *actor) apply(ctx context.Context, r *request) (fs []field, gen int, ok bool) {
	for {
		a.mu.Lock()
		if a.busy == nil {
			break
		}
		busy := a.busy
		a.mu.Unlock()
		select {
		case <-busy:
		case <-ctx.Done():
			return nil, 0, false
		}
	}
	defer a.mu.Unlock()
	if a.state != dast.AuthOK {
		return nil, 0, false
	}
	a.used = true
	return a.sess.fields(r.fields, r.path), a.gen, true
}

// absorb takes the cookies of an answer into the session and leaves in the
// header those the scanner may see. cleared: a session cookie was deleted;
// changed: one got another value.
func (a *actor) absorb(ans *answer, path string, gen int) (cleared, changed bool) {
	seen := tokensIn(ans.body)
	a.mu.Lock()
	defer a.mu.Unlock()
	if gen != a.gen {
		ans.header.Del("Set-Cookie") // of a session that is over
	} else {
		had := len(a.sess.jar.secrets())
		changed = a.sess.absorb(ans, path, false)
		cleared = len(a.sess.jar.secrets()) < had
	}
	a.learn(seen)
	return cleared, changed
}

func (s *session) absorb(ans *answer, path string, signingIn bool) (changed bool) {
	var visible []string
	for _, line := range ans.header["Set-Cookie"] {
		hidden, ch := s.jar.set(line, path, signingIn, time.Now())
		changed = changed || ch
		if !hidden {
			visible = append(visible, line)
		}
	}
	ans.header["Set-Cookie"] = visible
	return changed
}

var tokenField = regexp.MustCompile(`(?i)"(?:(?:access|refresh|id|session|auth|bearer)[_-]?)?(?:token|jwt)"\s*:\s*"([^"\\]{16,})"`)

// tokensIn finds the session tokens an API hands out: a refresh gives an actor
// new ones, which nobody told the proxy.
func tokensIn(body []byte) (out []string) {
	for _, m := range tokenField.FindAllSubmatch(body, 8) {
		if len(m[1]) <= maxTokenLen {
			out = append(out, string(m[1]))
		}
	}
	return out
}

// normal records an endpoint that answered normally in session gen, and the
// names of the request's parameters.
func (a *actor) normal(k endpointKey, gen int, names []string) (now bool) {
	if a.p.policy.AuthCheck == nil {
		return true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if gen == a.gen {
		a.pending.add(k, names)
	}
	return false
}

// fetch sends one of the proxy's own requests in session s.
func (a *actor) fetch(ctx context.Context, s *session, signingIn bool, method, path, query, contentType string, body []byte, more ...field) (*answer, error) {
	r := &request{method: method, path: path, query: query, body: body, length: -1}
	fs := append([]field{{"User-Agent", userAgent}, {"Accept", "*/*"}}, more...)
	if contentType != "" {
		fs = append(fs, field{"Content-Type", contentType}, field{"Origin", a.p.policy.Origin.String()})
	}
	a.mu.Lock() // s may be the session in use
	fs = s.fields(fs, path)
	a.mu.Unlock()
	mem := &memory{places: a.p.bigOwn, ctx: ctx}
	defer mem.release()
	ans, err := a.p.do(ctx, a.cfg.Name, r, fs, false, mem.grow)
	if err != nil {
		return nil, errNoAnswer
	}
	seen := tokensIn(ans.body)
	a.mu.Lock()
	defer a.mu.Unlock()
	s.absorb(ans, path, signingIn)
	if signingIn {
		seen = s.keep(seen)
	}
	a.learn(seen)
	return ans, nil
}

// follow follows the redirects of ans, the answer for path, within the origin
// and the scope: some sites set the session's cookie one page after the login.
func (a *actor) follow(ctx context.Context, s *session, path string, ans *answer) *answer {
	o := a.p.policy.Origin
	scope := a.p.policy.Scope
	scope.Methods = []string{"GET"}
	for range maxRedirects {
		if ans.status < 300 || ans.status > 399 {
			break
		}
		base := &url.URL{Scheme: o.Scheme, Host: o.Authority(), Path: path}
		to, err := base.Parse(ans.header.Get("Location"))
		if err != nil || to.Scheme != o.Scheme || !sameOrigin(strings.ToLower(to.Host), o) || to.User != nil {
			break
		}
		r := &request{method: "GET", path: to.EscapedPath()}
		if r.path == "" {
			r.path = "/"
		}
		if to.RawQuery != "" {
			r.query = "?" + to.RawQuery
		}
		if !visible(r.path + r.query) {
			break
		}
		if why, _ := r.refused(scope); why != "" {
			break
		}
		next, err := a.fetch(ctx, s, true, "GET", r.path, r.query, "", nil)
		if err != nil {
			break
		}
		ans, path = next, r.path
	}
	return ans
}

// signIn makes a new session. It says nothing about whether it works.
func (a *actor) signIn(ctx context.Context) (*session, error) {
	c, sec := a.cfg.Config, a.cfg.Secret
	s := &session{jar: newJar(a.p.policy.Origin.Host)}
	a.begin(s)
	switch a.cfg.Kind {
	case dast.CredHeader:
		s.auth = &field{c.HeaderName, sec.Value}
	case dast.CredBearer:
		s.auth = &field{"Authorization", "Bearer " + sec.Value}
	case dast.CredBasic:
		s.auth = &field{"Authorization", "Basic " + basic(sec.Username, sec.Password)}
	case dast.CredCookie:
		s.jar.session[cookieKey(c.CookieName)] = true
		s.jar.cookies = []cookie{{name: c.CookieName, value: sec.Value, path: "/"}}
	case dast.CredOAuth2:
		return s, a.clientCredentials(ctx, s)
	case dast.CredLogin:
		return s, a.login(ctx, s)
	}
	return s, nil
}

func (a *actor) clientCredentials(ctx context.Context, s *session) error {
	c, sec := a.cfg.Config, a.cfg.Secret
	form := url.Values{"grant_type": {"client_credentials"}}
	if c.Scope != "" {
		form.Set("scope", c.Scope)
	}
	const formType = "application/x-www-form-urlencoded"
	ans, err := a.fetch(ctx, s, true, "POST", c.TokenPath, "", formType, []byte(form.Encode()),
		field{"Authorization", "Basic " + basic(url.QueryEscape(sec.ClientID), url.QueryEscape(sec.ClientSecret))})
	if err == nil && (ans.status == 400 || ans.status == 401) {
		// Servers must take the header (RFC 6749 2.3.1); some only take the body.
		form.Set("client_id", sec.ClientID)
		form.Set("client_secret", sec.ClientSecret)
		ans, err = a.fetch(ctx, s, true, "POST", c.TokenPath, "", formType, []byte(form.Encode()))
	}
	if err != nil {
		return err
	}
	if err := refused(ans.status); err != nil || ans.status > 299 {
		return cmp.Or(err, errRejected)
	}
	missing := errNoToken
	if ans.partial() {
		missing = errNoAnswer // worth another try
	}
	var tok struct {
		AccessToken string          `json:"access_token"`
		ExpiresIn   json.RawMessage `json:"expires_in"`
	}
	if json.Unmarshal(ans.body, &tok) != nil || !usableToken(tok.AccessToken) {
		return missing
	}
	a.mu.Lock()
	over := s.jar.secrets()
	s.jar = newJar(a.p.policy.Origin.Host) // the token is the session
	s.tokens = append(s.tokens, tok.AccessToken)
	a.learn(over)
	a.mu.Unlock()
	s.auth = &field{"Authorization", "Bearer " + tok.AccessToken}
	if n, err := strconv.ParseInt(strings.Trim(string(tok.ExpiresIn), `"`), 10, 32); err == nil && n > 0 {
		life := time.Duration(n) * time.Second
		s.renew = time.Now().Add(max(life-time.Minute, life/2))
	}
	return nil
}

// refused: nil when the status is an answer to the sign-in, errNoAnswer when
// the target couldn't give one.
func refused(status int) error {
	if status >= 500 || status == 429 {
		return errNoAnswer
	}
	if status >= 400 {
		return errRejected
	}
	return nil
}

func usableToken(t string) bool { return len(t) <= maxTokenLen && value(t) && visible(t) }

func (a *actor) login(ctx context.Context, s *session) error {
	l, sec := a.cfg.Config.Login, a.cfg.Secret
	fields := map[string]string{}
	for k, v := range l.Fields {
		switch v {
		case "{username}":
			v = sec.Username
		case "{password}":
			v = sec.Password
		case "{totp}":
			code, err := a.code(ctx)
			if err != nil {
				return err
			}
			v = code
		}
		fields[k] = v
	}
	if l.CSRFPath != "" {
		page, err := a.fetch(ctx, s, true, "GET", l.CSRFPath, "", "", nil)
		if err != nil {
			return err
		}
		page = a.follow(ctx, s, l.CSRFPath, page)
		if page.status >= 500 {
			return errNoAnswer
		}
		token := inputValue(page.body, l.CSRFField)
		if token == "" {
			token = s.jar.value(l.CSRFField)
		}
		if token == "" && page.partial() {
			return errNoAnswer
		}
		if token == "" || len(token) > maxTokenLen {
			return errNoCSRF
		}
		fields[l.CSRFField] = token
	}
	var body []byte
	contentType := "application/json"
	if l.Format == "json" {
		body, _ = json.Marshal(fields)
	} else {
		contentType = "application/x-www-form-urlencoded"
		form := url.Values{}
		for k, v := range fields {
			form.Set(k, v)
		}
		body = []byte(form.Encode())
	}
	ans, err := a.fetch(ctx, s, true, "POST", l.Path, "", contentType, body)
	if err != nil {
		return err
	}
	if err := refused(ans.status); err != nil {
		return err
	}
	if l.TokenPointer != "" {
		token, ok := pointer(ans.body, l.TokenPointer)
		if !ok && ans.partial() {
			return errNoAnswer
		}
		if !ok || !usableToken(token) {
			return errNoToken
		}
		s.auth = &field{"Authorization", "Bearer " + token}
		a.mu.Lock()
		s.tokens = append(s.tokens, token)
		a.learn(nil)
		a.mu.Unlock()
		return nil
	}
	a.follow(ctx, s, l.Path, ans)
	if len(s.jar.session) == 0 {
		return errRejected // no cookie, no session
	}
	return nil
}

// code is the current one-time code; one that was used already is waited out.
func (a *actor) code(ctx context.Context) (string, error) {
	key, err := totpKey(a.cfg.Secret.TOTPSecret)
	if err != nil {
		return "", errRejected
	}
	step := time.Now().Unix() / int64(totpStep/time.Second)
	if step <= a.totpUsed {
		step = a.totpUsed + 1
		if err := sleep(ctx, time.Until(time.Unix(step*int64(totpStep/time.Second), 0).Add(time.Second))); err != nil {
			return "", errNoAnswer
		}
	}
	a.totpUsed = step
	return totp(key, step), nil
}

// inputValue is the value of the page's input (or meta tag) named name.
func inputValue(page []byte, name string) string {
	z := html.NewTokenizer(bytes.NewReader(page))
	z.SetMaxBuf(1 << 20)
	for {
		switch z.Next() {
		case html.ErrorToken:
			return ""
		case html.StartTagToken, html.SelfClosingTagToken:
			t := z.Token()
			if t.Data != "input" && t.Data != "meta" {
				continue
			}
			at := map[string]string{}
			for _, x := range t.Attr {
				at[x.Key] = x.Val
			}
			if at["name"] == name {
				if v := at["value"] + at["content"]; v != "" {
					return v
				}
			}
		}
	}
}

// pointer resolves a JSON pointer (RFC 6901) to a string.
func pointer(doc []byte, ptr string) (string, bool) {
	var v any
	if json.Unmarshal(doc, &v) != nil {
		return "", false
	}
	for _, k := range strings.Split(ptr, "/")[1:] {
		k = strings.NewReplacer("~1", "/", "~0", "~").Replace(k)
		switch t := v.(type) {
		case map[string]any:
			v = t[k]
		case []any:
			i, err := strconv.Atoi(k)
			if err != nil || i < 0 || i >= len(t) {
				return "", false
			}
			v = t[i]
		default:
			return "", false
		}
	}
	s, ok := v.(string)
	return s, ok && s != ""
}

type verdict int

const (
	unknown verdict = iota // the target didn't answer properly
	signedIn
	signedOut
)

func (a *actor) check(ctx context.Context, s *session) verdict {
	c := a.p.policy.AuthCheck
	if c == nil {
		return signedIn
	}
	ans, err := a.fetch(ctx, s, false, "GET", c.Path, "", "", nil)
	switch {
	case err != nil || ans.status >= 500 || ans.status == 429:
		return unknown
	case ans.status != c.Status:
		return signedOut
	case bytes.Contains(ans.body, []byte(c.BodyContains)):
		return signedIn
	case ans.partial():
		return unknown // the text may stand in the part that is missing
	}
	return signedOut
}

// establish signs in and checks it worked. What may pass is tried again a few
// times; a refusal isn't, but for a one-time code that may just have run out.
func (a *actor) establish(ctx context.Context) error {
	err := errNoAnswer
	retried := false
	for try := 0; try < signInTries && ctx.Err() == nil; try++ {
		if try > 0 {
			_ = sleep(ctx, time.Duration(try)*a.p.retryDelay)
		}
		var s *session
		if s, err = a.signIn(ctx); err == nil {
			for range signInTries {
				start := time.Now()
				switch a.check(ctx, s) {
				case signedIn:
					a.mu.Lock()
					a.install(s)
					a.state, a.checked, a.used, a.pending = dast.AuthOK, start, false, newPending()
					a.mu.Unlock()
					return nil
				case signedOut:
					err = errCheck
				case unknown:
					err = errNoAnswer
					_ = sleep(ctx, a.p.retryDelay)
					continue
				}
				break
			}
		}
		if !errors.Is(err, errNoAnswer) {
			if a.cfg.Kind != dast.CredLogin || a.cfg.Secret.TOTPSecret == "" || retried {
				break
			}
			retried = true
		}
	}
	return err
}

// start signs in for the first time.
func (a *actor) start(ctx context.Context) {
	a.signing.Lock()
	defer a.signing.Unlock()
	var err error
	switch a.p.nobody {
	case signedOut:
		err = a.establish(ctx)
	case signedIn:
		err = errCheckOpen
	default:
		err = errNoAnswer
	}
	if ctx.Err() != nil {
		return
	}
	e := dast.Event{Type: dast.EventAuth, Actor: a.cfg.Name, State: dast.AuthOK}
	if err != nil {
		e.State, e.Reason = dast.AuthFailed, err.Error()
		a.mu.Lock()
		a.state = dast.AuthFailed
		a.mu.Unlock()
	}
	a.p.log.Printf("actor %s: %s %s", a.cfg.Name, e.State, e.Reason)
	a.p.emit(e)
	a.mu.Lock()
	a.told = true
	a.mu.Unlock()
}

// recheck finds out whether session gen still holds, unless a check did so
// after since, and signs in again if not. ok: the actor is signed in; fresh:
// in a newer session than gen.
func (a *actor) recheck(ctx context.Context, gen int, since time.Time) (ok, fresh bool) {
	a.signing.Lock()
	defer a.signing.Unlock()
	a.mu.Lock()
	if a.state != dast.AuthOK || a.gen != gen || a.checked.After(since) {
		defer a.mu.Unlock()
		return a.state == dast.AuthOK, a.gen != gen
	}
	s, pending := a.sess, a.pending
	a.pending, a.used = newPending(), false
	a.mu.Unlock()

	start := time.Now()
	switch a.check(ctx, s) {
	case signedIn:
		a.p.cov.confirm(pending)
		a.mu.Lock()
		a.checked = start
		a.mu.Unlock()
		return true, false
	case unknown:
		a.mu.Lock()
		for k, names := range pending.m {
			a.pending.add(k, names)
		}
		a.used = true
		a.mu.Unlock()
		return true, false
	}
	if ctx.Err() != nil {
		return false, false
	}
	a.p.log.Printf("actor %s: signed out, signing in again", a.cfg.Name)
	busy := make(chan struct{})
	a.mu.Lock()
	a.busy = busy
	may := a.mayRelogin()
	a.mu.Unlock()
	err := errCheck
	if may {
		err = a.establish(ctx)
	}
	a.mu.Lock()
	lost := err != nil && ctx.Err() == nil
	if lost {
		a.state = dast.AuthLost
	}
	a.busy = nil
	a.mu.Unlock()
	close(busy)
	if lost {
		a.p.log.Printf("actor %s: lost: %v", a.cfg.Name, err)
		a.p.emit(dast.Event{Type: dast.EventAuth, Actor: a.cfg.Name, State: dast.AuthLost, Reason: err.Error()})
		if a.lead {
			a.p.halt(dast.CutAuthLost)
		}
	}
	return err == nil, err == nil
}

func (a *actor) mayRelogin() bool {
	if n := int(time.Since(a.refilled) / reloginEvery); n > 0 {
		a.relogins = min(maxRelogins, a.relogins+n)
		a.refilled = time.Now()
	}
	a.relogins--
	return a.relogins >= 0
}

// keep looks after the session until ctx ends.
func (a *actor) keep(ctx context.Context) {
	for sleep(ctx, a.p.keepTick) == nil {
		a.mu.Lock()
		if a.state != dast.AuthOK {
			a.mu.Unlock()
			return
		}
		gen, s := a.gen, a.sess
		due := a.used && time.Since(a.checked) > a.p.checkEvery
		renew := !s.renew.IsZero() && time.Now().After(s.renew)
		a.mu.Unlock()
		switch {
		case renew:
			a.renew(ctx, gen)
		case due:
			a.recheck(ctx, gen, time.Now())
		}
	}
}

// renew replaces a token about to run out. If that fails the old one is used
// until a check finds it dead.
func (a *actor) renew(ctx context.Context, gen int) {
	if ok, _ := a.recheck(ctx, gen, time.Now()); !ok {
		return
	}
	a.signing.Lock()
	defer a.signing.Unlock()
	if s, err := a.signIn(ctx); err == nil {
		a.mu.Lock()
		if a.gen == gen && a.state == dast.AuthOK {
			a.install(s)
			a.checked = time.Now()
		}
		a.mu.Unlock()
	} else {
		_ = sleep(ctx, a.p.retryDelay)
	}
}

func (a *actor) status() dast.AuthState {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.told {
		return dast.AuthFailed // it never got to an answer
	}
	return a.state
}

var loginPath = regexp.MustCompile(`(?i)log[-_]?[io]n|sign[-_]?in|sso|oauth|/auth`)

// ownDoing: known, this page answers as if signed out though the session
// holds; full, no more pages can be known.
func (a *actor) ownDoing(k endpointKey) (known, full bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.own[k], len(a.own) >= maxOwn
}

// itsOwn remembers a page that answered so in session gen at came, if a check
// showed since that the session held.
func (a *actor) itsOwn(k endpointKey, gen int, came time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.own) < maxOwn && a.gen == gen && a.checked.After(came) {
		a.own[k] = true
	}
}

// looksSignedOut: the answer may mean that the session is gone.
func (a *actor) looksSignedOut(ans *answer, strict bool) bool {
	if ans.status == http.StatusUnauthorized || strict && ans.status == http.StatusForbidden {
		return true
	}
	if ans.status < 300 || ans.status > 399 {
		return false
	}
	to := ans.header.Get("Location")
	if l := a.cfg.Config.Login; l != nil {
		if u, err := url.Parse(to); err == nil && slices.Contains([]string{l.Path, l.CSRFPath}, u.Path) && u.Path != "" {
			return true
		}
	}
	return loginPath.MatchString(to)
}

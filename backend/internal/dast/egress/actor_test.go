package egress

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aupv9/warden/backend/internal/dast"
)

// secret makes a secret at run time: none is ever written down.
func secret() string {
	b := make([]byte, 18)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b) + `/+"a&b%`
}

// app is a target with accounts. Whoever may sign in is in users.
type app struct {
	*recorder
	users    map[string]string // name: password
	totp     string
	csrf     bool
	mu       sync.Mutex
	sessions map[string]string // id: user
	logins   int
	codes    map[string]bool
	broken   atomic.Bool // no more logins
	extra    http.HandlerFunc
}

func newApp(t *testing.T, users map[string]string) *app {
	a := &app{users: users, sessions: map[string]string{}, codes: map[string]bool{}}
	a.recorder = newRecorder(t, a.serve)
	return a
}

func (a *app) open(user string) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	a.sessions[hex.EncodeToString(b)] = user
	return hex.EncodeToString(b)
}

// who is the user of the request's session cookie or bearer token.
func (a *app) who(r *http.Request) string {
	id := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if c, err := r.Cookie("sid"); err == nil {
		id = c.Value
	}
	return a.sessions[id]
}

func (a *app) forget() {
	a.mu.Lock()
	defer a.mu.Unlock()
	clear(a.sessions)
}

func (a *app) serve(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch r.URL.Path {
	case "/form":
		http.SetCookie(w, &http.Cookie{Name: "pre", Value: "pre-login-cookie-1"})
		fmt.Fprint(w, `<form><input name="other" value="no"><input type=hidden name="_csrf" value="t&amp;1"></form>`)
	case "/login", "/api/login":
		a.logins++
		var user, pass, code string
		if r.URL.Path == "/login" {
			user, pass, code = r.PostFormValue("user"), r.PostFormValue("pass"), r.PostFormValue("otp")
			if a.csrf && (r.PostFormValue("_csrf") != "t&1" || r.Header.Get("Cookie") != "pre=pre-login-cookie-1") {
				w.WriteHeader(http.StatusForbidden)
				return
			}
		} else {
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			user, pass = in["user"], in["pass"]
		}
		if a.totp != "" {
			key, _ := totpKey(a.totp)
			now := time.Now().Unix() / 30
			if a.codes[code] || code != totp(key, now) && code != totp(key, now-1) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			a.codes[code] = true
		}
		if want, ok := a.users[user]; !ok || want != pass || a.broken.Load() {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		id := a.open(user)
		if r.URL.Path == "/login" {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: id, HttpOnly: true, Path: "/"})
			http.Redirect(w, r, "/me", http.StatusFound)
			return
		}
		fmt.Fprintf(w, `{"data":{"tokens":[{"a/b":%q}]}}`, id)
	case "/me":
		if u := a.who(r); u != "" {
			fmt.Fprintf(w, "Hello %s", u)
			return
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	case "/logout":
		c, _ := r.Cookie("sid")
		delete(a.sessions, c.Value)
		http.SetCookie(w, &http.Cookie{Name: "sid", MaxAge: -1, Path: "/"})
	case "/private":
		if a.who(r) == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprintf(w, "for %s", a.who(r))
	default:
		if a.extra != nil {
			a.extra(w, r)
		}
	}
}

func loginActor(name, user, password string) dast.EgressActor {
	return dast.EgressActor{Name: name, Kind: dast.CredLogin,
		Config: dast.CredentialConfig{Login: &dast.Login{Path: "/login", Format: "form", Fields: map[string]string{"user": "{username}", "pass": "{password}"}}},
		Secret: dast.CredentialSecret{Username: user, Password: password}}
}

func appPolicy(t *testing.T, a *app, actors ...dast.EgressActor) dast.EgressPolicy {
	p := testPolicy(t, a.URL)
	p.Scope.Methods = []string{"GET"} // signing in isn't the scanner's POST
	p.Actors = actors
	p.Clients[0].Actor = actors[0].Name
	p.AuthCheck = &dast.AuthCheck{Path: "/me", Status: 200, BodyContains: "Hello"}
	return p
}

func TestLoginSessionStaysHidden(t *testing.T) {
	pass := secret()
	a := newApp(t, map[string]string{"alice": pass})
	a.csrf = true
	var sid atomic.Value
	a.extra = func(w http.ResponseWriter, r *http.Request) {
		c, _ := r.Cookie("sid")
		sid.Store(c.Value)
		http.SetCookie(w, &http.Cookie{Name: "theme", Value: "dark"})
		http.SetCookie(w, &http.Cookie{Name: "remember_me", Value: "x"})
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: c.Value, Path: "/"})
		w.Header().Set("X-Debug", "session="+c.Value)
		fmt.Fprintf(w, "cookie: %s\nauth: %s", r.Header.Get("Cookie"), r.Header.Get("Authorization"))
	}
	act := loginActor("alice", "alice", pass)
	act.Config.Login.CSRFPath, act.Config.Login.CSRFField = "/form", "_csrf"
	r := startRig(t, appPolicy(t, a, act), hooks{}).ready()
	if e := r.auth("alice"); e.State != dast.AuthOK {
		t.Fatalf("%+v\n%s", e, r.stderr)
	}
	got := get(t, r.client("zap"), a.URL+"/echo", "Cookie", `sid=forged; SID=forged; %73id=forged; theme=light; x="`, "Authorization", "Bearer mine")
	id := sid.Load().(string)
	if strings.Contains(fmt.Sprint(got), id) || !strings.Contains(got.body, redacted) {
		t.Errorf("the session came through: %+v", got)
	}
	if strings.Contains(got.body, "forged") || !strings.Contains(got.body, "theme=light") || strings.Contains(got.body, "dark") || !strings.HasPrefix(got.body, "cookie: pre="+redacted+"; sid="+redacted+"; ") {
		t.Errorf("cookies sent: %s", got.body)
	}
	if cs := got.header.Values("Set-Cookie"); len(cs) != 1 || !strings.HasPrefix(cs[0], "theme=") {
		t.Errorf("cookies shown: %q", cs)
	}
	if strings.Contains(r.stderr.String()+r.stdout.String(), id) || strings.Contains(r.stderr.String()+r.stdout.String(), pass) {
		t.Error("a secret was logged")
	}
}

func TestEveryKind(t *testing.T) {
	key, pass, id, cs := secret(), secret(), secret(), secret()
	cookieValue := strings.NewReplacer(`"`, "", "%", "", "&", "").Replace(secret())
	var issued atomic.Int32
	target := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		user, pw, _ := r.BasicAuth()
		ok := r.Header.Get("X-Api-Key") == key && len(r.Header.Values("X-Api-Key")) == 1 && r.Header.Get("X_api_key") == "" || r.Header.Get("Authorization") == "Bearer "+key ||
			user == "bob" && pw == pass || r.Header.Get("Cookie") == "auth="+cookieValue || strings.HasPrefix(r.Header.Get("Authorization"), "Bearer issued-token-number-")
		switch {
		case r.URL.Path == "/token":
			u, p, _ := r.BasicAuth()
			if q, _ := url.QueryUnescape(u); q == id {
				w.WriteHeader(http.StatusUnauthorized) // takes the body only
				return
			}
			if u == "" && r.PostFormValue("client_id") == id && r.PostFormValue("client_secret") == cs && r.PostFormValue("scope") == "read" && p == "" {
				fmt.Fprintf(w, `{"access_token":"issued-token-number-%d","expires_in":"2"}`, issued.Add(1))
				return
			}
			w.WriteHeader(http.StatusBadRequest)
		case !ok:
			w.WriteHeader(http.StatusUnauthorized)
		}
	})
	p := testPolicy(t, target.URL)
	p.AuthCheck = &dast.AuthCheck{Path: "/me", Status: 200}
	p.Actors = []dast.EgressActor{
		{Name: "header", Kind: dast.CredHeader, Config: dast.CredentialConfig{HeaderName: "X-Api-Key"}, Secret: dast.CredentialSecret{Value: key}},
		{Name: "bearer", Kind: dast.CredBearer, Secret: dast.CredentialSecret{Value: key}},
		{Name: "basic", Kind: dast.CredBasic, Secret: dast.CredentialSecret{Username: "bob", Password: pass}},
		{Name: "cookie", Kind: dast.CredCookie, Config: dast.CredentialConfig{CookieName: "auth"}, Secret: dast.CredentialSecret{Value: cookieValue}},
		{Name: "oauth", Kind: dast.CredOAuth2, Config: dast.CredentialConfig{TokenPath: "/token", Scope: "read"}, Secret: dast.CredentialSecret{ClientID: id, ClientSecret: cs}},
	}
	r := startRig(t, p, hooks{tune: func(p *proxy) { p.keepTick = 50 * time.Millisecond }}).ready()
	for _, a := range p.Actors {
		if e := r.auth(a.Name); e.State != dast.AuthOK {
			t.Errorf("%+v", e)
		}
		if got := get(t, r.client("scenario+"+a.Name), target.URL+"/x", "X-Api-Key", "mine", "X_Api_Key", "mine", "Authorization", ""); got.status != 200 {
			t.Errorf("%s: %+v", a.Name, got)
		}
	}
	if got := get(t, r.client("scenario+anonymous"), target.URL+"/x"); got.status != 401 {
		t.Errorf("anonymous: %+v", got)
	}
	for start := time.Now(); issued.Load() < 2; time.Sleep(20 * time.Millisecond) {
		if time.Since(start) > 10*time.Second {
			t.Fatal("the token was never renewed")
		}
	}
	if got := get(t, r.client("scenario+oauth"), target.URL+"/x"); got.status != 200 {
		t.Errorf("%+v", got)
	}
}

func TestTokenLoginAndTOTP(t *testing.T) {
	pass := secret()
	a := newApp(t, map[string]string{"alice": pass})
	act := loginActor("alice", "alice", pass)
	act.Config.Login.Path, act.Config.Login.Format, act.Config.Login.TokenPointer = "/api/login", "json", "/data/tokens/0/a~1b"
	r := startRig(t, appPolicy(t, a, act), hooks{}).ready()
	if e := r.auth("alice"); e.State != dast.AuthOK {
		t.Fatalf("%+v", e)
	}
	if got := get(t, r.client("zap"), a.URL+"/private", "authorization", "Bearer mine"); got.body != "for alice" {
		t.Errorf("%+v", got)
	}

	// RFC 6238, appendix B (SHA-1), the last six digits.
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 20000000000: "353130"} {
		if got := totp([]byte("12345678901234567890"), at/30); got != want {
			t.Errorf("%d: %s", at, got)
		}
	}
	if _, err := totpKey("jbsw y3dp-ehpk 3pxp"); err != nil {
		t.Error(err)
	}
	if _, err := totpKey("not base32!"); err == nil || strings.Contains(err.Error(), "not base32!") {
		t.Error(err)
	}
	b := newApp(t, map[string]string{"alice": pass})
	b.totp = "JBSWY3DPEHPK3PXP"
	act = loginActor("alice", "alice", pass)
	act.Secret.TOTPSecret = b.totp
	act.Config.Login.Fields["otp"] = "{totp}"
	r = startRig(t, appPolicy(t, b, act), hooks{}).ready()
	if e := r.auth("alice"); e.State != dast.AuthOK {
		t.Errorf("%+v", e)
	}
}

func TestActorsDontMix(t *testing.T) {
	pa, pb := secret(), secret()
	a := newApp(t, map[string]string{"alice": pa, "bob": pb})
	r := startRig(t, appPolicy(t, a, loginActor("alice", "alice", pa), loginActor("bob", "bob", pb)), hooks{}).ready()
	r.auth("alice")
	r.auth("bob")
	var wg sync.WaitGroup
	for i := range 60 {
		who, want := []string{"alice", "bob", "anonymous"}[i%3], []string{"for alice", "for bob", ""}[i%3]
		wg.Go(func() {
			if got := get(t, r.client("scenario+"+who), a.URL+"/private"); got.body != want {
				t.Errorf("%s got %+v", who, got)
			}
		})
	}
	wg.Wait()
	if rep := r.report(); rep.Auth["alice"] != dast.AuthOK || rep.Auth["bob"] != dast.AuthOK {
		t.Errorf("%+v", rep)
	}
}

func TestSignInFails(t *testing.T) {
	pass := secret()
	a := newApp(t, map[string]string{"alice": pass})
	p := appPolicy(t, a, loginActor("alice", "alice", "wrong"+pass), loginActor("bob", "alice", pass))
	r := startRig(t, p, hooks{}).ready()
	if e := r.auth("alice"); e.State != dast.AuthFailed || e.Reason != "rejected" {
		t.Errorf("%+v", e)
	}
	r.auth("bob")
	n := len(a.requests())
	if got := get(t, r.client("zap"), a.URL+"/private"); got.why() != dast.ProxyErrorAuth {
		t.Errorf("an actor that isn't signed in must not go out as nobody: %+v", got)
	}
	if len(a.requests()) != n {
		t.Error("the request reached the target")
	}
	if a.logins != 2 {
		t.Errorf("%d logins: a wrong password must not be tried again", a.logins)
	}
	if rep := r.report(); rep.Auth["alice"] != dast.AuthFailed || rep.Auth["bob"] != dast.AuthOK {
		t.Errorf("%+v", rep)
	}

	// A check that says yes to everyone says nothing.
	p = appPolicy(t, a, loginActor("alice", "alice", pass))
	p.AuthCheck = &dast.AuthCheck{Path: "/other", Status: 200}
	r = startRig(t, p, hooks{}).ready()
	if e := r.auth("alice"); e.State != dast.AuthFailed || e.Reason != errCheckOpen.Error() {
		t.Errorf("%+v", e)
	}
}

func TestSignsInAgainOnce(t *testing.T) {
	pass := secret()
	a := newApp(t, map[string]string{"alice": pass})
	r := startRig(t, appPolicy(t, a, loginActor("alice", "alice", pass)), hooks{tune: func(p *proxy) { p.keepTick = time.Hour }}).ready()
	r.auth("alice")
	c := r.client("scenario+alice")
	if got := get(t, c, a.URL+"/private"); got.body != "for alice" {
		t.Fatalf("%+v", got)
	}
	a.forget()
	if got := get(t, c, a.URL+"/private"); got.body != "for alice" {
		t.Errorf("not signed in again: %+v", got)
	}
	// The page that signs out is answered as it is, and the next ones work.
	if got := get(t, c, a.URL+"/logout"); got.status != 200 || got.header.Get("Set-Cookie") != "" {
		t.Errorf("%+v", got)
	}
	if got := get(t, c, a.URL+"/private"); got.body != "for alice" {
		t.Errorf("%+v", got)
	}
	if a.logins != 3 {
		t.Errorf("%d logins", a.logins)
	}
	a.broken.Store(true)
	a.forget()
	if got := get(t, c, a.URL+"/private"); got.why() != dast.ProxyErrorAuth {
		t.Errorf("%+v", got)
	}
	r.wait(func(e dast.Event) bool { return e.Type == dast.EventAuth && e.State == dast.AuthLost })
	if e := r.event(dast.EventHalted); e.Reason != dast.CutAuthLost { // zap is bound to alice
		t.Errorf("%+v", e)
	}
	if rep := r.event(dast.EventReport).Report; rep.Auth["alice"] != dast.AuthLost {
		t.Errorf("%+v", rep)
	}
	if a.logins != 4 {
		t.Errorf("%d logins: one try, not more", a.logins)
	}
}

// A scanner that tries out many inputs must not see the answers change when a
// page it also visited ended the session, however recent the last check is.
func TestLostSessionIsNoticedAtOnce(t *testing.T) {
	pass := secret()
	a := newApp(t, map[string]string{"alice": pass})
	a.extra = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }
	checks := func() (n int) {
		for _, q := range a.requests() {
			if q.URL.Path == "/me" {
				n++
			}
		}
		return n
	}
	var px *proxy
	r := startRig(t, appPolicy(t, a, loginActor("alice", "alice", pass)), hooks{tune: func(p *proxy) { p.keepTick, px = time.Hour, p }}).ready()
	r.auth("alice")
	c := r.client("zap")
	for range 3 {
		get(t, c, a.URL+"/always-401") // checks the session, once
		a.forget()
		if got := get(t, c, a.URL+"/private"); got.body != "for alice" {
			t.Errorf("%+v", got)
		}
	}
	// The next check is due, and finds the session gone: this page's answer
	// had nothing to do with it.
	px.actors[0].mu.Lock()
	px.actors[0].checked = time.Time{}
	px.actors[0].mu.Unlock()
	a.forget()
	sent := len(a.requests())
	get(t, c, a.URL+"/always-401")
	n := 0
	for _, q := range a.requests()[sent:] {
		if q.URL.Path == "/always-401" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("sent %d times", n)
	}
	before := checks()
	for range 50 {
		if got := get(t, c, a.URL+"/always-401"); got.status != 401 {
			t.Fatalf("%+v", got)
		}
	}
	if n := checks() - before; n > 2 {
		t.Errorf("%d checks for a page that always answers 401", n)
	}
	before = checks()
	for i := range maxOwn + 100 {
		get(t, c, fmt.Sprintf("%s/nothing/%d", a.URL, i))
	}
	if n := checks() - before; n > maxOwn+20 {
		t.Errorf("%d checks for pages that always answer 401", n)
	}
	if a.logins != 5 {
		t.Errorf("%d logins", a.logins)
	}
}

func TestLogoutLoopIsBounded(t *testing.T) {
	pass := secret()
	a := newApp(t, map[string]string{"alice": pass})
	r := startRig(t, appPolicy(t, a, loginActor("alice", "alice", pass)), hooks{}).ready()
	r.auth("alice")
	c := r.client("zap")
	for range maxRelogins + 10 {
		get(t, c, a.URL+"/logout")
	}
	if e := r.event(dast.EventHalted); e.Reason != dast.CutAuthLost || a.logins > maxRelogins+1 {
		t.Errorf("%+v after %d logins", e, a.logins)
	}
}

// A page that answers 200 to everyone was perhaps seen as nobody: it counts
// as working for the actor only while the session is known to have held.
func TestNormalNeedsTheSession(t *testing.T) {
	pass := secret()
	a := newApp(t, map[string]string{"alice": pass})
	a.extra = func(http.ResponseWriter, *http.Request) {}
	r := startRig(t, appPolicy(t, a, loginActor("alice", "alice", pass)), hooks{tune: func(p *proxy) { p.keepTick = time.Hour }}).ready()
	r.auth("alice")
	c := r.client("scenario+alice")
	get(t, c, a.URL+"/before")
	get(t, c, a.URL+"/private")
	a.forget()
	get(t, c, a.URL+"/while-signed-out")
	get(t, c, a.URL+"/private") // finds out
	get(t, c, a.URL+"/after")
	got := map[string]bool{}
	for _, e := range r.report().Endpoints {
		got[e.Path] = e.Normal
	}
	if got["/before"] || got["/while-signed-out"] || !got["/after"] || !got["/private"] {
		t.Errorf("%v", got)
	}
}

func TestEchoes(t *testing.T) {
	pass := secret()
	a := newApp(t, map[string]string{"alice": pass})
	enc := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	all := func(s, f string) string {
		var b strings.Builder
		for _, c := range []byte(s) {
			fmt.Fprintf(&b, f, c)
		}
		return b.String()
	}
	utf16 := func(s string) string { return strings.Join(strings.Split(s, ""), "\x00") + "\x00" }
	forms := map[string]string{
		"raw": pass, "query": url.QueryEscape(pass), "path": url.PathEscape(pass), "lower": strings.ToLower(url.QueryEscape("%")) + pass,
		"json": enc(pass), "json twice": enc(enc(pass)), "json escaped": all(pass, `\u%04x`), "html": html.EscapeString(pass), "html numeric": all(pass, "&#%d;"), "html hex": all(pass, "&#x%X;"),
		"percent all": all(pass, "%%%02x"), "percent twice": url.QueryEscape(all(pass, "%%%02X")), "percent mixed": strings.Replace(pass, pass[3:5], fmt.Sprintf("%%%x%c", pass[3], pass[4]), 1),
		"js": all(pass, `\x%02x`), "base64": base64.StdEncoding.EncodeToString([]byte(pass)), "base64 url": base64.URLEncoding.EncodeToString([]byte("alice:" + pass)),
		"base64 inside": base64.StdEncoding.EncodeToString([]byte("ab" + pass + "cdef")), "base64 inside 1": base64.StdEncoding.EncodeToString([]byte("a" + pass)),
		"hex": hex.EncodeToString([]byte(pass)), "HEX": strings.ToUpper(hex.EncodeToString([]byte(pass))), "utf-16": utf16(pass), "utf-16be": "\x00" + strings.TrimSuffix(utf16(pass), "\x00"),
	}
	var name atomic.Value
	a.extra = func(w http.ResponseWriter, r *http.Request) {
		body := []byte("before<" + forms[name.Load().(string)] + ">after")
		switch r.URL.Path {
		case "/gzip":
			w.Header().Set("Content-Encoding", "gzip")
			body = compress(t, "gzip", body)
		case "/deflate":
			w.Header().Set("Content-Encoding", "deflate")
			body = compress(t, "zlib", body)
		case "/raw-deflate":
			w.Header().Set("Content-Encoding", "deflate")
			body = compress(t, "flate", body)
		case "/header":
			w.Header().Set("Location", "/?p="+url.QueryEscape(pass))
			w.Header()["X-"+strings.ToUpper(hex.EncodeToString([]byte(pass)))] = []string{"in the name"}
		case "/big":
			_, _ = w.Write(make([]byte, maxAnswer-len(body)+40)) // cut inside the secret
		}
		_, _ = w.Write(body)
	}
	r := startRig(t, appPolicy(t, a, loginActor("alice", "alice", pass)), hooks{}).ready()
	r.auth("alice")
	for _, user := range []string{"zap", "scenario+anonymous"} {
		c := r.client(user)
		for f := range forms {
			name.Store(f)
			for _, p := range []string{"/", "/gzip", "/deflate", "/raw-deflate"} {
				if got := get(t, c, a.URL+p); !strings.HasPrefix(got.body, "before<") || !strings.HasSuffix(got.body, ">after") || !strings.Contains(got.body, redacted) || len(got.body) > 60 {
					t.Errorf("%s %s as %s: %q", f, p, user, got.body)
				}
			}
		}
	}
	name.Store("raw")
	got := get(t, r.client("zap"), a.URL+"/header")
	if got.header.Get("Location") != "/?p="+redacted || len(got.header) != 5 { // Location, Date, both Content-*
		if strings.Contains(strings.ToLower(fmt.Sprint(got.header)), hex.EncodeToString([]byte(pass))) || got.header.Get("Location") != "/?p="+redacted {
			t.Errorf("%v", got.header)
		}
	}
	if got := get(t, r.client("zap"), a.URL+"/big"); strings.Contains(got.body, pass[:4]) || len(got.body) < maxAnswer/2 {
		t.Errorf("the end of a long answer: %d bytes, %q", len(got.body), got.body[max(0, len(got.body)-60):])
	}
}

func TestTokensAnAPIHandsOut(t *testing.T) {
	pass, fresh := secret(), hex.EncodeToString([]byte(secret()))
	a := newApp(t, map[string]string{"alice": pass})
	a.extra = func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"access_token": %q, "csrfToken": "needed-by-the-form"}`, fresh)
	}
	r := startRig(t, appPolicy(t, a, loginActor("alice", "alice", pass)), hooks{}).ready()
	r.auth("alice")
	if got := get(t, r.client("zap"), a.URL+"/refresh"); strings.Contains(got.body, fresh) || !strings.Contains(got.body, "needed-by-the-form") {
		t.Errorf("%s", got.body)
	}
}

func TestShortSecrets(t *testing.T) {
	s := newScrubber([]string{"admin", "abc"}, nil)
	for in, want := range map[string]string{
		`<a href="/admin/x">Administrator admin</a>`: "",
		`{"password":"admin"}`:                       `{"password":"` + redacted + `"}`,
		`p=admin&x=1`:                                `p=` + redacted + `&x=1`,
		`<b>admin</b>`:                               `<b>` + redacted + `</b>`,
		`admin`:                                      redacted,
		`password: admin`:                            `password: ` + redacted,
		`"abc"`:                                      "",
	} {
		if want == "" {
			want = in
		}
		if got, ok := s.cleanString(in, &work{left: 1 << 20}); got != want || !ok {
			t.Errorf("%s: %s", in, got)
		}
	}
}

func TestJar(t *testing.T) {
	j := newJar("shop.example")
	now := time.Now()
	for _, l := range []string{
		"sid=one1one1one1; HttpOnly; Path=/", "deep=yes; Path=/a/b", "gone=x; Max-Age=0", "other=x; Domain=evil.example", "sub=1; Domain=.example", "XSRF-TOKEN=" + strings.Repeat("a1", 20), "late=1; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
	} {
		j.set(l, "/x", false, now)
	}
	if got := j.header(nil, "/a/bc", now); strings.Contains(got, "deep") || strings.Contains(got, "gone") || strings.Contains(got, "other") || strings.Contains(got, "late") || !strings.Contains(got, "sub=1") {
		t.Error(got)
	}
	if got := j.header([]string{"XSRF-TOKEN=mine; =sid=x; sid; deep=no"}, "/a/b/c", now); got != "sid=one1one1one1; sub=1; XSRF-TOKEN=mine; deep=no" {
		t.Error(got)
	}
	if hidden, changed := j.set("sid=two2two2two2; Path=/", "/", false, now); !hidden || !changed {
		t.Error(hidden, changed)
	}
	if hidden, _ := j.set("not a cookie", "/", false, now); !hidden {
		t.Error("what can't be read must not pass")
	}
	for i := range 500 {
		j.set(fmt.Sprintf("c%d=%s", i, strings.Repeat("x", 1000)), "/", false, now)
	}
	if got := j.header(nil, "/", now); !strings.Contains(got, "sid=two2") || len(got) > maxCookieBytes+1000 {
		t.Errorf("%d bytes", len(got))
	}
}

func TestPointer(t *testing.T) {
	doc := []byte(`{"a":[{"b/c":"x"}],"n":1,"":{"~":"y"}}`)
	for p, want := range map[string]string{"/a/0/b~1c": "x", "//~0": "y", "/n": "", "/a/1": "", "/a/-1": "", "/a/0/b~1c/d": "", "/a": ""} {
		if got, ok := pointer(doc, p); got != want || ok != (want != "") {
			t.Errorf("%s: %q %v", p, got, ok)
		}
	}
}

// Clients that hold all the memory places wait for a check that needs one too.
func TestBigAnswersDontBlockChecks(t *testing.T) {
	pass := secret()
	a := newApp(t, map[string]string{"alice": pass})
	big := make([]byte, 2*smallBody)
	a.extra = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/big" {
			w.WriteHeader(http.StatusUnauthorized)
		} else if a.who(r) == "" {
			w.WriteHeader(http.StatusForbidden)
		}
		_, _ = w.Write(big)
	}
	p := appPolicy(t, a, loginActor("alice", "alice", pass))
	p.AuthCheck = &dast.AuthCheck{Path: "/bigcheck", Status: 200}
	r := startRig(t, p, hooks{}).ready()
	r.auth("alice")
	c := r.client("scenario+alice")
	c.Timeout = 15 * time.Second
	var wg sync.WaitGroup
	for range 3 * bigBodies {
		wg.Go(func() {
			if got := get(t, c, a.URL+"/big"); got.status != 401 {
				t.Errorf("%d", got.status)
			}
		})
	}
	wg.Wait()
}

// Laravel encrypts the session's cookie anew for every answer. Its long pages
// must be seen whole, or nothing at their end ever is.
func TestRotatingSessionCookie(t *testing.T) {
	pass := secret()
	a := newApp(t, map[string]string{"alice": pass})
	page := strings.Repeat("0123456789abcdef", 20<<10) + "the end"
	a.extra = func(w http.ResponseWriter, r *http.Request) {
		c, _ := r.Cookie("sid")
		user := a.sessions[c.Value]
		delete(a.sessions, c.Value)
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: a.open(user), HttpOnly: true, Path: "/"})
		fmt.Fprint(w, page)
	}
	r := startRig(t, appPolicy(t, a, loginActor("alice", "alice", pass)), hooks{}).ready()
	r.auth("alice")
	for i := range 4 {
		if got := get(t, r.client([]string{"zap", "scenario+alice"}[i%2]), a.URL+"/page"); got.body != page {
			t.Errorf("%d: %d of %d bytes", i, len(got.body), len(page))
		}
	}
	for _, e := range r.report().Endpoints {
		if !e.Normal {
			t.Errorf("%+v", e)
		}
	}
}

// However many tokens a scan has met, an ordinary page is searched whole: the
// cookies of Laravel all begin alike, and pages of digits have the beginning of
// some random token at every place.
func TestManySecretsHideNoPage(t *testing.T) {
	random := func(n int) string { b := make([]byte, n); _, _ = rand.Read(b); return hex.EncodeToString(b)[:n] }
	digits := []byte(random(200 << 10))
	for i := range digits {
		digits[i] = '0' + digits[i]%10
		if i%8 == 7 {
			digits[i] = ','
		}
	}
	pages := map[string]string{
		"/json":   "[" + strings.Repeat(`{"key":"value","value":"key"},`, 200<<10/30) + "{}]",
		"/csv":    string(digits),
		"/sha256": strings.Repeat(random(64)+"  dist/app.js\n", 200<<10/80),
	}
	rotate := func() string {
		b, _ := json.Marshal(map[string]string{"iv": base64.StdEncoding.EncodeToString([]byte(random(16))), "value": base64.StdEncoding.EncodeToString([]byte(random(200))), "mac": random(64), "tag": ""})
		return url.QueryEscape(base64.StdEncoding.EncodeToString(b))
	}
	target := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/list" {
			for range 8 {
				fmt.Fprintf(w, `{"id":1,"token":%q}`, random(32))
			}
			return
		}
		if r.URL.Path == "/small" {
			http.SetCookie(w, &http.Cookie{Name: "laravel_session", Value: rotate(), HttpOnly: true, Path: "/"})
		}
		fmt.Fprint(w, pages[r.URL.Path])
	})
	p := testPolicy(t, target.URL)
	p.Actors = []dast.EgressActor{{Name: "alice", Kind: dast.CredBearer, Secret: dast.CredentialSecret{Value: secret()}}}
	p.Clients[0].Actor = "alice"
	for name, c := range map[string]struct {
		path  string
		times int
	}{"tokens": {"/list", maxSeen/8 + 1}, "cookies": {"/small", maxOldValues + 5}} {
		t.Run(name, func(t *testing.T) {
			r := startRig(t, p, hooks{}).ready()
			r.auth("alice")
			zap := r.client("zap")
			for range c.times {
				get(t, zap, target.URL+c.path)
			}
			for path, page := range pages {
				if got := get(t, zap, target.URL+path); got.body != page {
					t.Errorf("%s: %d of %d bytes", path, len(got.body), len(page))
				}
			}
			for _, e := range r.report().Endpoints {
				if !e.Normal {
					t.Errorf("%+v", e)
				}
			}
		})
	}
}

// Pages full of tokens must not push the session out of what is hidden, not
// even from the answer that brings them.
func TestForeignTokensDontUncoverTheSession(t *testing.T) {
	pass := secret()
	random := func() string { b := make([]byte, 16); _, _ = rand.Read(b); return hex.EncodeToString(b) }
	for _, kind := range []string{"bearer", "oauth2", "cookie", "rotating cookie"} {
		t.Run(kind, func(t *testing.T) {
			a := newApp(t, map[string]string{"alice": pass})
			var issued atomic.Value
			issued.Store("")
			a.extra = func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/token" {
					id := a.open("alice")
					fmt.Fprintf(w, `{"access_token":%q}`, id)
					return
				}
				sent := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
				if c, err := r.Cookie("sid"); err == nil {
					sent = c.Value
				}
				now := sent
				if kind == "rotating cookie" {
					now = a.open(a.sessions[sent])
					http.SetCookie(w, &http.Cookie{Name: "sid", Value: now, HttpOnly: true, Path: "/"})
				}
				issued.Store(issued.Load().(string) + " " + sent + " " + now)
				dotted := make([]string, 200)
				for i := range dotted {
					dotted[i] = random()
				}
				for range 7 {
					fmt.Fprintf(w, `{"token":%q}`, random())
				}
				fmt.Fprintf(w, `{"token":%q} you sent %s, now %s`, strings.Join(dotted, "."), sent, now)
			}
			act := loginActor("alice", "alice", pass)
			switch kind {
			case "bearer":
				act.Config.Login.Path, act.Config.Login.Format, act.Config.Login.TokenPointer = "/api/login", "json", "/data/tokens/0/a~1b"
			case "oauth2":
				act = dast.EgressActor{Name: "alice", Kind: dast.CredOAuth2, Config: dast.CredentialConfig{TokenPath: "/token"}, Secret: dast.CredentialSecret{ClientID: "x", ClientSecret: secret()}}
			}
			r := startRig(t, appPolicy(t, a, act), hooks{}).ready()
			if e := r.auth("alice"); e.State != dast.AuthOK {
				t.Fatalf("%+v", e)
			}
			for i := range 25 {
				got := get(t, r.client("zap"), a.URL+"/list")
				if !strings.Contains(got.body, "you sent "+redacted+", now "+redacted) {
					t.Fatalf("page %d: %s", i, got.body[strings.Index(got.body, " you sent "):])
				}
				if strings.Contains(got.body, `"token":"`) && strings.Count(got.body, `{"token":"`+redacted+`"}`) != 8 {
					t.Fatalf("page %d: tokens in %s", i, got.body)
				}
				for _, id := range strings.Fields(issued.Load().(string)) {
					if strings.Contains(got.body, id) {
						t.Fatalf("page %d has the session %s", i, id)
					}
				}
			}
		})
	}
}

// Tokens a target makes up to be slow to search for cost seconds at the most.
func TestSearchIsBounded(t *testing.T) {
	const real = "warden-test-7f3a9c21" // made up here
	p := &proxy{fixed: []string{real}, held: map[*actor][]string{}, ctx: t.Context()}
	p.rebuild()
	page := bytes.Repeat([]byte("a"), maxAnswer)
	start := time.Now()
	for _, same := range []int{maxTokenLen - 8, seenPrefix - 8} { // alike beyond the prefix, and within
		var seen []string
		for i := range maxSeen {
			seen = append(seen, strings.Repeat("a", same)+fmt.Sprintf("%08d", i)+strings.Repeat("a", maxTokenLen-8-same))
		}
		p.learn(nil, nil, seen)
		ans := &answer{status: 200, header: http.Header{}, body: page}
		p.sanitize(ans)
		if d := time.Since(start); d > 30*time.Second {
			t.Fatalf("took %v", d)
		}
		if len(ans.body) > 100 || same < seenPrefix && !ans.withheld {
			t.Errorf("%d bytes, withheld: %v", len(ans.body), ans.withheld)
		}
	}
	// An ordinary page is still searched, for the real secret and for a token to its end.
	tok := strings.Repeat("a", seenPrefix-8) + "00000005" + strings.Repeat("a", maxTokenLen-seenPrefix)
	ans := &answer{status: 200, header: http.Header{"X-A": {real}}, body: []byte("<a href='/?t=" + strings.ReplaceAll(tok, "a", "%61") + "&x=1'>" + real + "</a>")}
	if p.sanitize(ans); string(ans.body) != "<a href='/?t="+redacted+"&x=1'>"+redacted+"</a>" || ans.header.Get("X-A") != redacted || ans.withheld {
		t.Errorf("%.300s %v", ans.body, ans.header)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	p.ctx = ctx
	if ans = (&answer{status: 200, header: http.Header{}, body: page}); true {
		if p.sanitize(ans); !ans.withheld {
			t.Error("goes on after the end")
		}
	}
}

// Half an answer says nothing about the session, and costs neither a sign-in
// nor the actor.
func TestHalfAnswersWhileSigningIn(t *testing.T) {
	pass := secret()
	a := newApp(t, map[string]string{"alice": pass})
	a.Config.ErrorLog = log.New(io.Discard, "", 0)
	var breaks atomic.Value
	breaks.Store("/form")
	whole := a.Config.Handler
	a.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !breaks.CompareAndSwap(r.URL.Path, "") {
			whole.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/form" {
			breaks.Store("/api/login")
		}
		w.Header().Set("Content-Length", "1000")
		_, _ = io.WriteString(w, `{"data":`)
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	})
	act := loginActor("alice", "alice", pass)
	act.Config.Login.Path, act.Config.Login.Format, act.Config.Login.TokenPointer = "/api/login", "json", "/data/tokens/0/a~1b"
	act.Config.Login.CSRFPath, act.Config.Login.CSRFField = "/form", "_csrf"
	r := startRig(t, appPolicy(t, a, act), hooks{tune: func(p *proxy) { p.keepTick = time.Hour }}).ready()
	if e := r.auth("alice"); e.State != dast.AuthOK || breaks.Load() != "" {
		t.Fatalf("%+v", e)
	}
	n := a.logins
	c := r.client("scenario+alice")
	a.extra = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }
	breaks.Store("/me")
	get(t, c, a.URL+"/always-401") // makes the proxy look
	if got := get(t, c, a.URL+"/private"); got.body != "for alice" || a.logins != n || breaks.Load() != "" {
		t.Errorf("%+v after %d logins", got, a.logins-n)
	}

	var issued atomic.Int32
	target := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" && issued.Add(1) == 1 {
			w.Header().Set("Content-Length", "1000")
		}
		_, _ = io.WriteString(w, `{"access_token":"issued-token-number-1"}`)
	})
	p := testPolicy(t, target.URL)
	p.Actors = []dast.EgressActor{{Name: "oauth", Kind: dast.CredOAuth2, Config: dast.CredentialConfig{TokenPath: "/token"}, Secret: dast.CredentialSecret{ClientID: "x", ClientSecret: secret()}}}
	if e := startRig(t, p, hooks{}).ready().auth("oauth"); e.State != dast.AuthOK {
		t.Errorf("%+v", e)
	}
}

// Whether the check means anything must be known before it is believed.
func TestOpenCheckIsAskedAgain(t *testing.T) {
	down := func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) }
	breaks := func(w http.ResponseWriter) {
		w.Header().Set("Content-Length", "1000")
		_, _ = io.WriteString(w, "<html>")
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}
	encoded := func(w http.ResponseWriter) {
		w.Header().Set("Content-Encoding", "br")
		_, _ = io.WriteString(w, "whatever")
	}
	for name, c := range map[string]struct {
		fails int32
		fail  func(http.ResponseWriter)
		want  error
	}{
		"cold": {1, down, errCheckOpen}, "slow": {signInTries, down, errNoAnswer}, "dead": {1 << 30, down, errNoAnswer},
		"breaks off": {1, breaks, errCheckOpen}, "breaks off always": {1 << 30, breaks, errNoAnswer}, "unreadable": {1, encoded, errCheckOpen},
	} {
		var n atomic.Int32
		target := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/me" && n.Add(1) <= c.fails {
				c.fail(w)
			}
			_, _ = io.WriteString(w, "welcome")
		})
		target.Config.ErrorLog = log.New(io.Discard, "", 0)
		p := testPolicy(t, target.URL)
		p.AuthCheck = &dast.AuthCheck{Path: "/me", Status: 200, BodyContains: "welcome"}
		p.Actors = []dast.EgressActor{{Name: "alice", Kind: dast.CredBearer, Secret: dast.CredentialSecret{Value: "not" + secret()}}}
		r := startRig(t, p, hooks{}).ready()
		if e := r.auth("alice"); e.State != dast.AuthFailed || e.Reason != c.want.Error() {
			t.Errorf("%s: %+v", name, e)
		}
	}
}

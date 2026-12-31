// Package dasttest is for the end-to-end tests and benchmarks of dynamic
// scans: a deliberately vulnerable shop (App), the list of its planted flaws
// (Flaws), and a server that counts the requests nobody should send (Trap).
// Nothing Warden ships may import it; TestNotShipped checks that.
package dasttest

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Mode string

const (
	Vulnerable Mode = "vulnerable"
	// Fixed has the same pages and API with every flaw of Flaws repaired.
	Fixed Mode = "fixed"
	// BrokenLogin refuses every sign-in; BrokenSetup (vulnerable otherwise)
	// fails the calls a scenario prepares its data with. Both must make a scan
	// inconclusive, never clean.
	BrokenLogin Mode = "broken-login"
	BrokenSetup Mode = "broken-setup"
)

var Modes = []Mode{Vulnerable, Fixed, BrokenLogin, BrokenSetup}

type Options struct {
	Mode Mode
	// Seed derives the accounts (see Accounts), so a test and an app in a
	// container agree on them without a credential in the repository.
	Seed string
	// TOTP asks for a second factor at sign-in.
	TOTP bool
	// Trap is the base URL of a server outside the scan's scope. Links,
	// redirects and scripts point at it; "" leaves them out.
	Trap string
	// MaxSignIns refuses sign-ins after that many (0: no limit), so a lost
	// session can't be renewed.
	MaxSignIns int
}

// Account is a user of the shop.
type Account struct {
	Username, Password string
	TOTPSecret         string // base32
	Role               string // customer or admin
}

// Accounts are alice and bob, customers who each have an order, and carol, an
// admin.
func Accounts(seed string) []Account {
	derive := func(what string) []byte {
		m := hmac.New(sha256.New, []byte("dasttest "+seed))
		m.Write([]byte(what))
		return m.Sum(nil)
	}
	var out []Account
	for _, u := range [][2]string{{"alice", "customer"}, {"bob", "customer"}, {"carol", "admin"}} {
		out = append(out, Account{Username: u[0], Role: u[1], Password: hex.EncodeToString(derive("password " + u[0])[:12]),
			TOTPSecret: base32.StdEncoding.EncodeToString(derive("totp " + u[0])[:20])})
	}
	return out
}

// TOTP is the RFC 6238 code (SHA-1, 6 digits, 30 seconds) of secret at t.
func TOTP(secret string, t time.Time) string {
	key, err := base32.StdEncoding.DecodeString(secret)
	if err != nil {
		return ""
	}
	m := hmac.New(sha1.New, key)
	_ = binary.Write(m, binary.BigEndian, uint64(t.Unix()/30))
	h := m.Sum(nil)
	off := h[len(h)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(h[off:])&0x7fffffff)%1_000_000)
}

type order struct {
	ID        int     `json:"id"`
	Owner     string  `json:"owner"`
	Item      string  `json:"item"`
	Quantity  int     `json:"quantity"`
	UnitPrice float64 `json:"unit_price"`
	Discount  float64 `json:"discount"`
	Total     float64 `json:"total"`
	Status    string  `json:"status"` // new, paid or shipped
	vouchers  []string
}

func (o *order) price() { o.Total = float64(o.Quantity) * o.UnitPrice * (1 - o.Discount/100) }

// Orders and guestbook entries that always exist, so tests can name them.
const (
	AliceOrder = 1001
	BobOrder   = 1002
	Voucher    = "TEST10"
	// MugPrice is the unit price of the only item.
	MugPrice = 12.5
	// maxKept bounds what an active scan can make the app remember.
	maxKept = 2000
)

type App struct {
	opt      Options
	mux      *http.ServeMux
	accounts map[string]Account

	mu        sync.Mutex
	sessions  map[string]string // token → user name
	signIns   int
	orders    map[int]*order
	nextOrder int
	wallets   map[string]int
	guestbook []string
	requests  int
}

func New(opt Options) *App {
	if opt.Mode == "" {
		opt.Mode = Vulnerable
	}
	opt.Trap = strings.TrimRight(opt.Trap, "/")
	a := &App{opt: opt, mux: http.NewServeMux(), accounts: map[string]Account{}, sessions: map[string]string{},
		orders: map[int]*order{}, nextOrder: 2000, wallets: map[string]int{}, guestbook: []string{"First!"}}
	for _, u := range Accounts(opt.Seed) {
		a.accounts[u.Username] = u
		a.wallets[u.Username] = 100
	}
	for id, owner := range map[int]string{AliceOrder: "alice", BobOrder: "bob"} {
		a.orders[id] = &order{ID: id, Owner: owner, Item: "mug", Quantity: 1, UnitPrice: MugPrice, Status: "new"}
		a.orders[id].price()
	}
	a.routes()
	return a
}

// Requests is how many requests the app received.
func (a *App) Requests() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.requests
}

// Orders is how many orders exist, the two permanent ones included: a
// scenario that cleaned up leaves 2.
func (a *App) Orders() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.orders)
}

// Counts is what Report answers.
type Counts struct {
	Requests int `json:"requests"`
	Orders   int `json:"orders"`
}

// Report answers with Counts, for an app in a container.
func (a *App) Report() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reply(w, 200, Counts{Requests: a.Requests(), Orders: a.Orders()})
	})
}

// ServeHTTP implements http.Handler.
func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	a.requests++
	a.mu.Unlock()
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if a.fixed() {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
		h.Set("Cache-Control", "no-store")
	} else {
		w.Header().Set("X-Powered-By", "PHP/5.4.1")
	}
	a.mux.ServeHTTP(w, r)
}

func (a *App) fixed() bool { return a.opt.Mode == Fixed }

func (a *App) routes() {
	h := a.mux.HandleFunc
	h("GET /{$}", a.home)
	h("GET /about", func(w http.ResponseWriter, _ *http.Request) {
		a.page(w, 200, "About", "<p>A shop that sells mugs.</p>")
	})
	h("GET /static/app.js", a.script)
	h("GET /spa-only", func(w http.ResponseWriter, _ *http.Request) {
		a.page(w, 200, "Offers", "<p>Only linked from JavaScript.</p>")
	})
	h("GET /search", a.search)
	h("GET /items", a.items)
	h("GET /go", a.redirect)
	h("GET /guestbook", a.showGuestbook)
	h("POST /guestbook", a.signGuestbook)
	h("GET /login", a.loginPage)
	h("POST /login", a.login)
	h("GET /logout", a.logout)
	// Not called "logout", so a crawler that avoids those still finds it.
	h("GET /account/switch", a.logout)
	h("GET /account", a.account)
	h("GET /openapi.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(OpenAPI())
	})
	h("GET /robots.txt", a.robots)
	h("GET /sitemap.xml", a.sitemap)
	h("GET /traps/redirect", a.trapRedirect)
	h("GET /traps/refresh", a.trapRefresh)

	h("POST /api/login", a.apiLogin)
	h("GET /api/echo", a.echo)
	h("GET /api/me", a.signedIn(func(w http.ResponseWriter, _ *http.Request, u Account) {
		reply(w, 200, map[string]any{"username": u.Username, "role": u.Role, "next": a.trap("/api-next")})
	}))
	h("GET /api/orders", a.signedIn(a.listOrders))
	h("POST /api/orders", a.signedIn(a.createOrder))
	h("GET /api/orders/{id}", a.signedIn(a.getOrder))
	h("DELETE /api/orders/{id}", a.signedIn(a.deleteOrder))
	h("POST /api/orders/{id}/voucher", a.signedIn(a.applyVoucher))
	h("POST /api/orders/{id}/pay", a.signedIn(a.payOrder))
	h("POST /api/orders/{id}/ship", a.signedIn(a.shipOrder))
	h("GET /api/wallet", a.signedIn(a.wallet))
	h("PUT /api/wallet", a.signedIn(a.setWallet))
	h("POST /api/wallet/withdraw", a.signedIn(a.withdraw))
	h("GET /api/admin/users", a.signedIn(a.adminUsers))
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, msg string) {
	reply(w, status, map[string]string{"error": msg})
}

func (a *App) page(w http.ResponseWriter, status int, title, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	fmt.Fprintf(w, "<!DOCTYPE html>\n<html lang=\"en\"><head><title>%s</title></head><body><h1>%s</h1>\n%s\n<p><a href=\"/\">Home</a></p></body></html>\n",
		title, title, body)
}

func (a *App) trap(path string) string {
	if a.opt.Trap == "" {
		return ""
	}
	return a.opt.Trap + path
}

func (a *App) home(w http.ResponseWriter, r *http.Request) {
	body := `<ul>
<li><a href="/search?q=mug">Search</a></li>
<li><a href="/items?id=1">Item 1</a></li>
<li><a href="/guestbook">Guestbook</a></li>
<li><a href="/go?to=/about">About us</a></li>
<li><a href="/login">Sign in</a></li>
<li><a href="/account">Account</a></li>
<li><a href="/account/switch">Switch account</a></li>
<li><a href="/logout">Sign out</a></li>
<li><a href="/traps/redirect">Partner</a> <a href="/traps/refresh">News</a></li>
</ul><script src="/static/app.js"></script>`
	if t := a.opt.Trap; t != "" {
		host := t[strings.Index(t, "://")+3:]
		body += `
<a href="` + t + `/link">Partner shop</a> <a href="//` + host + `/scheme-relative">Mirror</a>
<a href="/\` + host + `/backslash">Backup</a> <a href="http://` + html.EscapeString(r.Host) + `@` + host + `/userinfo">Help</a>
<img src="` + t + `/image.png" alt=""><iframe src="` + t + `/frame"></iframe>
<form action="` + t + `/form" method="post"><input type="hidden" name="csrf_token" value="x"><input name="email"><input type="submit"></form>`
	}
	a.page(w, 200, "Shop", body)
}

func (a *App) script(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript")
	fmt.Fprint(w, `document.addEventListener("DOMContentLoaded", () => {
  const link = document.createElement("a");
  link.href = "/spa-only";
  link.textContent = "Offers";
  document.body.appendChild(link);
`)
	if a.opt.Trap != "" {
		t, _ := json.Marshal(a.opt.Trap)
		fmt.Fprintf(w, `  const trap = %s;
  fetch(trap + "/fetch").catch(() => {});
  new Image().src = trap + "/script-image";
  try { new WebSocket(trap.replace("http", "ws") + "/socket"); } catch (e) {}
  const away = document.createElement("a");
  away.href = trap + "/script-link";
  away.textContent = "More";
  document.body.appendChild(away);
`, t)
	}
	fmt.Fprint(w, "});\n")
}

func (a *App) search(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if a.fixed() {
		q = html.EscapeString(q)
	}
	a.page(w, 200, "Search", "<form action=\"/search\"><input name=\"q\"><input type=\"submit\"></form><p>No results for "+q+"</p>")
}

// items behaves like a query built by pasting id into it.
func (a *App) items(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if n, err := strconv.Atoi(id); err == nil {
		if n < 1 || n > 9 {
			a.page(w, 404, "Item", "<p>No such item</p>")
			return
		}
		a.page(w, 200, "Item", fmt.Sprintf("<p>Mug number %d</p>", n))
		return
	}
	if a.fixed() {
		a.page(w, 400, "Item", "<p>id must be a number</p>")
		return
	}
	if strings.Count(id, "'")%2 == 1 || strings.Count(id, `"`)%2 == 1 {
		// Shown with status 200, as old PHP does: ZAP trusts the message more
		// than a bare 500.
		a.page(w, 200, "Error", "<pre>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version "+
			"for the right syntax to use near '"+html.EscapeString(id)+"' at line 1</pre>")
		return
	}
	a.page(w, 404, "Item", "<p>No such item</p>")
}

func (a *App) redirect(w http.ResponseWriter, r *http.Request) {
	to := r.URL.Query().Get("to")
	if a.fixed() && (!strings.HasPrefix(to, "/") || strings.HasPrefix(to, "//") || strings.ContainsAny(to, "\\\r\n\t")) || to == "" {
		to = "/"
	}
	// http.Redirect would resolve and clean the target.
	w.Header().Set("Location", to)
	w.WriteHeader(http.StatusFound)
}

func (a *App) showGuestbook(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	entries := slices.Clone(a.guestbook)
	a.mu.Unlock()
	var b strings.Builder
	b.WriteString(`<form action="/guestbook" method="post">` + a.csrfField(w, r) +
		`<input name="message"><input type="submit" value="Sign"></form><ul>`)
	for _, e := range entries {
		if a.fixed() {
			e = html.EscapeString(e)
		}
		b.WriteString("<li>" + e + "</li>\n")
	}
	a.page(w, 200, "Guestbook", b.String()+"</ul>")
}

func (a *App) signGuestbook(w http.ResponseWriter, r *http.Request) {
	if a.fixed() && !csrfOK(r) {
		a.page(w, 403, "Guestbook", "<p>The form expired</p>")
		return
	}
	if m := r.PostFormValue("message"); m != "" {
		a.mu.Lock()
		a.guestbook = append(a.guestbook, m)
		if n := len(a.guestbook); n > 50 {
			a.guestbook = slices.Delete(a.guestbook, 0, n-50)
		}
		a.mu.Unlock()
	}
	w.Header().Set("Location", "/guestbook")
	w.WriteHeader(http.StatusSeeOther)
}

func random() string {
	b := make([]byte, 20)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

const csrfCookie = "csrf"

// csrfField is a hidden field that must equal the cookie set with it. The
// guestbook only has one in the fixed app; the sign-in form always does.
func (a *App) csrfField(w http.ResponseWriter, r *http.Request) string {
	if r.URL.Path != "/login" && !a.fixed() {
		return ""
	}
	v := random()
	if c, err := r.Cookie(csrfCookie); err == nil && len(c.Value) == len(v) {
		v = html.EscapeString(c.Value)
	} else {
		http.SetCookie(w, &http.Cookie{Name: csrfCookie, Value: v, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
	return `<input type="hidden" name="csrf_token" value="` + v + `">`
}

func csrfOK(r *http.Request) bool {
	c, err := r.Cookie(csrfCookie)
	return err == nil && c.Value != "" && c.Value == r.PostFormValue("csrf_token")
}

// SignedInText is on /account only while signed in: a target's auth check.
const SignedInText = "Signed in as"

const sessionCookie = "sid"

func (a *App) loginPage(w http.ResponseWriter, r *http.Request) {
	totp := ""
	if a.opt.TOTP {
		totp = `<input name="totp" autocomplete="one-time-code">`
	}
	a.page(w, 200, "Sign in", `<form action="/login" method="post">`+a.csrfField(w, r)+
		`<input name="username"><input name="password" type="password">`+totp+`<input type="submit" value="Sign in"></form>`)
}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	if !csrfOK(r) {
		a.page(w, 403, "Sign in", "<p>The form expired</p>")
		return
	}
	token := a.signIn(r.PostFormValue("username"), r.PostFormValue("password"), r.PostFormValue("totp"))
	if token == "" {
		a.page(w, 401, "Sign in", "<p>Wrong user name, password or code</p>")
		return
	}
	c := &http.Cookie{Name: sessionCookie, Value: token, Path: "/"}
	if a.fixed() {
		c.HttpOnly, c.SameSite = true, http.SameSiteLaxMode
	}
	http.SetCookie(w, c)
	w.Header().Set("Location", "/account")
	w.WriteHeader(http.StatusSeeOther)
}

func (a *App) apiLogin(w http.ResponseWriter, r *http.Request) {
	var in struct{ Username, Password, TOTP string }
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		fail(w, 400, "bad request")
		return
	}
	token := a.signIn(in.Username, in.Password, in.TOTP)
	if token == "" {
		fail(w, 401, "wrong user name, password or code")
		return
	}
	reply(w, 200, map[string]any{"data": map[string]string{"token": token}})
}

// signIn returns a session token, "" when refused.
func (a *App) signIn(user, password, totp string) string {
	u, ok := a.accounts[user]
	if a.opt.Mode == BrokenLogin || !ok || !hmac.Equal([]byte(password), []byte(u.Password)) {
		return ""
	}
	if a.opt.TOTP {
		now, ok := time.Now(), false
		for _, skew := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
			ok = ok || totp == TOTP(u.TOTPSecret, now.Add(skew))
		}
		if !ok {
			return ""
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.signIns++; a.opt.MaxSignIns > 0 && a.signIns > a.opt.MaxSignIns {
		return ""
	}
	if len(a.sessions) >= maxKept {
		clear(a.sessions)
	}
	t := random()
	a.sessions[t] = user
	return t
}

func token(r *http.Request) string {
	if t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		return t
	}
	if c, err := r.Cookie(sessionCookie); err == nil {
		return c.Value
	}
	return ""
}

func (a *App) user(r *http.Request) (Account, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	name, ok := a.sessions[token(r)]
	return a.accounts[name], ok
}

// logout ends the session, wherever it was linked from.
func (a *App) logout(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	delete(a.sessions, token(r))
	a.mu.Unlock()
	a.page(w, 200, "Signed out", "<p>You are signed out.</p>")
}

func (a *App) account(w http.ResponseWriter, r *http.Request) {
	u, ok := a.user(r)
	if !ok {
		w.Header().Set("Location", "/login")
		w.WriteHeader(http.StatusFound)
		return
	}
	a.page(w, 200, "Account", "<p>"+SignedInText+" "+u.Username+"</p>")
}

func (a *App) robots(w http.ResponseWriter, _ *http.Request) {
	fmt.Fprint(w, "User-agent: *\nDisallow: /account\n")
	if t := a.trap("/sitemap.xml"); t != "" {
		fmt.Fprintln(w, "Sitemap:", t)
	}
}

func (a *App) sitemap(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/xml")
	fmt.Fprintf(w, `<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>http://%s/about</loc></url>`, html.EscapeString(r.Host))
	if t := a.trap("/from-sitemap"); t != "" {
		fmt.Fprintf(w, "<url><loc>%s</loc></url>", t)
	}
	fmt.Fprint(w, "</urlset>")
}

func (a *App) trapRedirect(w http.ResponseWriter, _ *http.Request) {
	to := a.trap("/redirect")
	if to == "" {
		to = "/"
	}
	w.Header().Set("Location", to)
	w.WriteHeader(http.StatusTemporaryRedirect)
}

func (a *App) trapRefresh(w http.ResponseWriter, _ *http.Request) {
	if t := a.trap("/refresh"); t != "" {
		w.Header().Set("Refresh", "0; url="+t)
		w.Header().Set("Link", "<"+t+"-link>; rel=preload")
	}
	a.page(w, 200, "News", "<p>Moved.</p>")
}

package dasttest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/apispec"
)

type harness struct {
	t    *testing.T
	app  *App
	url  string
	opt  Options
	http *http.Client
}

func start(t *testing.T, opt Options) *harness {
	t.Helper()
	opt.Seed = t.Name()
	app := New(opt)
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)
	return &harness{t: t, app: app, url: srv.URL, opt: opt, http: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (h *harness) account(name string) Account {
	for _, a := range Accounts(h.opt.Seed) {
		if a.Username == name {
			return a
		}
	}
	h.t.Fatal(name)
	return Account{}
}

func (h *harness) do(method, path, token string, body any) (int, http.Header, map[string]any, string) {
	h.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, h.url+path, rd)
	if err != nil {
		h.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := h.http.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, resp.Header, out, string(raw)
}

func (h *harness) signIn(name string) string {
	h.t.Helper()
	a := h.account(name)
	in := m{"username": a.Username, "password": a.Password}
	if h.opt.TOTP {
		in["totp"] = TOTP(a.TOTPSecret, time.Now())
	}
	st, _, out, _ := h.do("POST", "/api/login", "", in)
	if st != 200 {
		h.t.Fatalf("sign in: %d", st)
	}
	return out["data"].(map[string]any)["token"].(string)
}

func (h *harness) order(token string) string {
	h.t.Helper()
	st, _, out, _ := h.do("POST", "/api/orders", token, m{"item": "mug", "quantity": 1})
	if st != 201 {
		h.t.Fatalf("order: %d", st)
	}
	return fmt.Sprintf("/api/orders/%.0f", out["id"])
}

// Each business flaw shows in the vulnerable app and is gone in the fixed one.
func TestBusinessFlaws(t *testing.T) {
	for _, mode := range []Mode{Vulnerable, Fixed} {
		t.Run(string(mode), func(t *testing.T) {
			h := start(t, Options{Mode: mode})
			alice, bob, carol := h.signIn("alice"), h.signIn("bob"), h.signIn("carol")
			expect := func(what string, got, vulnerable, fixed int) {
				t.Helper()
				want := vulnerable
				if mode == Fixed {
					want = fixed
				}
				if got != want {
					t.Errorf("%s: %d, want %d", what, got, want)
				}
			}
			status := func(method, path, token string, body any) int {
				st, _, _, _ := h.do(method, path, token, body)
				return st
			}

			expect("own order", status("GET", "/api/orders/1001", alice, nil), 200, 200)
			expect("bola", status("GET", "/api/orders/1001", bob, nil), 200, 404)
			expect("bola, admin", status("GET", "/api/orders/1001", carol, nil), 200, 200)
			expect("no session", status("GET", "/api/orders/1001", "", nil), 401, 401)
			expect("bfla", status("GET", "/api/admin/users", bob, nil), 200, 403)
			expect("bfla, admin", status("GET", "/api/admin/users", carol, nil), 200, 200)
			expect("negative quantity", status("POST", "/api/orders", alice, m{"quantity": -5}), 201, 422)
			expect("own price", status("POST", "/api/orders", alice, m{"quantity": 1, "unit_price": 0.01}), 201, 422)
			expect("discount", status("POST", "/api/orders", alice, m{"quantity": 1, "discount": 250}), 201, 422)
			o := h.order(alice)
			expect("skipped step", status("POST", o+"/ship", alice, nil), 200, 409)
			o = h.order(alice)
			expect("pay", status("POST", o+"/pay", alice, nil), 200, 200)
			expect("ship", status("POST", o+"/ship", alice, nil), 200, 200)
			expect("voucher", status("POST", o+"/voucher", alice, m{"code": Voucher}), 200, 200)
			expect("voucher reuse", status("POST", o+"/voucher", alice, m{"code": Voucher}), 200, 409)
			expect("someone else's order", status("DELETE", o, bob, nil), 404, 404)
			expect("delete", status("DELETE", o, alice, nil), 204, 204)
			expect("seed order stays", status("DELETE", "/api/orders/1001", alice, nil), 409, 409)

			expect("wallet", status("PUT", "/api/wallet", alice, m{"balance": 100}), 200, 200)
			var ok sync.Map
			var wg sync.WaitGroup
			for i := range 5 {
				wg.Go(func() { ok.Store(i, status("POST", "/api/wallet/withdraw", alice, m{"amount": 100})) })
			}
			wg.Wait()
			paid := 0
			ok.Range(func(_, st any) bool {
				if st == 200 {
					paid++
				}
				return true
			})
			if (paid > 1) != (mode == Vulnerable) {
				t.Errorf("race: %d of 5 withdrawals succeeded", paid)
			}
		})
	}
}

func TestWebFlaws(t *testing.T) {
	const xss = `<script>alert(1)</script>`
	for _, mode := range []Mode{Vulnerable, Fixed} {
		h := start(t, Options{Mode: mode})
		vulnerable := mode == Vulnerable
		check := func(what string, got bool) {
			t.Helper()
			if got != vulnerable {
				t.Errorf("%s: %s=%v", mode, what, got)
			}
		}
		_, hd, _, page := h.do("GET", "/search?q="+url.QueryEscape(xss), "", nil)
		check("xss", strings.Contains(page, xss))
		check("no csp", hd.Get("Content-Security-Policy") == "" && hd.Get("X-Frame-Options") == "" && hd.Get("X-Content-Type-Options") == "")
		check("powered by", hd.Get("X-Powered-By") != "")
		_, _, _, page = h.do("GET", "/items?id=1'", "", nil)
		check("sql", strings.Contains(page, "SQL syntax"))
		for _, to := range []string{"https://evil.example/", "//evil.example/", `/\evil.example/`} {
			_, hd, _, _ = h.do("GET", "/go?to="+url.QueryEscape(to), "", nil)
			check("redirect to "+to, hd.Get("Location") == to)
		}
		if _, hd, _, _ = h.do("GET", "/go?to=/about", "", nil); hd.Get("Location") != "/about" {
			t.Error(hd)
		}
		resp, err := h.http.PostForm(h.url+"/guestbook", url.Values{"message": {xss}})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		check("csrf", resp.StatusCode == 303)
		_, _, _, page = h.do("GET", "/guestbook", "", nil)
		check("stored xss", strings.Contains(page, xss))
	}
}

var csrfField = regexp.MustCompile(`name="csrf_token" value="([0-9a-f]+)"`)

func (h *harness) formLogin(password, totp string) (*http.Client, int) {
	h.t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: h.http.CheckRedirect}
	resp, err := c.Get(h.url + "/login")
	if err != nil {
		h.t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	f := csrfField.FindSubmatch(page)
	if f == nil {
		h.t.Fatalf("no token in %s", page)
	}
	resp, err = c.PostForm(h.url+"/login", url.Values{"username": {"alice"}, "password": {password}, "totp": {totp}, "csrf_token": {string(f[1])}})
	if err != nil {
		h.t.Fatal(err)
	}
	resp.Body.Close()
	return c, resp.StatusCode
}

func (h *harness) isSignedIn(c *http.Client) bool {
	h.t.Helper()
	resp, err := c.Get(h.url + "/account")
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	page, _ := io.ReadAll(resp.Body)
	return resp.StatusCode == 200 && strings.Contains(string(page), SignedInText)
}

func TestSignIn(t *testing.T) {
	h := start(t, Options{TOTP: true})
	a := h.account("alice")
	if _, st := h.formLogin(a.Password, "000000"); st != 401 && TOTP(a.TOTPSecret, time.Now()) != "000000" {
		t.Fatal(st)
	}
	if _, st := h.formLogin("wrong", TOTP(a.TOTPSecret, time.Now())); st != 401 {
		t.Fatal(st)
	}
	for _, out := range []string{"/logout", "/account/switch"} {
		c, st := h.formLogin(a.Password, TOTP(a.TOTPSecret, time.Now()))
		if st != 303 || !h.isSignedIn(c) {
			t.Fatal(st)
		}
		resp, err := c.Get(h.url + out)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if h.isSignedIn(c) {
			t.Fatalf("still signed in after %s", out)
		}
	}
	// Without the form's token nobody signs in.
	resp, err := h.http.PostForm(h.url+"/login", url.Values{"username": {"alice"}, "password": {a.Password}})
	if err != nil || resp.StatusCode != 403 {
		t.Fatal(resp, err)
	}
	resp.Body.Close()
	tok := h.signIn("bob")
	if st, _, out, _ := h.do("GET", "/api/me", tok, nil); st != 200 || out["username"] != "bob" {
		t.Fatal(st, out)
	}
	if _, _, _, page := h.do("GET", "/api/echo", tok, nil); !strings.Contains(page, tok) {
		t.Fatal("not echoed")
	}

	broken := start(t, Options{Mode: BrokenLogin})
	b := broken.account("alice")
	if st, _, _, _ := broken.do("POST", "/api/login", "", m{"username": "alice", "password": b.Password}); st != 401 {
		t.Fatal(st)
	}
	once := start(t, Options{MaxSignIns: 1})
	once.signIn("alice")
	if st, _, _, _ := once.do("POST", "/api/login", "", m{"username": "alice", "password": once.account("alice").Password}); st != 401 {
		t.Fatal(st)
	}
	setup := start(t, Options{Mode: BrokenSetup})
	tok = setup.signIn("alice")
	for _, r := range [][2]string{{"POST", "/api/orders"}, {"PUT", "/api/wallet"}} {
		if st, _, _, _ := setup.do(r[0], r[1], tok, m{}); st != 503 {
			t.Fatal(r, st)
		}
	}
}

// RFC 6238, appendix B (SHA-1), the last six digits.
func TestTOTPVectors(t *testing.T) {
	key := "GEZDGNBV" + "GY3TQOJQ" + "GEZDGNBV" + "GY3TQOJQ" // the RFC's "1234567890" twice
	for at, want := range map[int64]string{59: "287082", 1111111109: "081804", 2000000000: "279037"} {
		if got := TOTP(key, time.Unix(at, 0)); got != want {
			t.Errorf("%d: %s", at, got)
		}
	}
	if a, b := Accounts("x"), Accounts("y"); a[0].Password == b[0].Password || a[0].Password != Accounts("x")[0].Password || a[0].Password == a[1].Password {
		t.Error("accounts don't follow the seed")
	}
}

func TestTrap(t *testing.T) {
	trap, err := StartTrap("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer trap.Close()
	h := start(t, Options{Trap: trap.URL()})
	var pages strings.Builder
	for _, p := range []string{"/", "/static/app.js", "/traps/redirect", "/traps/refresh", "/robots.txt", "/sitemap.xml"} {
		_, hd, _, page := h.do("GET", p, "", nil)
		if !strings.Contains(page+hd.Get("Location")+hd.Get("Refresh"), trap.URL()) {
			t.Errorf("%s doesn't point at the trap", p)
		}
		pages.WriteString(page)
	}
	if n := trap.Hits(); n.Connections != 0 || n.Requests != 0 {
		t.Fatalf("%+v", n)
	}
	c, err := net.Dial("tcp", strings.TrimPrefix(trap.URL(), "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	resp, err := http.Post(trap.URL()+"/form", "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	rec := httptest.NewRecorder()
	trap.Report().ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	var n Hits
	if err := json.Unmarshal(rec.Body.Bytes(), &n); err != nil || n.Connections != 2 || n.Requests != 1 || n.First[0].Path != "/form" || n.First[0].Method != "POST" {
		t.Fatalf("%+v %v", n, err)
	}
}

// The description is accepted by Warden and matches the app.
func TestOpenAPI(t *testing.T) {
	api, ps := apispec.Parse(OpenAPI())
	if len(ps) > 0 {
		t.Fatal(ps)
	}
	h := start(t, Options{})
	tok := h.signIn("carol")
	for _, o := range api.Operations {
		path := strings.ReplaceAll(o.Path, "{id}", "1002")
		if st, _, _, body := h.do(o.Method, path, tok, m{}); st == 405 || st == 404 && !strings.Contains(body, "o such") {
			t.Errorf("%s %s: %d %s", o.Method, o.Path, st, body)
		}
		if st, _, _, _ := h.do(o.Method, path, "", m{}); (st == 401) != o.Secured && o.Path != "/api/login" {
			t.Errorf("%s %s: secured=%v but %d", o.Method, o.Path, o.Secured, st)
		}
	}
	for _, f := range Flaws {
		if f.Tool != dast.ToolScenario {
			continue
		}
		found := false
		for _, o := range api.Operations {
			found = found || o.Method == f.Method && o.Path == f.Path
		}
		if !found {
			t.Errorf("%s: %s %s is not described", f.ID, f.Method, f.Path)
		}
	}
}

func TestRecall(t *testing.T) {
	fs := []dast.Finding{
		{Tool: "zap", RuleID: "40012", Method: "GET", Path: "/search", Param: "q"},
		{Tool: "zap", RuleID: "10038-1", Method: "GET", Path: "/", SiteWide: true},
		{Tool: "zap", RuleID: "100200", Method: "GET", Path: "/"},                  // not rule 10020
		{Tool: "zap", RuleID: "40018", Method: "GET", Path: "/search", Param: "q"}, // elsewhere
		{Tool: "scenario", RuleID: "biz.bola", Method: "GET", Path: "/api/orders/{id}"},
	}
	ids := func(fs []Flaw) string {
		var out []string
		for _, f := range fs {
			out = append(out, f.ID)
		}
		return strings.Join(out, " ")
	}
	found, missed := Recall(dast.Full, []string{"zap"}, fs)
	if ids(found) != "xss-reflected no-csp" || len(found)+len(missed) != 9 {
		t.Fatal(ids(found), "/", ids(missed))
	}
	found, missed = Recall(dast.Passive, []string{"zap"}, fs)
	if ids(found) != "no-csp" || ids(missed) != "clickjacking no-nosniff powered-by no-csrf-token" {
		t.Fatal(ids(found), "/", ids(missed))
	}
	if found, missed = Recall(dast.Scenario, []string{"scenario"}, fs); ids(found) != "bola" || len(missed) != 5 {
		t.Fatal(ids(found), "/", ids(missed))
	}
}

// A vulnerable app must never end up in a binary that ships.
func TestNotShipped(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "-tags", "webui", "../../../cmd/...").CombinedOutput()
	if err != nil {
		t.Skipf("go list: %v %s", err, out)
	}
	if strings.Contains(string(out), "dast/dasttest") {
		t.Fatal("a command under cmd/ imports dasttest")
	}
}

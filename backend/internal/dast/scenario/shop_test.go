package scenario

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/engine"
)

// shop is a small web shop. bug plants one mistake, by the key of the example
// that finds it; broken makes the preparation of every example fail.
type shop struct {
	bug    string
	broken bool

	mu    sync.Mutex
	next  int
	items map[string]map[string]any // "/orders/7" → its fields
}

func newShop(bug string) *shop { return &shop{bug: bug, items: map[string]map[string]any{}} }

func (s *shop) left() (out []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.items {
		out = append(out, k)
	}
	return out
}

func (s *shop) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	actor := r.Header.Get("X-Actor") // set by the fake proxy
	reply := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	refuse := func(status int) { reply(status, map[string]any{"error": http.StatusText(status)}) }
	if actor == "" {
		refuse(401)
		return
	}
	var in map[string]any
	_ = json.NewDecoder(r.Body).Decode(&in)
	seg := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	kind := "/" + seg[0]
	if seg[0] == "admin" {
		if actor != "admin" && (s.bug != "admin-only" || r.Method != "POST") {
			refuse(403)
			return
		}
		kind, seg = "/admin/"+seg[1], seg[1:]
	}
	s.mu.Lock()
	if r.Method == "POST" && len(seg) == 1 {
		defer s.mu.Unlock()
		if s.broken {
			refuse(422)
			return
		}
		s.next++
		id := fmt.Sprint(s.next)
		if c, ok := in["code"].(string); ok {
			id = c
		}
		it := map[string]any{"id": id, "owner": actor, "total": 0.0, "state": "unpaid"}
		for k, v := range in {
			it[k] = v
		}
		s.items[kind+"/"+id] = it
		reply(201, it)
		return
	}
	it := s.items[kind+"/"+seg[1]]
	if it == nil || it["owner"] != actor && actor != "admin" && s.bug != "order-access" {
		s.mu.Unlock()
		refuse(404)
		return
	}
	switch op := strings.Join(append([]string{r.Method}, seg[2:]...), " "); op {
	case "GET":
		reply(200, it)
	case "DELETE":
		delete(s.items, kind+"/"+seg[1])
		w.WriteHeader(204)
	case "POST items":
		q := in["quantity"].(float64)
		if q <= 0 && s.bug != "negative-quantity" {
			refuse(422)
			break
		}
		it["total"] = it["total"].(float64) + q*9.99
		reply(200, it)
	case "POST ship":
		if it["state"] != "paid" && s.bug != "ship-unpaid" {
			refuse(409)
			break
		}
		it["state"] = "shipped"
		reply(200, it)
	case "POST voucher":
		if it["used"] == true && s.bug != "voucher-once" {
			refuse(409)
			break
		}
		it["used"] = true
		reply(200, it)
	case "POST withdrawals":
		amount := in["amount"].(float64)
		if it["balance"].(float64) < amount {
			refuse(409)
			break
		}
		if s.bug == "withdraw-race" { // time of check, time of use
			s.mu.Unlock()
			time.Sleep(100 * time.Millisecond)
			s.mu.Lock()
		}
		it["balance"] = it["balance"].(float64) - amount
		reply(200, it)
	default:
		refuse(405)
	}
	s.mu.Unlock()
}

// seen is a request as it reached the proxy.
type seen struct{ actor, method, uri, conn, body string }

// fakeProxy forwards to a handler what a client with the token sends, as the
// actor in its user name.
type fakeProxy struct {
	*httptest.Server
	token  string
	refuse func(r *http.Request) string // the proxy's own refusal, if not ""
	mu     sync.Mutex
	log    []seen
}

func newFakeProxy(t *testing.T, target http.Handler) *fakeProxy {
	p := &fakeProxy{token: strings.Repeat("t0k", 9)}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := proxyAuth(r)
		tool, actor, named := strings.Cut(user, "+")
		if !ok || pass != p.token || tool != "scenario" || !named {
			w.WriteHeader(407)
			return
		}
		b, _ := io.ReadAll(r.Body)
		p.mu.Lock()
		p.log = append(p.log, seen{actor, r.Method, r.RequestURI, r.RemoteAddr, string(b)})
		p.mu.Unlock()
		if p.refuse != nil {
			if why := p.refuse(r); why != "" {
				w.Header().Set(dast.ProxyErrorHeader, why)
				w.WriteHeader(403)
				return
			}
		}
		r.Body = io.NopCloser(strings.NewReader(string(b)))
		r.Header.Del("Proxy-Authorization")
		if actor != dast.Anonymous {
			r.Header.Set("X-Actor", actor)
		}
		target.ServeHTTP(w, r)
	}))
	t.Cleanup(p.Close)
	return p
}

func proxyAuth(r *http.Request) (user, pass string, ok bool) {
	c := *r
	c.Header = http.Header{"Authorization": r.Header["Proxy-Authorization"]}
	return c.BasicAuth()
}

func (p *fakeProxy) requests() []seen {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]seen(nil), p.log...)
}

// input is a scan of a host that has no address: only the proxy leads to it.
func (p *fakeProxy) input(bodies ...[]byte) engine.Input {
	in := engine.Input{
		Origin: dast.Origin{Scheme: "http", Host: "shop.invalid", Port: 80}, Profile: dast.Scenario,
		Config: dast.DefaultConfig(), ProxyAddr: p.Listener.Addr().String(), ProxyToken: p.token, Minutes: 1,
	}
	for _, b := range bodies {
		info, _ := Parse(b)
		in.Scenarios = append(in.Scenarios, engine.Scenario{Key: info.Key, Version: 3, Body: info.Canonical})
	}
	return in
}

// scan runs the tool end to end but for the sandbox.
func scan(t *testing.T, ctx context.Context, in engine.Input) (engine.Output, []byte) {
	t.Helper()
	src, out := t.TempDir(), t.TempDir()
	files, err := Tool{}.Files(in)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range files {
		writeFile(t, src+"/"+name, b)
	}
	var stderr strings.Builder
	if code := Main(ctx, src, out, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	o, err := Tool{}.Parse(t.Context(), out+"/"+Tool{}.Spec(in).SarifName, in)
	if err != nil {
		t.Fatal(err)
	}
	return o, readFile(t, out+"/scenario.json")
}

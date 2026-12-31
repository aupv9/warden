package dast

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestParseBaseURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://Shop.Example.com":      "https://shop.example.com",
		"https://shop.example.com:443/": "https://shop.example.com",
		"http://shop.example.com:8080":  "http://shop.example.com:8080",
		"http://10.1.2.3":               "http://10.1.2.3",
		"https://[2606:4700::1]:8443":   "https://[2606:4700::1]:8443",
	} {
		o, err := ParseBaseURL(in)
		if err != nil || o.String() != want {
			t.Errorf("%s: %v %v", in, o, err)
		}
	}
	for _, in := range []string{
		"", "shop.example.com", "ftp://a.example", "https://a.example/x", "https://a.example/?q", "https://a.example?", "https://a.example#",
		"https://u:p@a.example", "https://a.example\\@b.example", "https://a.example:", "https://a.example:0", "https://a.example:99999",
		"http://2130706433", "http://127.1", "http://0x7f.1", "http://0177.0.0.1", "http://[::ffff:127.0.0.1]", "http://[fe80::1%25eth0]",
		"https://a_b.example", "https://bücher.example", "https://a..example", "https://a.example.", "https://a.example /", "https:a.example",
	} {
		if o, err := ParseBaseURL(in); err == nil {
			t.Errorf("accepted %q as %v", in, o)
		}
	}
}

func TestScope(t *testing.T) {
	s := Scope{Include: []string{"/shop"}, Exclude: []string{"/shop/admin", "/shop/logout"}, Methods: []string{"GET"}}
	for _, p := range []string{"/shop", "/shop/", "/shop/a%20b", "/shop/administrator", "/shop/100%", "/shop/x;v=1", "/shop/%C3%A0%E0%A4%85%F0%9F%98%80", "/shop/%upper",
		// GBK, KOI8-R and windows-1251.
		"/shop/%C0%B4%D7%D4", "/shop/%C0%AE", "/shop/%C1%CE%CE%C1", "/shop/%C1", "/shop/%C0/x", "/shop/%C0%80", "/shop/%E0%E4%EC%E8%ED"} {
		if !s.Allows("GET", p) {
			t.Errorf("refused %s", p)
		}
	}
	for _, p := range []string{
		"", "shop", "/", "/shopping", "/shop/../x", "/shop/%2e%2e/x", "/shop/%252e%252e/x", "/shop/..%2fx", "/shop/..\\x", "/shop/..%5cx",
		"/shop/admin", "/shop/Admin/x", "/shop/%61dmin", "/shop/%2561dmin", "/shop//admin", "/shop/./admin", "/shop/x/../admin",
		"/shop/admin;x=1/y", "/shop/a;/../admin", "/shop/%00", "/shop/%25252525252561",
		"/shop/x%/%2e%2e/admin", "/shop/%zz/%61dmin/../../admin", "/shop/admin%3fx", "/shop/admin%23x", "/shop/admin.", "/shop/admin%20/x", "/shop/%zz%00",
		// As IIS decodes them, and as lenient UTF-8 decoders do.
		"/shop/%u0061dmin", "/shop/%U0061dmin", "/shop/%25u0061dmin", "/shop/%u002e%u002e/x", "/shop%u002f..%u002fadmin",
		"/shop/%c0%ae%c0%ae/x", "/shop/%25c0%25ae./x", "/shop/%c1%a1dmin", "/shop/%c0%2f../x", "/shop/%e0%80%ae./x", "/shop/%f0%80%80%ae./x", "/shop/%fc%80%80%80%80%ae./x",
		"/shop/%c1%81dmin", "/shop/%c1!dmin", "/shop/admin%c0%80x", "/shop/%c0%a5%36%31dmin", "/shop/%c0%a5c0%ae./x",
		// "\\" is a character to most servers, so these go up further than they seem to.
		`/shop/a\b/../../x`, `/shop/a\b/%2e%2e/%2e%2e/x`, `/shop/a%5cb/%2e%2e/%2e%2e/x`, `/shop/a\b/c/../../admin`, `/shop/%2e%2e/shop\`,
		// By RFC 3986, ".." removes the empty segment between two slashes.
		"/shop/y/../admin//../x", "/shop/y/%2e%2e/admin//%2e%2e/x", "/shop/y/../admin//..;/x",
		// What one decoder takes for "/", and so another level, is two odd bytes to another.
		"/shop/a%c0%af/%e0%80%ae%e0%80%ae/%e0%80%ae./x", "/shop/a%e0%80%afb/%c0%ae./%c0%ae./x", "/shop/%c1/..%c0%af../x", "/shop/a%c0%a52fb/%252e%252e/%252e%252e/x",
	} {
		if s.Allows("GET", p) {
			t.Errorf("allowed %s", p)
		}
	}
	root := Scope{Include: []string{"/"}, Exclude: []string{"/admin"}, Methods: []string{"GET"}}
	for _, p := range []string{"//h/admin", "/\\h/admin", "//admin", "/%2fh/admin"} {
		if root.Path(p) {
			t.Errorf("allowed %s", p)
		}
	}
	if s.Allows("POST", "/shop") || s.Allows("get", "/shop") {
		t.Error("method not checked")
	}
	if got := (Config{IncludePaths: []string{"/"}, Methods: []string{"POST"}}).Scope(Passive); got.Allows("POST", "/") || !got.Allows("GET", "/") {
		t.Error("a passive scan may only read")
	}
}

func TestOverrideName(t *testing.T) {
	for _, n := range []string{
		"_method", "_METHOD", ".method", " _method", "[_method]", "%5fmethod", "%u005fmethod", "_method%00x", "+_method", `_me\thod`, `"_method"`,
		"G-Http-Method-Override", "http_method_override", "X-HTTP-Method-Override", "x_http_method_override", "X-HTTP-Method", "X-Method-Override", "X-MethodOverride", "X-HttpMethod-Override", "X-Original-Method", "X-Forwarded-Method",
		"X-Original-URL", "X-Rewrite-Url", "x.original.uri", "X_Rewrite_Uri", "X-Override-URL", "X-Forwarded-Uri", "X-Forwarded-Path", "X-Proxy-Url", "X-HTTP-DestinationURL",
	} {
		if !OverrideName(n) {
			t.Errorf("%q overrides", n)
		}
	}
	for _, n := range []string{
		"", "method", "payment_method", "x_method", "x-payment-method", "_methods", "user[_method]", "url", "path", "Authorization", "X-Api-Key", "X-Auth-Token", "X-HTTP-Security-Token",
		"X-Requested-With", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Original-Name", "X-Callback-Url",
	} {
		if OverrideName(n) {
			t.Errorf("%q doesn't override", n)
		}
	}
}

// What Warden itself requests may be anywhere but under an exclusion.
func TestExcludedPath(t *testing.T) {
	for p, want := range map[string]bool{
		"/login": false, "/administrator": false, "/admin": true, "/Admin/purge": true, "/x/../admin": true, "/%61dmin/x": true, "/%u0061dmin": true, "/admin;x": true, "": true, "/%00": true,
	} {
		if got := ExcludedPath([]string{"/logout", "/admin/"}, p); got != want {
			t.Errorf("%s: %v", p, got)
		}
	}
	if ExcludedPath(nil, "/admin") {
		t.Error("nothing was excluded")
	}
}

// Whatever spelling the server might read as an excluded path is one; a path
// that is merely not included isn't.
func TestExcludedPathSpellings(t *testing.T) {
	ex := []string{"/admin", "/api/reset"}
	for p, want := range map[string]bool{
		"/admin": true, "/admin/purge": true, "/ADMIN/purge": true, "/admin/": true, "/api/reset": true,
		"/a/../admin": true, "/%61dmin": true, "//admin": true, "/admin;x": true, "": true,
		"/login": false, "/administrator": false, "/api/session": false,
	} {
		if got := ExcludedPath(ex, p); got != want {
			t.Errorf("%q: %v", p, got)
		}
	}
	if ExcludedPath(nil, "/login") {
		t.Error("nothing is excluded")
	}
}

// Refused only when no value of the placeholders could be in scope.
func TestScopeTemplate(t *testing.T) {
	s := Scope{Include: []string{"/api/v1", "/health"}, Exclude: []string{"/api/v1/admin"}}
	for p, want := range map[string]bool{
		"/api/v1": true, "/api/v1/x": true, "/health": true, "/api/v1/{id}": true, "/api/{v}/x": true, "/{a}/{b}/x": true, "/{x}": true, "/api/v1/a-{n}.json": true,
		"/api/v1/{id}/admin": true, "/api/{v}": true,
		"/": false, "/api": false, "/api/v2/x": false, "/api/v2/{id}": false, "/login/{x}": false, "/healthy/{x}": false,
		"/api/v1/admin": false, "/api/v1/Admin/{id}": false, "/api/v1/admin/x/{id}": false,
	} {
		if got := s.Template(p); got != want {
			t.Errorf("%s: %v", p, got)
		}
		for _, v := range []string{"v1", "health", "7", "api"} {
			if real := strings.NewReplacer("{id}", v, "{v}", v, "{a}", v, "{b}", v, "{x}", v, "{n}", v).Replace(p); s.Path(real) && !s.Template(p) {
				t.Errorf("%s refused, though %s is in scope", p, real)
			}
		}
	}
	if (Scope{Include: []string{"/"}, Exclude: []string{"/"}}).Template("/{x}") || !(Scope{Include: []string{"/"}}).Template("/{x}") {
		t.Error("the root")
	}
}

func TestAddressPolicy(t *testing.T) {
	priv, err := ParseAllowPrivate([]string{"10.20.0.0/16", "fd12::/32"})
	if err != nil {
		t.Fatal(err)
	}
	a := AddressPolicy{AllowPrivate: priv, Deny: []netip.Prefix{netip.MustParsePrefix("10.20.0.5/32"), netip.MustParsePrefix("8.8.8.8/32")}}
	for s, want := range map[string]bool{
		"1.1.1.1": true, "10.20.1.1": true, "::ffff:10.20.1.1": true, "fd12::1": true, "2606:4700::1": true,
		"10.21.0.1": false, "10.20.0.5": false, "::ffff:10.20.0.5": false, "8.8.8.8": false, "64:ff9b::808:808": false, "2002:808:808::1": false,
		"127.0.0.1": false, "::1": false, "::": false, "0.0.0.0": false, "169.254.169.254": false, "::ffff:169.254.169.254": false,
		"100.100.100.200": false, "168.63.129.16": false, "fd00:ec2::254": false, "fe80::1": false, "192.168.1.1": false, "64:ff9b::a14:101": false,
	} {
		if got := a.Allows(netip.MustParseAddr(s)); got != want {
			t.Errorf("%s: %v", s, got)
		}
	}
	if (AddressPolicy{}).Allows(netip.Addr{}) {
		t.Error("invalid address allowed")
	}
	for _, s := range []string{"0.0.0.0/0", "127.0.0.0/8", "169.254.0.0/16", "::/0", "10.0.0.1/8", "10.0.0.1", "100.64.0.0/10", "fd00::/8"} {
		if _, err := ParseAllowPrivate([]string{s}); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
}

func TestTemplate(t *testing.T) {
	d := []string{"/users/{userId}", "/users/me", "/users/{userId}/orders/{order-id}"}
	for in, want := range map[string]string{
		"/users/7": "/users/{userId}", "/users/me": "/users/me", "/users/bob/orders/x?a=1": "/users/{userId}/orders/{order-id}",
		"/items/7": "/items/{id}", "/items/7/": "/items/{id}", "": "/", "/": "/", "/v1/a": "/v1/a",
		"/f/0b0e7f3a-1c2d-4e5f-8a9b-0c1d2e3f4a5b/x": "/f/{id}/x", "/a\x00b": "/ab",
	} {
		if got := Template(in, d); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if n := len(Template("/"+strings.Repeat("é", 2000), nil)); n > maxTemplate {
		t.Error(n)
	}
}

func TestWindow(t *testing.T) {
	w := Window{Days: []int{5}, Start: "22:00", End: "04:00", Timezone: "Asia/Ho_Chi_Minh"} // Friday night
	loc, _ := time.LoadLocation(w.Timezone)
	at := func(day, h, m int) time.Time { return time.Date(2027, 1, day, h, m, 0, 0, loc).UTC() } // 1 Jan 2027 is a Friday
	for _, c := range []struct {
		t    time.Time
		open bool
	}{{at(1, 21, 59), false}, {at(1, 22, 0), true}, {at(2, 3, 59), true}, {at(2, 4, 0), false}, {at(2, 23, 0), false}, {at(1, 3, 0), false}} {
		end, ok := w.Closes(c.t)
		if ok != c.open || ok && !end.Equal(at(2, 4, 0)) {
			t.Errorf("%v: %v %v", c.t, end, ok)
		}
	}
	for _, bad := range []Window{{}, {Days: []int{8}, Start: "01:00", End: "02:00", Timezone: "UTC"}, {Days: []int{1}, Start: "1:00", End: "02:00", Timezone: "UTC"},
		{Days: []int{1}, Start: "01:00", End: "01:00", Timezone: "UTC"}, {Days: []int{1}, Start: "01:00", End: "02:00", Timezone: "Nope/Nope"}} {
		if _, ok := bad.Closes(at(1, 1, 30)); ok || bad.Valid() {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func TestConfigValidate(t *testing.T) {
	caps := Caps{RPS: 50, Connections: 20, Requests: 200_000, Minutes: 240}
	if m := DefaultConfig().Validate(caps); m != nil {
		t.Fatal(m)
	}
	c := DefaultConfig()
	c.IncludePaths, c.ExcludePaths, c.SeedPaths = []string{"/a"}, []string{"/a/../b"}, []string{"/b"}
	c.Methods, c.MaxRPS, c.AuthCheck = []string{"CONNECT"}, 51, &AuthCheck{Path: "/b", Status: 200}
	m := c.Validate(caps)
	for _, f := range []string{"exclude_paths", "seed_paths", "methods", "max_rps", "auth_check"} {
		if m[f] == "" {
			t.Errorf("%s not reported: %v", f, m)
		}
	}
}

func TestProofAndGate(t *testing.T) {
	p := Proof{Complete: true, Rules: map[string]map[string]bool{ToolZAP: {"40012": true}},
		Normal: map[EndpointKey]bool{{ToolZAP, "GET", "/a"}: true}, Params: map[EndpointKey]map[string]bool{{ToolZAP, "GET", "/a"}: {"q": true}}, Passed: map[[2]string]bool{{"biz.x", "a1"}: true}}
	if !p.Fixed(ToolZAP, "40012", "GET", "/a", "q") || !p.Fixed(ToolScenario, "biz.x", "POST", "/z", "a1") {
		t.Error("proved fixes refused")
	}
	if p.Fixed(ToolZAP, "1", "GET", "/a", "") || p.Fixed(ToolZAP, "40012", "POST", "/a", "") || p.Fixed(ToolNuclei, "40012", "GET", "/a", "") ||
		p.Fixed(ToolScenario, "biz.x", "POST", "/z", "a2") || (Proof{}).Fixed(ToolZAP, "40012", "GET", "/a", "") {
		t.Error("unproved fix accepted")
	}
	// The page alone says nothing about a parameter; one no parameter was
	// attacked on needs none.
	if p.Fixed(ToolZAP, "40012", "GET", "/a", "id") || !p.Fixed(ToolZAP, "40012", "GET", "/a", "") {
		t.Error("the parameter doesn't count")
	}
	// Persistent XSS shows on one page what a request to another stored. The page
	// must have answered, and it must have been the same tool's request.
	p.Rules[ToolZAP]["40014"] = true
	p.Params[EndpointKey{ToolZAP, "POST", "/a"}] = map[string]bool{"text": true}
	p.Params[EndpointKey{ToolZAP, "POST", "/b"}] = map[string]bool{"other": true}
	p.Params[EndpointKey{ToolNuclei, "POST", "/a"}] = map[string]bool{"nuclei": true}
	if !p.Fixed(ToolZAP, "40014", "GET", "/a", "text") || !p.Fixed(ToolZAP, "40014", "GET", "/a", "other") ||
		p.Fixed(ToolZAP, "40014", "GET", "/a", "never") || p.Fixed(ToolZAP, "40014", "GET", "/c", "text") || p.Fixed(ToolZAP, "40012", "GET", "/a", "other") ||
		p.Fixed(ToolZAP, "40014", "GET", "/a", "nuclei") || p.Fixed(ToolZAP, "40012", "GET", "/a", "text") {
		t.Error("persistent XSS: wrong request counts")
	}
	p.Complete = false
	if p.Fixed(ToolZAP, "40012", "GET", "/a", "q") {
		t.Error("a truncated scan proves nothing")
	}
	cut := CutTime
	for want, s := range map[string]Summary{"": {Auth: AuthOK, Endpoints: 1}, "truncated": {Truncated: &cut}, "auth": {Auth: AuthLost}, "coverage": {MinEndpoints: 1},
		"inconclusive": {Scenarios: []ScenarioOutcome{{Result: Inconclusive}}}} {
		if got := s.GateProblem(); got != want {
			t.Errorf("%q, want %q", got, want)
		}
		if got := GateProblem("completed", &s); got != want {
			t.Errorf("%q, want %q", got, want)
		}
		if got := GateProblem("partial", &s); got == "" || want != "" && got != want {
			t.Errorf("partial: %q, want %q", got, want)
		}
		if GateProblem("failed", &s) != "" {
			t.Error("a failed scan needs no reason")
		}
	}
	// Nothing answered: not a scan, although the target asks for no minimum.
	if got := (Summary{Auth: AuthOK}).GateProblem(); got != "coverage" {
		t.Errorf("no endpoints: %q", got)
	}
	// Every request refused is what "customers can't see this page" passes with.
	if got := (Summary{Scenarios: []ScenarioOutcome{{Result: Passed}}}).GateProblem(); got != "" {
		t.Errorf("a scenario of refusals: %q", got)
	}
	if !Staging.Allows(Scenario) || Production.Allows(Scenario) || !Production.Allows(Full) || Environment("x").Allows(Passive) {
		t.Error("environment rules")
	}
}

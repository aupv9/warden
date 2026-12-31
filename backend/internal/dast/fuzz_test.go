package dast

import (
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// latin makes each byte a character, so that a regexp can look at bytes.
func latin(s string) string {
	r := make([]rune, len(s))
	for i := range len(s) {
		r[i] = rune(s[i])
	}
	return string(r)
}

// FuzzScopePath: whatever path is let through, a server that decodes it (once
// or twice, strictly or leniently, before or after resolving dot segments)
// never ends up outside the included or inside an excluded prefix.
func FuzzScopePath(f *testing.F) {
	for _, s := range []string{
		"/shop/a", "/shop/%2e%2e/x", "/shop/x%/%2e%2e/admin", "/shop/..;/shop/admin", "/shop/%252e%252e/shop/admin", "/shop//admin", "/shop/a\\..\\admin",
		"/shop/%61dmin%3fx", "/shop/ADMIN", "/shop/%5c..%5cadmin", "/shop/admin%20", "//shop/admin",
		"/shop/%u0061dmin", "/shop/%25U0061dmin", "/shop/%u002e%u002e/x", "/shop%u002f..%u002fadmin", "/shop/%c0%ae%c0%ae/admin", "/shop/%f8%80%80%80%ae./x",
		"/shop/a%e0%80%afb/%c0%ae./%c0%ae./x", "/shop/a%c0%afb/%e0%80%ae./%e0%80%ae./x", "/shop/%c1/..%c0%af../x", "/shop/a%c0%a52fb/%252e%252e/%252e%252e/x", "/shop/%c1%CE%CE%c1",
		`/shop/a\b/%2e%2e/%2e%2e/x`, "/shop/y/%2e%2e/admin//%2e%2e/x",
	} {
		f.Add(s)
	}
	scope := Scope{Include: []string{"/shop"}, Exclude: []string{"/shop/admin"}, Methods: []string{"GET"}}
	// The oracle's servers, written without the code under test.
	lenient := func(s string) string {
		return regexp.MustCompile(`%[0-9a-fA-F]{2}`).ReplaceAllStringFunc(s, func(e string) string {
			d, _ := url.PathUnescape(e)
			return d
		})
	}
	// IIS decodes %uXXXX; old Java servers take two bytes for one character.
	iis := func(s string) string {
		return lenient(regexp.MustCompile(`%[uU][0-9a-fA-F]{4}`).ReplaceAllStringFunc(s, func(e string) string {
			v, _ := strconv.ParseUint(e[2:], 16, 16)
			return string(rune(v))
		}))
	}
	overlong := func(s string) string {
		out := []byte{}
		for i := 0; i < len(s); i++ {
			if (s[i] == 0xC0 || s[i] == 0xC1) && i+1 < len(s) {
				out = append(out, s[i]<<6|s[i+1]&0x3f)
				i++
			} else {
				out = append(out, s[i])
			}
		}
		return string(out)
	}
	// Others insist on continuation bytes, and know only two or three of them.
	two := func(s string) string {
		return regexp.MustCompile(`[\x{C0}\x{C1}][\x{80}-\x{BF}]`).ReplaceAllStringFunc(latin(s), func(e string) string { r := []rune(e); return string(r[0]&1<<6 | r[1]&0x3f) })
	}
	three := func(s string) string {
		return regexp.MustCompile(`\x{E0}[\x{80}\x{81}][\x{80}-\x{BF}]`).ReplaceAllStringFunc(latin(s), func(e string) string { r := []rune(e); return string(r[1]&1<<6 | r[2]&0x3f) })
	}
	params := regexp.MustCompile(`;[^/]*`)
	// Dot segments go as the standard says, without making one of two slashes.
	rfc3986 := func(s string) string {
		return (&url.URL{Scheme: "http", Host: "h", Path: "/"}).ResolveReference(&url.URL{Path: s}).Path
	}
	servers := []func(string) string{
		path.Clean,
		func(s string) string { return path.Clean(lenient(s)) },
		func(s string) string { return path.Clean(lenient(path.Clean(s))) },
		func(s string) string { return path.Clean(lenient(lenient(s))) },
		func(s string) string { return path.Clean(strings.ReplaceAll(lenient(s), `\`, "/")) },
		func(s string) string { return path.Clean(params.ReplaceAllString(lenient(s), "")) },
		func(s string) string { return path.Clean(lenient(params.ReplaceAllString(s, ""))) },
		func(s string) string { return path.Clean(strings.SplitN(lenient(s), "?", 2)[0]) },
		func(s string) string { return path.Clean(iis(s)) },
		func(s string) string { return path.Clean(iis(iis(s))) },
		func(s string) string { return path.Clean(overlong(lenient(s))) },
		func(s string) string { return path.Clean(two(lenient(s))) },
		func(s string) string { return path.Clean(three(lenient(s))) },
		func(s string) string { return path.Clean(three(lenient(lenient(s)))) },
		func(s string) string { return path.Clean(two(lenient(two(lenient(s))))) },
		rfc3986,
		func(s string) string { return rfc3986(lenient(s)) },
		func(s string) string { return path.Clean(rfc3986(lenient(s))) },
		func(s string) string { return path.Clean(rfc3986(strings.ReplaceAll(lenient(s), `\`, "/"))) },
		func(s string) string { return path.Clean(rfc3986(params.ReplaceAllString(lenient(s), ""))) },
		func(s string) string {
			u, err := url.Parse("http://h" + s)
			if err != nil {
				return "/shop"
			}
			return path.Clean(u.Path)
		},
	}
	f.Fuzz(func(t *testing.T, p string) {
		if strings.ContainsAny(p, "?#") || !scope.Allows("GET", p) {
			return // the proxy cuts the query off and refuses a fragment
		}
		for i, serve := range servers {
			got := serve(p)
			if got != "/shop" && !strings.HasPrefix(got, "/shop/") {
				t.Errorf("server %d takes %q for %q, outside the scope", i, p, got)
			}
			if l := strings.ToLower(got); l == "/shop/admin" || strings.HasPrefix(l, "/shop/admin/") {
				t.Errorf("server %d takes %q for the excluded %q", i, p, got)
			}
		}
	})
}

// FuzzAddressPolicy: no setting opens this machine, link-local or metadata
// addresses, in any spelling, and Deny always wins.
func FuzzAddressPolicy(f *testing.F) {
	for _, s := range []string{"127.0.0.1", "::ffff:127.0.0.1", "169.254.169.254", "64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::", "fd00:ec2::254", "10.0.0.5", "::ffff:10.0.0.5", "8.8.8.8", "fe80::1"} {
		b := netip.MustParseAddr(s).As16()
		f.Add(b[:], uint8(8))
	}
	deny := netip.MustParseAddr("10.0.0.5")
	f.Fuzz(func(t *testing.T, b []byte, bits uint8) {
		if len(b) != 16 {
			return
		}
		ip := netip.AddrFrom16([16]byte(b))
		// An operator who allows everything, which ParseAllowPrivate refuses.
		p := AddressPolicy{
			AllowPrivate: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
			Deny:         []netip.Prefix{netip.PrefixFrom(deny, 32)},
		}
		if !p.Allows(ip) {
			return
		}
		v4 := ip.Unmap()
		if e, ok := embedded(v4); ok {
			v4 = e
		}
		if v4 == deny || v4.IsLoopback() || v4.IsUnspecified() || v4.IsLinkLocalUnicast() || v4.IsMulticast() || v4 == netip.MustParseAddr("100.100.100.200") ||
			v4 == netip.MustParseAddr("fd00:ec2::254") || v4 == netip.MustParseAddr("168.63.129.16") {
			t.Errorf("%v allowed", ip)
		}
		if (AddressPolicy{}).Allows(ip) && v4.IsPrivate() {
			t.Errorf("%v allowed by the zero policy", ip)
		}
		// A range the parser takes never holds an address no setting may allow.
		pre, err := ip.Prefix(int(bits) % (ip.BitLen() + 1))
		if err != nil {
			return
		}
		if ps, err := ParseAllowPrivate([]string{pre.String()}); err == nil && (ps[0].Contains(netip.MustParseAddr("127.0.0.1")) || ps[0].Contains(netip.MustParseAddr("169.254.169.254")) || ps[0].Contains(netip.IPv6Loopback())) {
			t.Errorf("%v accepted", pre)
		}
	})
}

// FuzzTemplate: the result is always a valid issue.http_path, the same for
// the same path, and for a path already made of a template.
func FuzzTemplate(f *testing.F) {
	f.Add("/users/7/orders/0b0e7f3a-1c2d-4e5f-8a9b-0c1d2e3f4a5b", "/users/{id}")
	f.Add("/a\x00\xff/{x}", "/{a}/{b}")
	f.Add(strings.Repeat("/é1", 500), "")
	f.Fuzz(func(t *testing.T, p, described string) {
		got := Template(p, []string{described, "/users/{userId}"})
		if got == "" || got[0] != '/' || len(got) > maxTemplate || !utf8.ValidString(got) || strings.ContainsFunc(got, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			t.Fatalf("%q is not a valid path", got)
		}
		if again := Template(p, []string{"/users/{userId}", described}); again != got {
			t.Fatalf("%q or %q, by the order of the description", got, again)
		}
		// Request paths are visible ASCII; clean only changes others.
		if strings.ContainsFunc(p, func(r rune) bool { return r <= ' ' || r > '~' }) {
			return
		}
		if got := Template(p, nil); len(got) < maxTemplate && Template(got, nil) != got {
			t.Fatalf("%q isn't stable: %q", got, Template(got, nil))
		}
	})
}

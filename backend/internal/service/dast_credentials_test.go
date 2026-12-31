package service

import (
	"bufio"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/aupv9/warden/backend/internal/dast"
)

// A credential that is accepted makes exactly the request it describes: one
// header more, whatever is in its name and value, and never one that frames
// the message, routes it or is Warden's own.
func FuzzDASTCredentialHeader(f *testing.F) {
	f.Add("X-Api-Key", "abc")
	f.Add("X-A: b\r\nHost", "evil")
	f.Add("X-A", "v\r\nTransfer-Encoding: chunked")
	f.Add("ＨＯＳＴ", "x")
	f.Add("tE", "trailers")
	f.Fuzz(func(t *testing.T, name, value string) {
		fe := fieldErrors{}
		validDASTCredential(fe, dast.CredHeader, dast.CredentialConfig{HeaderName: name}, &dast.CredentialSecret{Value: value})
		if len(fe) > 0 {
			return
		}
		raw := "GET / HTTP/1.1\r\nHost: shop.example\r\n" + name + ": " + value + "\r\n\r\n"
		r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
		if err != nil {
			t.Fatalf("%q: %q makes no request: %v", name, value, err)
		}
		if r.Host != "shop.example" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.Close || len(r.Header) != 1 || r.Header.Get(name) != value {
			t.Fatalf("%q: %q changed the request: %+v", name, value, r)
		}
		for h := range r.Header {
			if l := strings.ToLower(h); slices.Contains(reservedHeaders, l) || strings.HasPrefix(l, "proxy-") || strings.HasPrefix(l, "x-warden-") {
				t.Fatalf("%q was accepted", h)
			}
		}
	})
}

// A sign-in that is accepted goes to the target but not where nothing may, sends the secrets only as
// whole values, and shows none of them in its config.
func FuzzDASTCredentialLogin(f *testing.F) {
	f.Add("/login", "user", "{username}", "", "")
	f.Add("//evil.example/x", "password", "abc{password}", "/login", "csrf")
	f.Add("/Admin/purge", "confirm", "yes", "/admin", "csrf")
	f.Add("/login?next=", "a", "{password}{totp}", "/../x", "pw")
	f.Fuzz(func(t *testing.T, path, field, value, csrfPath, csrfField string) {
		l := &dast.Login{Path: path, Format: "form", Fields: map[string]string{"pw": "{password}", field: value}, CSRFPath: csrfPath, CSRFField: csrfField}
		sec := &dast.CredentialSecret{Password: "p"}
		if value == "{username}" {
			sec.Username = "u"
		}
		fe := fieldErrors{}
		cfg := dast.CredentialConfig{Login: l}
		validDASTCredential(fe, dast.CredLogin, cfg, sec)
		signInExcluded(fe, cfg, []string{"/admin"})
		if len(fe) > 0 {
			return
		}
		for _, p := range []string{path, csrfPath} {
			if first, _, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/"); strings.EqualFold(first, "admin") {
				t.Fatalf("path %q is excluded", p)
			}
			r, err := http.NewRequest("GET", "https://shop.example"+p, nil)
			if err != nil || r.URL.Host != "shop.example" || r.URL.RawQuery != "" || strings.HasPrefix(p, "//") {
				t.Fatalf("path %q leaves the target: %v", p, err)
			}
		}
		for k, v := range l.Fields {
			if strings.Contains(v, "{password}") && v != "{password}" || k == csrfField && csrfField != "" ||
				strings.Contains(strings.ToLower(k), "password") && v != "" && !strings.HasPrefix(v, "{") {
				t.Fatalf("field %q: %q", k, v)
			}
		}
	})
}

package service

import (
	"bufio"
	"crypto/rand"
	"encoding/base32"
	"encoding/hex"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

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
	f.Add("X-HTTP-Method-Override", "DELETE")
	f.Add("x-Original-URL", "/admin")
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
			if l := strings.ToLower(h); slices.Contains(reservedHeaders, l) || strings.HasPrefix(l, "proxy-") || strings.HasPrefix(l, "x-warden-") || strings.HasSuffix(l, "-method-override") || l == "x-original-url" {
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
	f.Add("/login", "_method", "DELETE", "", "")
	f.Add("/login", "a", "{username}", "/login", "_METHOD")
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
		if strings.EqualFold(csrfField, "_method") {
			t.Fatal("the CSRF token is sent as the method")
		}
		for k, v := range l.Fields {
			if strings.EqualFold(k, "_method") {
				t.Fatal("a field is sent as the method")
			}
			if strings.Contains(v, "{password}") && v != "{password}" || k == csrfField && csrfField != "" ||
				strings.Contains(strings.ToLower(k), "password") && v != "" && !strings.HasPrefix(v, "{") {
				t.Fatalf("field %q: %q", k, v)
			}
		}
	})
}

// Several APIs take their key as the user name, and what credentialIdentity
// returns is kept and shown in plain text: names pass, keys don't.
func TestCredentialIdentity(t *testing.T) {
	password := "s3" + strings.Repeat("Kx", 6)
	basic := func(user, password string) *string {
		return credentialIdentity(dast.CredBasic, dast.CredentialConfig{}, dast.CredentialSecret{Username: user, Password: password})
	}
	for _, id := range []string{"alice", "admin", "administrator", "alice@shop.example", "john.smith42@mail.acme-shop.example", "Alice Nguyen",
		"serviceAccount", "svc_scan_bot", "warden-scanner", "user2", "alice+test1@shop.example", "x-access-token", `SHOP\alice`} {
		if got := basic(id, password); got == nil || *got != id {
			t.Errorf("%q isn't shown", id)
		}
	}
	for _, id := range []string{"", "@", "alice@", "@shop.example", "100234", "s3cr3t", "a:b", "alice\u202e", "ali\u0441e", " alice", "a.b.c.d", "ABCD-EFGH-IJKL-MNOP", "ABCD-EFGH-IJKL", "ADMIN", password} {
		if got := basic(id, password); got != nil {
			t.Errorf("%q is shown", id)
		}
	}
	// A stand-in for a password says that the user name is the key.
	if basic("somekey", "X") != nil || basic("somekey", "") != nil {
		t.Error("a user name without a password is shown")
	}
	const base62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	for range 2000 {
		raw := make([]byte, 40)
		if _, err := rand.Read(raw); err != nil {
			t.Fatal(err)
		}
		mapped := func(alphabet string, n int) string {
			b := make([]byte, n)
			for i := range b {
				b[i] = alphabet[int(raw[i])%len(alphabet)]
			}
			return string(b)
		}
		b32 := base32.StdEncoding.EncodeToString(raw)
		for _, key := range []string{mapped(base62, 16), mapped(base62, 20), mapped(base62, 40), mapped(base62[:36], 20), mapped(base62[10:36], 20), b32[:16], strings.ToLower(b32[:20]),
			b32[:4] + "-" + b32[4:8] + "-" + b32[8:12] + "-" + b32[12:16], hex.EncodeToString(raw[:8]), hex.EncodeToString(raw[:16]), uuid.New().String(), mapped(base62, 20) + "@shop.example", "api@" + hex.EncodeToString(raw[:10]) + "7.example", strings.ToUpper(mapped(base62[10:36], 12))} {
			if basic(key, password) != nil || credentialIdentity(dast.CredOAuth2, dast.CredentialConfig{}, dast.CredentialSecret{ClientID: key, ClientSecret: password}) != nil {
				t.Fatalf("a key of %d characters is shown", len(key))
			}
		}
	}
	for want, fields := range map[string]map[string]string{
		"alice": {"u": "{username}", "p": "{password}", "tenant": "acme"},
		"":      {"u": "{username}", "v": "{username}", "p": "{password}"},
	} {
		got := credentialIdentity(dast.CredLogin, dast.CredentialConfig{Login: &dast.Login{Fields: fields}}, dast.CredentialSecret{Username: "alice", Password: password})
		if (got != nil) != (want != "") {
			t.Errorf("%v: %v", fields, got)
		}
	}
	if credentialIdentity(dast.CredBearer, dast.CredentialConfig{}, dast.CredentialSecret{Value: "alice"}) != nil {
		t.Error("a token is shown")
	}
}

// An approver reads what a login sends, never a value.
func TestActorLogin(t *testing.T) {
	l := actorLogin(&dast.Login{Path: "/login", CSRFPath: "/login", CSRFField: "csrf", Fields: map[string]string{"p": "{password}", "email": "admin@shop.example", "o": "{totp}", "u": "{username}", "empty": ""}})
	want := []DASTLoginField{{"email", "fixed"}, {"empty", "fixed"}, {"o", "totp"}, {"p", "password"}, {"u", "username"}, {"csrf", "csrf"}}
	if l.Path != "/login" || !slices.Equal(l.Fields, want) {
		t.Fatalf("%+v", l)
	}
}

// Whatever the user name, what is shown is it, reads as written and holds no
// run as long as a key's.
func FuzzCredentialIdentity(f *testing.F) {
	f.Add("alice@shop.example", "pw12")
	f.Add("ABCD-EFGH-IJKL-MNOP", "x")
	f.Add("alice\u202e", "pw12")
	f.Fuzz(func(t *testing.T, user, password string) {
		id := credentialIdentity(dast.CredBasic, dast.CredentialConfig{}, dast.CredentialSecret{Username: user, Password: password})
		if id == nil {
			return
		}
		name, _, _ := strings.Cut(*id, "@")
		run := 0
		for _, c := range name {
			if run++; c < '0' || c > '9' && c < 'A' || c > 'Z' && c < 'a' || c > 'z' {
				run = 0
			}
			if c < ' ' || c > '~' || run >= 16 {
				t.Fatalf("%q is shown", *id)
			}
		}
		if *id != user || *id == password || len(password) < 4 {
			t.Fatalf("%q of %q is shown", *id, user)
		}
	})
}

package service

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

// chars builds n characters of alphabet, so that no secret-looking string is in
// the repository.
func chars(alphabet string, n int, seed []byte) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[(int(seed[i%len(seed)])+7*i)%len(alphabet)]
	}
	return string(b)
}

const (
	alnum   = "aB3dE5fG7hJ9kLmNpQrStUvWxYz012468ACDFHIKMOPRTVXZbcegijlnoqsuwy"
	lower32 = "abcdefghijklmnopqrstuvwxyz234567"
)

func fakeSecrets(seed []byte) map[string]string {
	a := func(n int) string { return chars(alnum, n, seed) }
	return map[string]string{
		"pem":     "-----BEGIN " + "RSA PRIVATE KEY-----",
		"warden":  "wdn" + "_" + chars(lower32, 8, seed) + "_" + chars(lower32, 52, seed),
		"aws":     "AKI" + "A" + strings.ToUpper(chars(lower32, 16, seed)),
		"github":  "gh" + "p_" + a(36),
		"gitlab":  "glp" + "at-" + a(20),
		"slack":   "xox" + "b-" + a(24),
		"stripe":  "sk_" + "live_" + a(24),
		"google":  "AI" + "za" + a(35),
		"npm":     "np" + "m_" + a(36),
		"generic": "sk" + "-" + a(40),
		"jwt":     "ey" + "J" + a(20) + ".ey" + "J" + a(30) + "." + a(43),
		"url":     "postgres://app:" + a(12) + "@db.internal/orders",
	}
}

func TestSecretProblems(t *testing.T) {
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	for name, s := range fakeSecrets(seed) {
		body := "id: x\nsteps:\n  - header: \"" + s + "\"\n"
		ps := secretProblems(body)
		if len(ps) != 1 || *ps[0].Line != 3 {
			t.Errorf("%s: %+v", name, ps)
			continue
		}
		if strings.Contains(ps[0].Message, s) || len(s) > 20 && strings.Contains(ps[0].Message, s[len(s)-10:]) {
			t.Errorf("%s: the message repeats the secret", name)
		}
	}
	for _, s := range []string{
		"", "id: customer-cannot-read-another-customers-invoice-2",
		"path: /api/v1/organizations/{org}/customers/42/invoices/2026-12-31",
		"order: 0190f3a2-7c1e-7b11-9a53-0c5e8f2d1b77",
		"ids: 0190f3a2-7c1e-7b11-9a53-0c5e8f2d1b77_0190f3a2-7c1e-7b11-9a53-0c5e8f2d1b78",
		"name: createOrderWithDiscountCode2024AndVerifyTotals",
		"name: create_order_with_2_items_and_3_coupons_and_1_gift_card",
		"at: 2026-12-31T23:59:59.000000000+07:00", "n: 00000000000000000000000000000000000000001",
		"---------------------------------------------", "text: a password: hunter2", "url: https://example.com:8443/a@b",
	} {
		if ps := secretProblems(s); ps != nil {
			t.Errorf("%q: %+v", s, ps)
		}
	}
	if ps := secretProblems(strings.Repeat("gh"+"p_"+chars(alnum, 36, seed)+"\n", 100)); len(ps) != maxSecretProblems {
		t.Error(len(ps))
	}
}

// Random keys without a prefix are found nearly always; the check must not
// silently rot into finding none.
func TestSecretProblemsRandom(t *testing.T) {
	encodings := map[string]func([]byte) string{
		"hex":       hex.EncodeToString,
		"base64url": base64.RawURLEncoding.EncodeToString,
	}
	for name, enc := range encodings {
		found := 0
		for range 500 {
			b := make([]byte, 32)
			if _, err := rand.Read(b); err != nil {
				t.Fatal(err)
			}
			if secretProblems("key: "+enc(b)) != nil {
				found++
			}
		}
		if found < 450 {
			t.Errorf("%s: %d of 500 found", name, found)
		}
	}
}

// Whatever surrounds a token on its line, it is found, and no message repeats
// any of it.
func FuzzSecretProblems(f *testing.F) {
	f.Add("  header: ", "", []byte("seed"))
	f.Add("a:b@", "://x:y@", []byte{0})
	f.Fuzz(func(t *testing.T, before, after string, seed []byte) {
		if len(seed) == 0 {
			return
		}
		for name, s := range fakeSecrets(seed) {
			ps := secretProblems(before + " " + s + " " + after)
			want := 1 + strings.Count(before, "\n")
			hit := false
			for _, p := range ps {
				hit = hit || *p.Line == want
				if strings.Contains(p.Message, s) {
					t.Fatalf("%s: the message repeats the secret", name)
				}
			}
			if !hit && len(ps) < maxSecretProblems {
				t.Fatalf("%s not found", name)
			}
		}
	})
}

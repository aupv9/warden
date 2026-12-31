package tlscheck

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aupv9/warden/backend/internal/dast"
)

func TestCheck(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	origin, _ := dast.ParseBaseURL("https://shop.test")
	good := func() *dast.TLSInfo {
		return &dast.TLSInfo{Version: "TLS 1.3", Subject: "CN=shop.test", Issuer: "CN=Some CA", NotAfter: now.Add(60 * 24 * time.Hour),
			KeyBits: 256, KeyType: "ECDSA", Signature: "SHA256-RSA", OldChecked: true}
	}
	all := []string{Expired, Expiring, NameMismatch, OldVersion, Untrusted, WeakKey, WeakSignature}
	for _, c := range []struct {
		name  string
		edit  func(*dast.TLSInfo)
		found []string
		unran []string
	}{
		{"good", func(*dast.TLSInfo) {}, nil, nil},
		{"expired", func(i *dast.TLSInfo) { i.NotAfter, i.VerifyError = now, "expired" }, []string{Expired}, []string{NameMismatch, Untrusted}},
		{"expired, says only the date", func(i *dast.TLSInfo) { i.NotAfter = now.Add(-time.Second) }, []string{Expired}, nil},
		{"13 days", func(i *dast.TLSInfo) { i.NotAfter = now.Add(13 * 24 * time.Hour) }, []string{Expiring}, nil},
		{"14 days", func(i *dast.TLSInfo) { i.NotAfter = now.Add(14 * 24 * time.Hour) }, nil, nil},
		{"name", func(i *dast.TLSInfo) { i.VerifyError = "name_mismatch" }, []string{NameMismatch}, []string{Untrusted}},
		{"untrusted", func(i *dast.TLSInfo) { i.VerifyError = "untrusted" }, []string{Untrusted}, []string{NameMismatch}},
		{"not yet valid", func(i *dast.TLSInfo) { i.VerifyError = "not_yet_valid" }, nil, []string{NameMismatch, Untrusted}},
		{"rsa 1024", func(i *dast.TLSInfo) { i.KeyType, i.KeyBits = "RSA", 1024 }, []string{WeakKey}, nil},
		{"rsa 2048", func(i *dast.TLSInfo) { i.KeyType, i.KeyBits = "RSA", 2048 }, nil, nil},
		{"p-192", func(i *dast.TLSInfo) { i.KeyBits = 192 }, []string{WeakKey}, nil},
		{"unknown key", func(i *dast.TLSInfo) { i.KeyType, i.KeyBits = "0", 0 }, nil, []string{WeakKey}},
		{"sha1", func(i *dast.TLSInfo) { i.Signature = "SHA1-RSA" }, []string{WeakSignature}, nil},
		{"ecdsa sha1", func(i *dast.TLSInfo) { i.Signature = "ECDSA-SHA1" }, []string{WeakSignature}, nil},
		{"md5", func(i *dast.TLSInfo) { i.Signature = "MD5-RSA" }, []string{WeakSignature}, nil},
		{"self-signed sha1", func(i *dast.TLSInfo) { i.Signature, i.Issuer = "SHA1-RSA", i.Subject }, nil, nil},
		{"no signature", func(i *dast.TLSInfo) { i.Signature = "" }, nil, []string{WeakSignature}},
		{"old", func(i *dast.TLSInfo) { i.OldVersions = []string{"TLS 1.0", "TLS 1.1"} }, []string{OldVersion}, nil},
		{"old, half checked", func(i *dast.TLSInfo) { i.OldVersions, i.OldChecked = []string{"TLS 1.1"}, false }, []string{OldVersion}, nil},
		{"old versions not known", func(i *dast.TLSInfo) { i.OldChecked = false }, nil, []string{OldVersion}},
	} {
		i := good()
		c.edit(i)
		out := Check(origin, i, now)
		var ids []string
		for _, f := range out.Findings {
			ids = append(ids, f.RuleID)
			if f.Tool != dast.ToolTLS || f.Method != "GET" || f.Path != "/" || f.Param != "" || !out.Rules[f.RuleID] || f.Title == "" || f.Severity == "" {
				t.Errorf("%s: %+v", c.name, f)
			}
		}
		slices.Sort(ids)
		if !slices.Equal(ids, c.found) {
			t.Errorf("%s: found %v, want %v", c.name, ids, c.found)
		}
		for _, id := range all {
			if out.Rules[id] == slices.Contains(c.unran, id) {
				t.Errorf("%s: %s ran = %v", c.name, id, out.Rules[id])
			}
		}
	}
	if out := Check(origin, nil, now); len(out.Findings) != 0 || len(out.Rules) != 0 {
		t.Errorf("no TLS: %+v", out)
	}
	i := good()
	i.VerifyError, i.Issuer = "untrusted", "CN=\x1b[31m\u202e"+strings.Repeat("A", 1<<20)
	if m := Check(origin, i, now).Findings[0].Evidence.Match; len(m) > 400 || strings.ContainsAny(m, "\x1b\u202e") {
		t.Errorf("hostile issuer: %q", m)
	}
}

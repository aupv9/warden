package own

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/aupv9/warden/backend/internal/config"
	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/verify"
	st "github.com/aupv9/warden/backend/internal/scan/scantest"
)

// Warden's own services are denied by address, or nothing is sent.
func TestOwnAddresses(t *testing.T) {
	cfg := &config.Config{}
	pw := st.FakeSecret
	cfg.Database.DSN = "postgres://u:" + pw + "@db.internal:5432/warden"
	cfg.Storage.Endpoint, cfg.Storage.PublicEndpoint = "http://s3.internal:8333", "https://files.example.com"
	cfg.OIDC.Issuer, cfg.SMTP.Host, cfg.SMTP.PublicBaseURL = "https://id.example.com/realms/x", "10.0.0.25", "https://warden.internal"
	var logs bytes.Buffer
	o := New(cfg, slog.New(slog.NewTextHandler(&logs, nil)))
	o.interfaces = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.IPv4(172, 19, 0, 7), Mask: net.CIDRMask(16, 32)}}, nil
	}
	reserved := func(context.Context) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("172.19.0.1"), netip.MustParseAddr("10.0.0.5")}, nil
	}
	o.Reserved = reserved
	hosts := map[string]string{"db.internal": "10.0.0.5", "s3.internal": "fd12::8", "id.example.com": "203.0.113.7", "warden.internal": "10.0.0.9", "files.example.com": "8.8.4.4"}
	o.lookup = func(_ context.Context, h string) ([]netip.Addr, error) {
		ip, ok := hosts[h]
		if !ok {
			return nil, errors.New("no such host")
		}
		return []netip.Addr{netip.MustParseAddr(ip)}, nil
	}
	denied := func() string {
		p, err := o.Resolve(t.Context())
		if err != nil {
			return err.Error()
		}
		var out []string
		for _, d := range p.Deny {
			out = append(out, d.String())
		}
		slices.Sort(out)
		return strings.Join(out, " ")
	}
	want := "10.0.0.25/32 10.0.0.5/32 10.0.0.9/32 172.19.0.1/32 172.19.0.7/32 203.0.113.7/32 fd12::8/128"
	if got := denied(); got != want {
		t.Fatalf("%s, want %s", got, want)
	}
	// A resolver that fails later changes nothing.
	delete(hosts, "db.internal")
	if got := denied(); got != want {
		t.Fatal(got)
	}
	o.Reserved = func(context.Context) ([]netip.Addr, error) { return nil, errors.New("docker is away") }
	if got := denied(); got != "docker is away" {
		t.Fatal("started without the host's address:", got)
	}
	o.Reserved = reserved
	o.last = map[string][]netip.Addr{}
	if got := denied(); !strings.Contains(got, "database doesn't resolve") || strings.Contains(got, pw) || strings.Contains(logs.String(), pw) {
		t.Fatal("started without the database's address:", got)
	}
}

// A target may name Warden's database by any name or address within the
// allowed private range: the check doesn't connect to it, nor to anything while
// the database's address is unknown.
func TestVerifierRefusesOwnAddresses(t *testing.T) {
	cfg := &config.Config{}
	cfg.Database.Host = "db.internal"
	allow, err := dast.ParseAllowPrivate([]string{"10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	o := New(cfg, slog.New(slog.DiscardHandler))
	o.lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
	}
	v := &Verifier{Own: o, Address: dast.AddressPolicy{AllowPrivate: allow, Deny: []netip.Prefix{netip.MustParsePrefix("10.0.0.7/32")}}}
	token := strings.Repeat("a", 32)
	for _, raw := range []string{"http://10.0.0.5:5432", "https://10.0.0.5", "http://10.0.0.7"} {
		origin, err := dast.ParseBaseURL(raw)
		if err != nil {
			t.Fatal(err)
		}
		if res, err := v.Check(t.Context(), origin, token, false); err != nil || res.Error != verify.Blocked {
			t.Errorf("%s: %+v %v", raw, res, err)
		}
	}
	o.last, o.lookup = map[string][]netip.Addr{}, func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("no such host") }
	if res, err := v.Check(t.Context(), dast.Origin{Scheme: "http", Host: "10.0.0.5", Port: 80}, token, false); err == nil || res != (verify.Result{}) {
		t.Fatalf("%+v %v", res, err)
	}
	if len(v.Address.Deny) != 1 {
		t.Error("the policy grew")
	}
}

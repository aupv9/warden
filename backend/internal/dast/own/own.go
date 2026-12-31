// Package own keeps Warden's own services out of reach of a target: the worker
// denies their addresses to every dynamic scan, and the API to the check of who
// controls a host, which fetches from a host nobody has proved anything about.
package own

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/aupv9/warden/backend/internal/config"
	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/verify"
	"github.com/aupv9/warden/backend/internal/webhook"
)

// A target in dast.allow_private_cidrs must not turn out to be Warden's own
// database, object store or identity provider, nor the machine or cluster the
// scans run on. dast.deny_cidrs can say so by hand; this adds what is known at
// that moment: what this process's settings resolve to, its own addresses, and
// the sandbox backend's (sandbox.EgressBackend.Reserved).

type host struct {
	setting, name string
	// required: without its address nothing is sent. The database and the
	// object store are what an attacker inside a scan would look for.
	required bool
	// privateOnly: Warden's public names may share an address with targets
	// (one ingress or CDN); only a private address is Warden's own.
	privateOnly bool
}

// Addresses are the hosts of Warden's settings.
type Addresses struct {
	hosts  []host
	lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	// interfaces are this process's: its API, health port or metrics listen there.
	interfaces func() ([]net.Addr, error)
	// Reserved, if set, tells what else belongs to whatever runs the scans.
	Reserved func(ctx context.Context) ([]netip.Addr, error)
	log      *slog.Logger

	mu   sync.Mutex
	last map[string][]netip.Addr // the last good answers
}

func New(cfg *config.Config, log *slog.Logger) *Addresses {
	o := &Addresses{log: log, last: map[string][]netip.Addr{}, interfaces: net.InterfaceAddrs,
		lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}}
	add := func(setting, name string, required, privateOnly bool) {
		name = strings.Trim(name, "[]")
		if name != "" && !strings.HasPrefix(name, "/") && !slices.ContainsFunc(o.hosts, func(h host) bool { return h.name == name && !h.privateOnly }) {
			o.hosts = append(o.hosts, host{setting, name, required, privateOnly})
		}
	}
	addURL := func(setting, raw string, required, privateOnly bool) {
		if u, err := url.Parse(raw); err == nil {
			add(setting, u.Hostname(), required, privateOnly)
		}
	}
	if dsn := cfg.Database.DSN; dsn != "" {
		// The parse error could quote the DSN; the pool reports a bad one.
		if pc, err := pgconn.ParseConfig(dsn); err == nil {
			add("database", pc.Host, true, false)
			for _, f := range pc.Fallbacks {
				add("database", f.Host, true, false)
			}
		}
	} else {
		add("database", cfg.Database.Host, true, false)
	}
	addURL("storage.endpoint", cfg.Storage.Endpoint, true, false)
	addURL("oidc.issuer", cfg.OIDC.Issuer, false, false)
	addURL("oidc.jwks_url", cfg.OIDC.JWKSURL, false, false)
	add("smtp.host", cfg.SMTP.Host, false, false)
	add("the Kubernetes API", os.Getenv("KUBERNETES_SERVICE_HOST"), false, false)
	if cfg.Otel.Enabled { // host:port, or a URL
		e := cfg.Otel.Endpoint
		if _, rest, ok := strings.Cut(e, "://"); ok {
			e = strings.TrimLeft(rest, "/") // gRPC also takes dns:///host:port
		}
		addURL("otel.endpoint", "//"+e, false, true) // a SaaS collector may share addresses
	}
	addURL("smtp.public_base_url", cfg.SMTP.PublicBaseURL, false, true)
	addURL("storage.public_endpoint", cfg.Storage.PublicEndpoint, false, true)
	return o
}

// Resolve returns the addresses as Deny ranges.
func (o *Addresses) Resolve(ctx context.Context) (dast.AddressPolicy, error) {
	var out dast.AddressPolicy
	deny := func(ip netip.Addr) {
		ip = ip.Unmap().WithZone("")
		if p := netip.PrefixFrom(ip, ip.BitLen()); !slices.Contains(out.Deny, p) {
			out.Deny = append(out.Deny, p)
		}
	}
	as, err := o.interfaces()
	if err != nil {
		return out, fmt.Errorf("this process's own addresses are unknown: %w", err)
	}
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				deny(ip)
			}
		}
	}
	if o.Reserved != nil {
		ips, err := o.Reserved(ctx)
		if err != nil {
			return dast.AddressPolicy{}, err
		}
		for _, ip := range ips {
			deny(ip)
		}
	}
	for _, h := range o.hosts {
		var ips []netip.Addr
		if ip, err := netip.ParseAddr(h.name); err == nil {
			ips = []netip.Addr{ip}
		} else {
			found, err := o.lookup(ctx, h.name)
			o.mu.Lock()
			if err == nil && len(found) > 0 {
				o.last[h.name] = found
			}
			// A failed lookup leaves the last good answer standing.
			ips = o.last[h.name]
			o.mu.Unlock()
			if len(ips) == 0 {
				if h.required {
					return dast.AddressPolicy{}, fmt.Errorf("%s doesn't resolve, so its address can't be kept out of reach", h.setting)
				}
				o.log.Warn("dynamic scans: a host of Warden's own settings doesn't resolve and isn't denied by address; list it in dast.deny_cidrs", "setting", h.setting)
			}
		}
		for _, ip := range ips {
			if h.privateOnly && !webhook.Blocked(ip.Unmap().WithZone("")) {
				continue
			}
			deny(ip)
		}
	}
	return out, nil
}

// Verifier is verify.Checker with Warden's own addresses denied, as the worker
// has them when it checks again before a scan.
type Verifier struct {
	Own       *Addresses
	Address   dast.AddressPolicy
	Resolvers []string
}

// Check fails when an address that must be denied is unknown: nothing was sent
// then, and it says nothing about the host.
func (v *Verifier) Check(ctx context.Context, origin dast.Origin, token string, insecure bool) (verify.Result, error) {
	own, err := v.Own.Resolve(ctx)
	if err != nil {
		return verify.Result{}, err
	}
	c := verify.Checker{Resolvers: v.Resolvers,
		Address: dast.AddressPolicy{AllowPrivate: v.Address.AllowPrivate, Deny: slices.Concat(v.Address.Deny, own.Deny)}}
	return c.Check(ctx, origin, token, insecure), nil
}

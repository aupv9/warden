package worker

import (
	"bufio"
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
	"github.com/aupv9/warden/backend/internal/webhook"
)

// A target in dast.allow_private_cidrs must not turn out to be Warden's own
// database, object store or identity provider. dast.deny_cidrs can say so by
// hand; this adds what the worker's settings resolve to when a scan starts.

type ownHost struct {
	setting, host string
	// required: without its address no scan starts. The database and the
	// object store are what an attacker inside a scan would look for.
	required bool
	// privateOnly: Warden's public names may share an address with targets
	// (one ingress or CDN); only a private address is Warden's own.
	privateOnly bool
}

type ownAddresses struct {
	hosts  []ownHost
	lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	log    *slog.Logger

	mu   sync.Mutex
	last map[string][]netip.Addr // the last good answers
}

func newOwnAddresses(cfg *config.Config, log *slog.Logger) *ownAddresses {
	o := &ownAddresses{log: log, last: map[string][]netip.Addr{},
		lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}}
	add := func(setting, host string, required, privateOnly bool) {
		host = strings.Trim(host, "[]")
		if host != "" && !strings.HasPrefix(host, "/") && !slices.ContainsFunc(o.hosts, func(h ownHost) bool { return h.host == host && !h.privateOnly }) {
			o.hosts = append(o.hosts, ownHost{setting, host, required, privateOnly})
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
	addURL("smtp.public_base_url", cfg.SMTP.PublicBaseURL, false, true)
	addURL("storage.public_endpoint", cfg.Storage.PublicEndpoint, false, true)
	return o
}

// resolve returns the addresses as Deny ranges.
func (o *ownAddresses) resolve(ctx context.Context) (dast.AddressPolicy, error) {
	var out dast.AddressPolicy
	for _, h := range o.hosts {
		var ips []netip.Addr
		if ip, err := netip.ParseAddr(h.host); err == nil {
			ips = []netip.Addr{ip}
		} else {
			found, err := o.lookup(ctx, h.host)
			o.mu.Lock()
			if err == nil && len(found) > 0 {
				o.last[h.host] = found
			}
			// A failed lookup leaves the last good answer standing.
			ips = o.last[h.host]
			o.mu.Unlock()
			if len(ips) == 0 {
				if h.required {
					return dast.AddressPolicy{}, fmt.Errorf("%s doesn't resolve, so its address can't be kept out of reach", h.setting)
				}
				o.log.Warn("dynamic scan: a host of Warden's own settings doesn't resolve and isn't denied by address; list it in dast.deny_cidrs", "setting", h.setting)
			}
		}
		for _, ip := range ips {
			ip = ip.Unmap().WithZone("")
			if h.privateOnly && !webhook.Blocked(ip) {
				continue
			}
			if p := netip.PrefixFrom(ip, ip.BitLen()); !slices.Contains(out.Deny, p) {
				out.Deny = append(out.Deny, p)
			}
		}
	}
	return out, nil
}

// systemResolvers are the worker's own DNS servers, for the proxy: gVisor
// can't use Docker's embedded one. A loopback server (Docker's 127.0.0.11,
// systemd-resolved) means nothing inside another container; with no other,
// the proxy uses its container's.
func systemResolvers(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	for sc := bufio.NewScanner(f); sc.Scan(); {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		if ip, err := netip.ParseAddr(fields[1]); err == nil && !ip.IsLoopback() && ip.Zone() == "" {
			out = append(out, netip.AddrPortFrom(ip, 53).String())
		}
	}
	return out
}

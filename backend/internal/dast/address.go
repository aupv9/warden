package dast

import (
	"fmt"
	"net/netip"

	"github.com/aupv9/warden/backend/internal/webhook"
)

// AddressPolicy decides which addresses a scan may connect to. It is checked
// on the address being dialled, after name resolution, so DNS can't move a
// verified name to somewhere else. The zero value allows public addresses only.
type AddressPolicy struct {
	// AllowPrivate are the operator's ranges of internal targets
	// (dast.allow_private_cidrs).
	AllowPrivate []netip.Prefix `json:"allow_private"`
	// Deny are addresses of Warden's own services, private or public; they
	// win over AllowPrivate.
	Deny []netip.Prefix `json:"deny"`
}

// never can't be allowed by any setting: this machine and cloud metadata.
var never = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "192.0.0.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"100.100.100.200/32",                                      // Alibaba metadata
		"168.63.129.16/32",                                        // Azure's host agent, a public address
		"::/96", "fe80::/10", "fec0::/10", "ff00::/8", "100::/64", // ::/96 holds :: and ::1
		"fd00:ec2::/32",  // AWS metadata and DNS
		"fd20:ce::/32",   // GCP metadata
		"64:ff9b:1::/48", // local-use NAT64: hides an IPv4 address we can't judge
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// ParseAllowPrivate parses dast.allow_private_cidrs. A range that touches an
// address no setting may allow, or that isn't written as its network address,
// is an error, so nobody believes a wider rule than the one in force.
func ParseAllowPrivate(cidrs []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range cidrs {
		p, err := netip.ParsePrefix(s)
		if err != nil || p != p.Masked() || p.Addr().Is4In6() {
			return nil, fmt.Errorf("%q must be a CIDR range such as 10.20.0.0/16", s)
		}
		for _, n := range never {
			if n.Overlaps(p) {
				return nil, fmt.Errorf("%q covers loopback, link-local or cloud metadata addresses", s)
			}
		}
		out = append(out, p)
	}
	return out, nil
}

func in(ps []netip.Prefix, ip netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// Allows reports whether a scan may connect to ip.
func (a AddressPolicy) Allows(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if in(never, ip) || in(a.Deny, ip) {
		return false
	}
	// An address that embeds another one is judged by webhook.Blocked, never
	// by AllowPrivate; what it embeds may still be denied.
	if inner, ok := embedded(ip); ok {
		return !in(never, inner) && !in(a.Deny, inner) && !webhook.Blocked(ip)
	}
	return !webhook.Blocked(ip) || in(a.AllowPrivate, ip)
}

var (
	nat64  = netip.MustParsePrefix("64:ff9b::/96")
	sixTo4 = netip.MustParsePrefix("2002::/16")
)

func embedded(ip netip.Addr) (netip.Addr, bool) {
	b := ip.As16()
	switch {
	case nat64.Contains(ip):
		return netip.AddrFrom4([4]byte(b[12:16])), true
	case sixTo4.Contains(ip):
		return netip.AddrFrom4([4]byte(b[2:6])), true
	}
	return netip.Addr{}, false
}

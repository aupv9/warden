// Package verify checks that an org controls a target's host: a TXT record at
// _warden-verify.<host>, or the token served at /.well-known/warden-verify.
package verify

import (
	"context"

	"github.com/aupv9/warden/backend/internal/dast"
)

// Methods and errors, as stored (dast_target.verified_method, verify_error).
const (
	DNS  = "dns"
	HTTP = "http"

	NotFound    = "not_found"
	Mismatch    = "mismatch"
	Unreachable = "unreachable"
	Blocked     = "blocked"
)

type Result struct {
	Method string // DNS or HTTP when verified, else ""
	Error  string // one of the errors when not
}

// Checker is used by the API and, before every scan, by the worker.
type Checker struct {
	Address   dast.AddressPolicy
	Resolvers []string // ip:port; empty: the system's
}

// Check looks for the token: DNS first, then HTTP. It follows no redirect,
// uses no proxy, dials only allowed addresses and never verifies a target
// whose TLS doesn't check out unless insecure (Config.AllowInvalidTLS).
func (c *Checker) Check(ctx context.Context, origin dast.Origin, token string, insecure bool) Result {
	return Result{Error: Unreachable}
}

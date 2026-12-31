// Package tlscheck turns what the egress proxy saw of a target's TLS into
// findings. Scanners can't: they only ever see the proxy's certificate.
package tlscheck

import (
	"time"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/engine"
)

// Check returns findings for tool dast.ToolTLS, method GET and path "/". A nil
// info (plain http, or no connection) ran no rule.
func Check(origin dast.Origin, info *dast.TLSInfo, now time.Time) engine.Output {
	return engine.Output{}
}

package sandbox

import (
	"context"
	"io"
	"net/netip"
	"time"
)

// Dynamic scans (internal/dast) are the one exception to "no network", and
// only for tools that never see an upload: ToolSpec.Network marks them. Such a
// tool's /src holds what Warden generated (its plan, the rendered API
// description), and its only route leads to the scan's egress proxy. A tool
// without Network keeps having none at all.

// EgressRef is where a scan's proxy listens, for RunConfig.Egress.
type EgressRef struct {
	// Addr is "ip:port". Always an address: a DAST scanner has no DNS.
	Addr string
	// Network is the docker network shared by the proxy and the scanner
	// (internal, without a gateway to the host); empty on kubernetes, where
	// the namespace's NetworkPolicy does the same.
	Network string
	// Subnet is Network's: only the proxy and scanners are in it, so no target
	// is. Invalid on kubernetes.
	Subnet netip.Prefix
}

// EgressSpec starts one scan's egress proxy.
type EgressSpec struct {
	ScanID  string
	Image   string // pinned; holds warden-egress
	Runtime string // docker backend: runsc
	// Network is the docker network that leads to targets (dast.docker_network).
	Network string
	// Timeout is a backstop: the sandbox goes away after it whatever happens.
	Timeout time.Duration
}

// EgressProc is a running proxy: warden-egress's stdin and stdout
// (dast.Command and dast.Event lines). Losing either end ends the proxy.
type EgressProc interface {
	Stdin() io.WriteCloser
	Stdout() io.Reader
	Ref() EgressRef
	// Done is closed when the process ended; Err then says how.
	Done() <-chan struct{}
	Err() error
	// Close removes the proxy and its network at once. Idempotent; it doesn't
	// depend on the context Start got.
	Close() error
}

// EgressBackend is the part of a sandbox backend dynamic scans need besides Run.
type EgressBackend interface {
	StartEgress(ctx context.Context, spec EgressSpec) (EgressProc, error)
	// Reserved are addresses a proxy could reach that belong to what runs the
	// scans, never to a target: the docker host's, the API server's. They are
	// denied whatever dast.allow_private_cidrs says. network is
	// EgressSpec.Network.
	Reserved(ctx context.Context, network string) ([]netip.Addr, error)
}

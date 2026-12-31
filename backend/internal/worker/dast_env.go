package worker

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/config"
	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/engine"
	"github.com/aupv9/warden/backend/internal/dast/launch"
	"github.com/aupv9/warden/backend/internal/dast/nuclei"
	"github.com/aupv9/warden/backend/internal/dast/own"
	"github.com/aupv9/warden/backend/internal/dast/scenario"
	"github.com/aupv9/warden/backend/internal/dast/session"
	"github.com/aupv9/warden/backend/internal/dast/tlscheck"
	"github.com/aupv9/warden/backend/internal/dast/verify"
	"github.com/aupv9/warden/backend/internal/dast/zap"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	"github.com/aupv9/warden/backend/internal/secretbox"
)

// DASTSession is a *session.Session.
type DASTSession interface {
	CA() []byte
	Auth() map[string]dast.AuthState
	Halted() <-chan struct{}
	Reason() string
	Stop(ctx context.Context) dast.EgressReport
	Kill()
}

// DASTSettings are what dynamic scans need besides the rest of Env. The
// functions are the packages of internal/dast; tests replace them.
type DASTSettings struct {
	Enabled bool
	Images  map[string]string // dast.images
	Caps    dast.Caps         // ceilings, applied again: they may have been lowered since a target was saved
	Address dast.AddressPolicy
	// Own are the addresses of Warden's own services and of what runs the scans,
	// which no scan may reach.
	Own       func(ctx context.Context) (dast.AddressPolicy, error)
	Resolvers []string
	Network   string // dast.docker_network
	Keys      *secretbox.Keyring

	Egress  sandbox.EgressBackend
	Start   func(ctx context.Context, proc sandbox.EgressProc, p dast.EgressPolicy) (DASTSession, error)
	Verify  func(ctx context.Context, a dast.AddressPolicy, resolvers []string, o dast.Origin, token string, insecure bool) verify.Result
	Check   func(ctx context.Context, db DB, scanID uuid.UUID, now time.Time) (launch.Grant, error)
	Create  func(ctx context.Context, db DB, r launch.Request) (uuid.UUID, error)
	Engines map[string]engine.Tool
	TLS     func(o dast.Origin, info *dast.TLSInfo, now time.Time) engine.Output
	// ParseScenario names the actors of a stored scenario.
	ParseScenario func(body []byte) (scenario.Info, []scenario.Problem)
}

// newDASTSettings is the production DASTSettings. A sandbox backend that can't
// start an egress proxy is refused: without it nothing would bound a scan.
func newDASTSettings(cfg *config.Config, keys *secretbox.Keyring, sb Sandbox, log *slog.Logger) (DASTSettings, error) {
	c := cfg.DAST
	s := DASTSettings{
		Enabled: c.Enabled, Images: c.Images, Caps: cfg.DASTCaps(), Resolvers: c.Resolvers, Network: c.DockerNetwork, Keys: keys,
		Start: startDASTSession,
		Verify: func(ctx context.Context, a dast.AddressPolicy, resolvers []string, o dast.Origin, token string, insecure bool) verify.Result {
			return (&verify.Checker{Address: a, Resolvers: resolvers}).Check(ctx, o, token, insecure)
		},
		Check: func(ctx context.Context, db DB, id uuid.UUID, now time.Time) (launch.Grant, error) {
			return launch.Check(ctx, db, id, now)
		},
		Create: func(ctx context.Context, db DB, r launch.Request) (uuid.UUID, error) {
			return launch.Create(ctx, db, r)
		},
		Engines:       map[string]engine.Tool{dast.ToolZAP: zap.Tool{}, dast.ToolNuclei: nuclei.Tool{}, dast.ToolScenario: scenario.Tool{}},
		TLS:           tlscheck.Check,
		ParseScenario: scenario.Parse,
	}
	if !c.Enabled {
		return s, nil
	}
	var err error
	if s.Address, err = cfg.DASTAddresses(); err != nil {
		return s, err
	}
	if missing := cfg.MissingDASTImages(); len(missing) > 0 {
		if cfg.App.Env == config.EnvProd {
			return s, fmt.Errorf("config: app.env=prod: dast.enabled without images for %s; set WARDEN_DAST__IMAGES", strings.Join(missing, ", "))
		}
		log.Warn("no image configured for dynamic scans; these will fail", "images", missing)
	}
	egress, ok := sb.(sandbox.EgressBackend)
	if !ok {
		return s, errors.New("dast.enabled: the sandbox backend can't start an egress proxy")
	}
	s.Egress = egress
	addrs := own.New(cfg, log)
	addrs.Reserved = func(ctx context.Context) ([]netip.Addr, error) { return egress.Reserved(ctx, c.DockerNetwork) }
	s.Own = addrs.Resolve
	if len(s.Resolvers) == 0 {
		s.Resolvers = systemResolvers("/etc/resolv.conf")
	}
	if keys == nil {
		log.Warn("dast.enabled without secrets.key: targets can't have credentials")
	}
	return s, nil
}

// systemResolvers are the worker's own DNS servers, for the proxy: gVisor
// can't use Docker's embedded one. A loopback server (Docker's 127.0.0.11,
// systemd-resolved) means nothing inside another container. In a container
// whose only server is Docker's, the file's comment names the ones that forwards
// to ("# ExtServers: [10.0.0.53 host(203.0.113.53)]"). Without any, the proxy
// falls back to its container's, and the preflight complains.
func systemResolvers(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out, forwards []string
	usable := func(to []string, s string) []string {
		if ip, err := netip.ParseAddr(s); err == nil && !ip.IsLoopback() && ip.Zone() == "" {
			return append(to, netip.AddrPortFrom(ip, 53).String())
		}
		return to
	}
	for sc := bufio.NewScanner(f); sc.Scan(); {
		if list, ok := strings.CutPrefix(sc.Text(), "# ExtServers: ["); ok {
			for _, s := range strings.Fields(strings.TrimSuffix(list, "]")) {
				// host(…): asked from the host's network. From a bridge that works
				// too, unless it is the host's loopback.
				forwards = usable(forwards, strings.TrimSuffix(strings.TrimPrefix(s, "host("), ")"))
			}
		}
		if fields := strings.Fields(sc.Text()); len(fields) > 1 && fields[0] == "nameserver" {
			out = usable(out, fields[1])
		}
	}
	if len(out) == 0 {
		return forwards
	}
	return out
}

// startDASTSession keeps a failed Start from becoming a non-nil interface
// around a nil *session.Session.
func startDASTSession(ctx context.Context, proc sandbox.EgressProc, p dast.EgressPolicy) (DASTSession, error) {
	s, err := session.Start(ctx, proc, p)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// image is the image a tool runs in; the scenario runner ships with the
// proxy.
func (s *DASTSettings) image(tool string) string {
	if tool == dast.ToolScenario {
		tool = "egress"
	}
	return s.Images[tool]
}

// toolImages maps a dynamic scan's tools to images, for scan_tool_run.
func (s *DASTSettings) toolImages() map[string]string {
	out := map[string]string{}
	for _, t := range dast.Tools {
		out[t] = s.image(t)
	}
	return out
}

// stopSignal is closed once; its zero value is ready to use.
type stopSignal struct {
	mu     sync.Mutex
	ch     chan struct{}
	closed bool
}

func (s *stopSignal) done() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ch == nil {
		s.ch = make(chan struct{})
	}
	return s.ch
}

func (s *stopSignal) stop() {
	s.done() // makes the channel
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.closed = true
		close(s.ch)
	}
}

// StopDAST ends this worker's dynamic scans at once (INTERRUPTED). A stopping
// worker calls it before River's Stop, which waits for running jobs: a source
// scan may finish, but one that can take hours must not outlive its worker,
// nor run on with nobody left to kill it.
func (e *Env) StopDAST() { e.dastStop.stop() }

func (e *Env) dastStopping() bool {
	select {
	case <-e.dastStop.done():
		return true
	default:
		return false
	}
}

package worker

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/aupv9/warden/backend/internal/config"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	"github.com/aupv9/warden/backend/internal/scan/sandbox/kube"
)

var (
	_ sandbox.EgressBackend = DockerSandbox{}
	_ sandbox.EgressBackend = (*kube.Backend)(nil)
)

// DASTSandbox is the part of the dast settings the sandbox needs.
type DASTSandbox struct {
	// Enabled: dynamic scans are on and this worker takes their queue. A worker
	// that doesn't is neither checked for them nor able to start one.
	Enabled       bool
	Images        map[string]string
	DockerNetwork string
}

func dastSandbox(cfg *config.Config) DASTSandbox {
	return DASTSandbox{Enabled: cfg.DAST.Enabled && slices.Contains(cfg.Worker.Queues, QueueDAST),
		Images: cfg.DAST.Images, DockerNetwork: cfg.DAST.DockerNetwork}
}

// preflightDASTDocker checks what dynamic scans need besides the scanners'
// sandbox: a daemon that can keep a scanner's network away from the host, the
// images, and the network the proxies reach targets through.
func (e *Env) preflightDASTDocker(ctx context.Context, docker sandbox.Runner, problem func(error)) {
	d := e.DASTSandbox
	if !d.Enabled {
		return
	}
	if err := sandbox.CheckIsolatedNetworks(ctx, docker); err != nil {
		problem(err)
	} else if err := sandbox.ProbeIsolation(ctx, docker); err != nil {
		problem(err)
	}
	if len(e.DAST.Resolvers) == 0 {
		problem(errors.New("dynamic scans have no DNS server to use: the worker's /etc/resolv.conf names none that another container can reach " +
			"(only loopback ones, such as Docker's 127.0.0.11); set WARDEN_DAST__RESOLVERS to ip:port"))
	}
	for _, name := range config.DASTImages {
		ref := d.Images[name]
		if ref == "" {
			problem(fmt.Errorf("dast.images.%s is not set", name))
			continue
		}
		if sandbox.ImagePresent(ctx, docker, ref) {
			continue
		}
		e.Log.Info("pulling dynamic scan image", "image", ref)
		if err := sandbox.Pull(ctx, docker, ref); err != nil {
			problem(fmt.Errorf("dast.images.%s: image not present and not pulled: %w", name, err))
		}
	}
	icc, err := sandbox.EnsureEgressNetwork(ctx, docker, d.DockerNetwork)
	switch {
	case err != nil:
		problem(fmt.Errorf("dast.docker_network: %w", err))
	case icc:
		e.Log.Warn("worker preflight: containers on dast.docker_network can reach each other, so a dynamic scan can reach whatever else is on it",
			"network", d.DockerNetwork)
	}
}

// removeScanNetworks removes the networks of dynamic scans that are over, after
// their containers. The daemon has address space for a few dozen only.
func (e *Env) removeScanNetworks(ctx context.Context, docker sandbox.Runner, active map[string]bool) {
	nets, err := sandbox.ScanNetworks(ctx, docker)
	if err != nil {
		e.Log.Warn("worker preflight: can't list dynamic scans' networks", "err", err)
	}
	for id, name := range nets {
		if active[id] {
			continue
		}
		if err := sandbox.RemoveScanNetwork(ctx, docker, name); err != nil {
			e.Log.Warn("worker preflight: leftover network not removed", "network", name, "err", err)
			continue
		}
		e.Log.Info("removed leftover network", "network", name, "scan_id", id)
	}
}

// preflightDASTKube checks the DAST namespace: pinned images, and a canary
// that proves its NetworkPolicies (kube.DASTCanary).
func (e *Env) preflightDASTKube(ctx context.Context, rc kube.RuntimeClassState, strict bool, problem func(error)) {
	k := e.Kube
	if !e.DASTSandbox.Enabled {
		return
	}
	for _, name := range config.DASTImages {
		if ref := e.DASTSandbox.Images[name]; !kube.Pinned(ref) {
			problem(fmt.Errorf("dast.images.%s must be set and pinned as name@sha256:<digest>", name))
		}
	}
	res, err := k.DASTCanary(ctx)
	if err != nil {
		problem(fmt.Errorf("network canary in %s: %w; whether dynamic scans are isolated is unknown", k.DASTNamespace, err))
		return
	}
	ok := true
	if res.NoProxy {
		ok = false
		problem(fmt.Errorf("in %s a scanner's canary pod can't reach the egress proxy's on its port (its NetworkPolicies must allow that)", k.DASTNamespace))
	}
	if len(res.Reached) > 0 {
		ok = false
		problem(fmt.Errorf("in %s a scanner's canary pod connected to %s: dynamic scans' scanners may reach their proxy only", k.DASTNamespace, strings.Join(res.Reached, ", ")))
		if !strict {
			// As for the sandbox namespace: no scanner would ever start.
			e.Log.Warn("worker preflight: dynamic scans' scanners will run WITH network access; acceptable for local development only")
			k.DASTIsolationTargets = nil
		}
	}
	if len(res.ProxyReached) > 0 {
		ok = false
		problem(fmt.Errorf("in %s an egress proxy's canary pod connected to %s: its NetworkPolicy must leave out the API server and cloud metadata",
			k.DASTNamespace, strings.Join(res.ProxyReached, ", ")))
	}
	if !res.GVisor && rc != kube.RuntimeClassGVisor {
		ok = false
		problem(errors.New("a dynamic scan's canary pod did not run on gVisor"))
	}
	if ok {
		e.Log.Info("DAST namespace isolated", "namespace", k.DASTNamespace, "tried", res.Tried)
	}
}

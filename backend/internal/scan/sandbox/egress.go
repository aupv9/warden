package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/dast"
)

// The egress proxy of a dynamic scan, docker backend:
//
//	scanner ── warden-dast-<scan id> ── warden-<scan id>-egress ── dast.docker_network ── target
//
// The scan's network is internal and in gateway mode "isolated": the bridge
// has no address on the host. On a plain --internal network it has one, and a
// scanner reaches whatever the host listens on there.

// EgressTool names the proxy's container (ContainerName).
const EgressTool = "egress"

// EgressBinary is the proxy in dast.images.egress.
const EgressBinary = "/usr/local/bin/warden-egress"

const scanNetworkPrefix = "warden-dast-"

// ScanNetwork is the docker network a scan's scanners share with its proxy.
func ScanNetwork(scanID string) string { return scanNetworkPrefix + scanID }

var (
	scanNetworkName = regexp.MustCompile(`^warden-dast-([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`)
	scanUUID        = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	networkName     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
)

// noDNS is a scanner's nameserver: TEST-NET-1 (RFC 5737), which no network
// routes. A loopback address would be worse: where docker's embedded DNS
// forwards for the container, that could be the host's own resolver.
const noDNS = "192.0.2.1"

// Limits of the proxy's sandbox. Memory: the policy and the report may take
// dast.MaxMessage each, and gVisor's own memory counts too.
const (
	EgressCPUs   = "1"
	EgressMemory = "1g"
)

// NetworkTools are the tools that may have ToolSpec.Network.
var NetworkTools = []string{dast.ToolZAP, dast.ToolNuclei, dast.ToolScenario}

// CheckNetwork: a tool has the network of its scan's proxy or none, and one
// that has it holds nothing worth sending out (the HMAC key, an org's rules)
// and is never a scanner that reads uploads. Both backends call it.
func CheckNetwork(spec ToolSpec, c RunConfig) error {
	if !spec.Network {
		if c.Egress != (EgressRef{}) {
			return fmt.Errorf("%s: has no network, but was given an egress proxy", spec.Name)
		}
		return nil
	}
	if !slices.Contains(NetworkTools, spec.Name) || spec.NeedsHMACKey || spec.OrgRules != "" {
		return fmt.Errorf("%s: may not have a network", spec.Name)
	}
	ap, err := netip.ParseAddrPort(c.Egress.Addr)
	if err != nil || ap.Port() != dast.EgressPort || !ap.Addr().IsValid() || ap.Addr().IsLoopback() || ap.Addr().IsUnspecified() {
		return fmt.Errorf("%s: needs the address of its scan's egress proxy", spec.Name)
	}
	return nil
}

// minIsolatedAPI is the API version of Docker 28.0, the first with gateway
// mode "isolated". Older daemons ignore the option, silently.
var minIsolatedAPI = [2]int{1, 48}

// CheckIsolatedNetworks refuses a daemon that can't cut a scan's network off
// from the host.
func CheckIsolatedNetworks(ctx context.Context, r Runner) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := r.Run(ctx, "docker", "version", "--format", "{{.Server.APIVersion}} {{.Server.Version}}")
	if err != nil {
		return err
	}
	api, version, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
	maj, min, _ := strings.Cut(api, ".")
	a, err1 := strconv.Atoi(maj)
	b, err2 := strconv.Atoi(min)
	if err1 != nil || err2 != nil {
		return errors.New("docker version: unexpected output")
	}
	if a < minIsolatedAPI[0] || a == minIsolatedAPI[0] && b < minIsolatedAPI[1] {
		return fmt.Errorf("dynamic scans need Docker Engine 28 or later (this is %.40q): older ones can't keep a scanner's network away from the host", version)
	}
	return nil
}

const iccOption = "com.docker.network.bridge.enable_icc"

// EnsureEgressNetwork creates dast.docker_network if it doesn't exist: a
// bridge whose containers can't talk to each other, so a proxy reaches no
// other scan's. One the operator made is used as it is (its targets may be
// containers on it), except a network that isn't a bridge; icc reports
// whether containers on it can reach each other.
func EnsureEgressNetwork(ctx context.Context, r Runner, name string) (icc bool, err error) {
	if !networkName.MatchString(name) || strings.HasPrefix(name, scanNetworkPrefix) && scanNetworkName.MatchString(name) ||
		slices.Contains([]string{"none", "host", "bridge", "default"}, name) {
		return false, fmt.Errorf("dast.docker_network: %q can't be used", name)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	inspect := func() (bool, error) {
		out, err := r.Run(ctx, "docker", "network", "inspect", "--format", "{{json .}}", "--", name)
		if err != nil {
			return false, err
		}
		var n struct {
			Name, Driver string
			Options      map[string]string
		}
		if err := json.Unmarshal(bytes.TrimSpace(out), &n); err != nil {
			return false, errors.New("docker network inspect: unexpected output")
		}
		if n.Name != name || n.Driver != "bridge" { // inspect also takes an id's prefix
			return false, errNotBridge
		}
		return n.Options[iccOption] != "false", nil
	}
	if icc, err = inspect(); err == nil || errors.Is(err, errNotBridge) {
		return icc, err
	}
	_, err = r.Run(ctx, "docker", "network", "create", "--driver", "bridge", "--opt", iccOption+"=false", "--", name)
	if err != nil {
		// Another scan's proxy may have created it in between.
		if icc, err2 := inspect(); err2 == nil {
			return icc, nil
		}
		return false, err
	}
	return false, nil
}

var errNotBridge = errors.New("dast.docker_network must be a bridge network")

// Reserved is the docker backend's EgressBackend.Reserved: the gateways of
// every bridge network. Each is an address of the host on which its services
// answer, from any other bridge as well.
func Reserved(ctx context.Context, network string) ([]netip.Addr, error) {
	return reserved(ctx, ExecRunner{}, network)
}

func reserved(ctx context.Context, r Runner, network string) ([]netip.Addr, error) {
	// It may be a scan's first use of the network.
	if _, err := EnsureEgressNetwork(ctx, r, network); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var last error
	for range 5 {
		out, err := r.Run(ctx, "docker", "network", "ls", "--no-trunc", "--quiet", "--filter", "driver=bridge")
		if err != nil {
			return nil, err
		}
		ids := strings.Fields(string(out))
		if out, last = r.Run(ctx, append([]string{"docker", "network", "inspect", "--format", "{{json .}}", "--"}, ids...)...); last == nil {
			return gateways(out, network)
		}
		if !notFound(last) { // another scan's network went away in between
			break
		}
	}
	return nil, last
}

// gateways reads "docker network inspect"'s lines. A scan's network has no
// gateway; the network the proxies use must show one, or something is amiss.
func gateways(lines []byte, network string) ([]netip.Addr, error) {
	var out []netip.Addr
	known := false
	for _, line := range bytes.Split(bytes.TrimSpace(lines), []byte("\n")) {
		var n struct {
			Name string
			IPAM struct{ Config []struct{ Gateway string } }
		}
		if err := json.Unmarshal(line, &n); err != nil {
			return nil, errors.New("docker network inspect: unexpected output")
		}
		for _, c := range n.IPAM.Config {
			if c.Gateway == "" {
				continue
			}
			ip, err := netip.ParseAddr(c.Gateway)
			if err != nil {
				return nil, errors.New("docker network inspect: unexpected gateway")
			}
			out, known = append(out, ip.Unmap()), known || n.Name == network
		}
	}
	if !known {
		return nil, fmt.Errorf("dast.docker_network: the gateway of %q, which is the host's address, is unknown", network)
	}
	return out, nil
}

// ProbeIsolation makes a scan's network and looks whether the daemon left the
// host out of it. CheckIsolatedNetworks believes the version a daemon states.
func ProbeIsolation(ctx context.Context, r Runner) (err error) {
	id := uuid.NewString()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if _, err := r.Run(ctx, scanNetworkArgv(id)...); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, RemoveScanNetwork(context.WithoutCancel(ctx), r, ScanNetwork(id))) }()
	out, err := r.Run(ctx, "docker", "network", "inspect", "--format", "{{json .}}", "--", ScanNetwork(id))
	if err != nil {
		return err
	}
	var n struct {
		Internal bool
		IPAM     struct{ Config []struct{ Gateway string } }
	}
	if err := json.Unmarshal(bytes.TrimSpace(out), &n); err != nil || len(n.IPAM.Config) == 0 {
		return errors.New("docker network inspect: unexpected output")
	}
	for _, c := range n.IPAM.Config {
		if !n.Internal || c.Gateway != "" {
			return errors.New("dynamic scans need networks without the host in them, and this docker daemon puts it there (gateway mode \"isolated\")")
		}
	}
	return nil
}

func scanNetworkArgv(scanID string) []string {
	return []string{
		"docker", "network", "create", "--driver", "bridge", "--internal", "--ipv6=false",
		"--opt", "com.docker.network.bridge.gateway_mode_ipv4=isolated",
		// Only counts if a daemon default turned IPv6 on after all.
		"--opt", "com.docker.network.bridge.gateway_mode_ipv6=isolated",
		"--label", LabelScan + "=" + scanID,
		"--", ScanNetwork(scanID),
	}
}

func egressArgv(spec EgressSpec) ([]string, error) {
	if !scanUUID.MatchString(spec.ScanID) {
		return nil, errors.New("egress: the scan id must be a UUID") // or the cleanup would miss it
	}
	if !immutableImage.MatchString(spec.Image) {
		return nil, errors.New("egress image must be pinned by digest")
	}
	if spec.Runtime == "" {
		return nil, errors.New("egress: no runtime") // docker would take its default
	}
	return []string{
		"docker", "create", "--rm", "--interactive",
		"--name", ContainerName(spec.ScanID, EgressTool),
		"--label", LabelScan + "=" + spec.ScanID,
		"--runtime=" + spec.Runtime,
		"--network=" + ScanNetwork(spec.ScanID),
		"--read-only",
		"--user", SandboxUID,
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges",
		"--pids-limit=256",
		"--cpus=" + EgressCPUs,
		"--memory=" + EgressMemory,
		"--memory-swap=" + EgressMemory,
		"--ulimit", "core=0:0", // it holds credentials
		"--log-driver=none", // stdout is a protocol, up to dast.MaxMessage a line
		"--workdir", "/",
		"--entrypoint", EgressBinary, spec.Image,
	}, nil
}

// startTimeout bounds making the networks and the container.
const startTimeout = time.Minute

// StartEgress is the docker backend's EgressBackend: it makes the scan's
// network and starts the proxy on it and on spec.Network. The docker CLI holds
// the proxy's stdin; if the worker dies the pipe closes, the container's stdin
// with it, and the proxy exits.
func StartEgress(ctx context.Context, spec EgressSpec) (EgressProc, error) {
	return startEgress(ctx, ExecRunner{}, spec)
}

func startEgress(ctx context.Context, r Runner, spec EgressSpec) (_ EgressProc, err error) {
	if spec.Timeout <= 0 {
		return nil, errors.New("egress: needs a timeout")
	}
	create, err := egressArgv(spec)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	// Asked every time, not only by the preflight, which merely warns in
	// development: the daemon wouldn't say that it ignored the option.
	if err := CheckIsolatedNetworks(ctx, r); err != nil {
		return nil, err
	}
	if _, err := EnsureEgressNetwork(ctx, r, spec.Network); err != nil {
		return nil, err
	}
	name, net := ContainerName(spec.ScanID, EgressTool), ScanNetwork(spec.ScanID)
	if err := removeEgress(r, spec.ScanID); err != nil { // an earlier attempt's
		return nil, fmt.Errorf("removing an earlier proxy: %w", err)
	}
	p := &dockerEgress{r: r, scanID: spec.ScanID, done: make(chan struct{})}
	defer func() {
		if err != nil {
			_ = p.Close()
		}
	}()
	if _, err := r.Run(ctx, scanNetworkArgv(spec.ScanID)...); err != nil {
		return nil, err
	}
	if _, err := r.Run(ctx, create...); err != nil {
		return nil, err
	}
	if _, err := r.Run(ctx, "docker", "network", "connect", "--", spec.Network, name); err != nil {
		return nil, err
	}
	if err := p.start(name); err != nil {
		return nil, err
	}
	addr, err := p.address(ctx, name, net)
	if err != nil {
		return nil, err
	}
	p.ref = EgressRef{Addr: netip.AddrPortFrom(addr.Addr(), dast.EgressPort).String(), Network: net, Subnet: addr.Masked()}
	p.timer = time.AfterFunc(spec.Timeout, func() { _ = p.Close() })
	return p, nil
}

type dockerEgress struct {
	r      Runner
	scanID string
	stdin  *os.File
	stdout *os.File
	ref    EgressRef
	timer  *time.Timer

	done chan struct{}
	err  error // set before done closes

	mu     sync.Mutex
	closed bool
}

// start attaches to the created container. The pipes are plain files, not
// exec's: Wait would close exec's stdout with the report still in it.
func (p *dockerEgress) start(name string) error {
	inR, inW, err := os.Pipe()
	if err != nil {
		return err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		return err
	}
	p.stdin, p.stdout = inW, outR
	stderr := &tailWriter{n: StderrTail}
	cmd := exec.Command("docker", "start", "--attach", "--interactive", "--", name)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = inR, outW, stderr
	err = cmd.Start()
	inR.Close()
	outW.Close()
	if err != nil {
		return err
	}
	go func() {
		err := cmd.Wait()
		p.err = EgressError(err, string(stderr.buf))
		close(p.done)
	}()
	return nil
}

// address waits until the proxy runs and returns its address on network.
func (p *dockerEgress) address(ctx context.Context, name, network string) (none netip.Prefix, err error) {
	format := `{{.State.Running}} {{with index .NetworkSettings.Networks "` + network + `"}}{{.IPAddress}}/{{.IPPrefixLen}}{{end}}`
	for {
		out, err := p.r.Run(ctx, "docker", "container", "inspect", "--format", format, "--", name)
		if err == nil {
			running, ip, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
			if a, err := netip.ParsePrefix(ip); running == "true" && err == nil {
				return a, nil
			}
		}
		select {
		case <-p.done:
			if p.err != nil {
				return none, p.err
			}
			return none, errors.New("egress proxy ended at once")
		case <-ctx.Done():
			return none, fmt.Errorf("egress proxy didn't start: %w", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (p *dockerEgress) Stdin() io.WriteCloser { return p.stdin }
func (p *dockerEgress) Stdout() io.Reader     { return p.stdout }
func (p *dockerEgress) Ref() EgressRef        { return p.ref }
func (p *dockerEgress) Done() <-chan struct{} { return p.done }

func (p *dockerEgress) Err() error {
	select {
	case <-p.done:
		return p.err
	default:
		return nil
	}
}

// Close may be called again after a failure, to try again.
func (p *dockerEgress) Close() error {
	if p.stdin != nil {
		_ = p.stdin.Close() // the proxy stops forwarding now, whatever docker does
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	if p.timer != nil {
		p.timer.Stop()
	}
	if err := removeEgress(p.r, p.scanID); err != nil {
		return err
	}
	p.closed = true
	return nil
}

// removeEgress removes a scan's proxy and network if they exist, on its own
// deadline: the scan's context is often gone by then.
func removeEgress(r Runner, scanID string) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	err := RemoveContainer(ctx, r, ContainerName(scanID, EgressTool))
	if err != nil && notFound(err) {
		err = nil
	}
	return errors.Join(err, RemoveScanNetwork(ctx, r, ScanNetwork(scanID)))
}

// notFound: docker's answers for an object that is gone, or going (--rm).
func notFound(err error) bool {
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "no such") || strings.Contains(s, "not found") || strings.Contains(s, "already in progress")
}

// RemoveScanNetwork removes a scan's network. Containers still on it (a
// scanner about to be killed) are cut off first: docker refuses to remove a
// network in use.
func RemoveScanNetwork(ctx context.Context, r Runner, name string) error {
	if !scanNetworkName.MatchString(name) {
		return errors.New("not a scan's network name")
	}
	var last error
	for range 20 {
		out, err := r.Run(ctx, "docker", "network", "inspect", "--format", `{{range $id, $_ := .Containers}}{{$id}}{{"\n"}}{{end}}`, "--", name)
		if err != nil {
			if notFound(err) {
				return nil
			}
			return err
		}
		for _, id := range strings.Fields(string(out)) {
			_, _ = r.Run(ctx, "docker", "network", "disconnect", "--force", "--", name, id)
		}
		if _, last = r.Run(ctx, "docker", "network", "rm", "--", name); last == nil || notFound(last) {
			return nil
		}
		select { // a container being removed holds its endpoint a moment longer
		case <-ctx.Done():
			return last
		case <-time.After(250 * time.Millisecond):
		}
	}
	return last
}

// ScanNetworks lists the networks StartEgress made, by scan id. As with
// containers, one whose label disagrees with its name isn't Warden's.
func ScanNetworks(ctx context.Context, r Runner) (map[string]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := r.Run(ctx, "docker", "network", "ls", "--no-trunc", "--filter", "name="+scanNetworkPrefix,
		"--format", `{{.Name}}{{"\t"}}{{.Label "`+LabelScan+`"}}`)
	if err != nil {
		return nil, err
	}
	nets := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		name, label, _ := strings.Cut(strings.TrimSpace(line), "\t")
		if m := scanNetworkName.FindStringSubmatch(name); m != nil && label == m[1] {
			nets[m[1]] = name
		}
	}
	return nets, nil
}

// EgressError says how the proxy ended. Of its stderr only the daemon's
// errors and the program's own messages ("warden-egress: …") are repeated:
// this process holds credentials, and a crash dump could too.
func EgressError(err error, stderr string) error {
	if err == nil {
		return nil
	}
	for _, line := range strings.Split(stderr, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Error response from daemon: ") || strings.HasPrefix(line, "warden-egress: ") {
			return fmt.Errorf("egress proxy: %w: %.512q", err, line)
		}
	}
	return fmt.Errorf("egress proxy: %w", err)
}

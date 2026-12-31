package kube

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	"github.com/aupv9/warden/backend/internal/scan/sandbox/sandboxio"
)

// dast is b for the DAST namespace: the same client and settings.
func (b *Backend) dast() *Backend {
	d := *b
	d.Namespace, d.IsolationTargets = b.DASTNamespace, b.DASTIsolationTargets
	return &d
}

// forTool is b for the namespace a tool's Pods are in.
func (b *Backend) forTool(tool string) *Backend {
	if b.DASTNamespace != "" && (tool == sandbox.EgressTool || slices.Contains(sandbox.NetworkTools, tool)) {
		return b.dast()
	}
	return b
}

// egressPod is the Pod of a scan's proxy. Its container only holds the Pod
// open: the proxy itself runs through pods/exec (StartEgress), so that its
// stdin is the worker's connection. With the policy in the Pod's own command
// or environment, credentials would be readable in the API; with an attached
// container, the proxy would keep running, and its log would keep the
// protocol, after the worker is gone.
//
// It is a scanner's Pod but for its role and its DNS: the proxy resolves the
// target's name, and checks every address itself (dast.AddressPolicy).
func egressPod(spec sandbox.EgressSpec, cfg Config) (*corev1.Pod, error) {
	name := sandbox.ContainerName(spec.ScanID, sandbox.EgressTool)
	if _, _, ok := sandbox.ParseContainerName(name); !ok {
		return nil, errors.New("egress: the scan id must be a UUID") // or the cleanup would miss it
	}
	if !Pinned(spec.Image) {
		return nil, errors.New("egress image must be pinned as name@sha256:<digest> for the kubernetes backend")
	}
	if spec.Timeout <= 0 {
		return nil, errors.New("egress: needs a timeout")
	}
	p := holdPod(cfg, name, spec.Image, map[string]string{
		LabelScan: spec.ScanID, LabelTool: sandbox.EgressTool, LabelRole: RoleDASTEgress, labelManagedBy: managedBy,
	}, []string{"hold"}, spec.Timeout)
	p.Spec.DNSPolicy = corev1.DNSClusterFirst
	// A target's name is tried as it is before the cluster's search domains.
	p.Spec.DNSConfig = &corev1.PodDNSConfig{Options: []corev1.PodDNSConfigOption{{Name: "ndots", Value: ptr("1")}}}
	return p, nil
}

func holdPod(cfg Config, name, image string, labels map[string]string, args []string, deadline time.Duration) *corev1.Pod {
	p := podShell(cfg, name, labels, deadline)
	mem, _ := dockerBytes(sandbox.EgressMemory)
	res := corev1.ResourceList{
		corev1.ResourceCPU:              resource.MustParse(sandbox.EgressCPUs),
		corev1.ResourceMemory:           bytesQ(mem),
		corev1.ResourceEphemeralStorage: bytesQ(ioEphemeral),
	}
	p.Spec.Containers = []corev1.Container{{
		Name: containerEgress, Image: image, ImagePullPolicy: corev1.PullIfNotPresent,
		Command:                  []string{ioBinary},
		Args:                     args,
		Resources:                corev1.ResourceRequirements{Requests: res, Limits: res},
		SecurityContext:          containerSecurity(),
		TerminationMessagePolicy: corev1.TerminationMessageReadFile,
	}}
	return p
}

// egressStart bounds scheduling the proxy's Pod and pulling its image.
const egressStart = 3 * time.Minute

// egressRunning: the holding container runs and the Pod has its address.
func egressRunning(p *corev1.Pod) (bool, error) {
	if err := podFailure(p); err != nil {
		return false, err
	}
	s := containerStatus(p.Status.ContainerStatuses, containerEgress)
	if t := s.State.Terminated; t != nil {
		return false, failed("the egress pod's container exited (exit %d)", t.ExitCode)
	}
	return s.State.Running != nil && p.Status.PodIP != "", nil
}

// StartEgress starts a scan's proxy (sandbox.EgressBackend). spec.Runtime and
// spec.Network are the docker backend's.
func (b *Backend) StartEgress(ctx context.Context, spec sandbox.EgressSpec) (sandbox.EgressProc, error) {
	if b.DASTNamespace == "" {
		return nil, errors.New("egress: this worker has no namespace for dynamic scans")
	}
	b = b.dast()
	pod, err := egressPod(spec, b.Config)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, egressStart)
	defer cancel()
	uid, err := b.create(ctx, pod)
	if err != nil {
		return nil, b.classify(ctx, err)
	}
	running, err := b.waitFor(ctx, pod.Name, uid, egressRunning)
	if err != nil {
		b.remove(pod.Name, uid)
		return nil, b.classify(ctx, err)
	}
	addr, err := netip.ParseAddr(running.Status.PodIP)
	if err != nil {
		b.remove(pod.Name, uid)
		return nil, errors.New("egress: the pod's address can't be read")
	}
	// As scanners do, wait for the NetworkPolicy: some CNIs apply it a moment
	// after a Pod starts, and until then only the proxy's own checks hold.
	r, err := b.probeAsProxy(ctx, pod.Name, isolationWithin)
	if err == nil && len(r.Reached) > 0 {
		err = failed("the egress pod reaches %s: the namespace's NetworkPolicy doesn't hold", strings.Join(r.Reached, ", "))
	}
	if err != nil {
		b.remove(pod.Name, uid)
		return nil, b.classify(ctx, err)
	}
	p := &egressProc{b: b, pod: pod.Name, uid: uid, done: make(chan struct{}),
		ref: sandbox.EgressRef{Addr: net.JoinHostPort(addr.String(), strconv.Itoa(dast.EgressPort))}}
	p.run()
	return p, nil
}

// Reserved are the API server's addresses: the service's, and those the server
// says clients reach it at, which are behind the service. They back up the
// NetworkPolicy, which is written by hand. sandbox.EgressBackend; there is no
// network to name here.
func (b *Backend) Reserved(ctx context.Context, _ string) ([]netip.Addr, error) {
	var out []netip.Addr
	if ip, err := netip.ParseAddr(os.Getenv("KUBERNETES_SERVICE_HOST")); err == nil {
		out = append(out, ip.Unmap())
	} else if b.InCluster {
		return nil, errors.New("the Kubernetes API's address (KUBERNETES_SERVICE_HOST) is unknown")
	}
	rc, ok := b.Client.Discovery().RESTClient().(*rest.RESTClient)
	if !ok || rc == nil { // a fake's
		return out, nil
	}
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	raw, err := rc.Get().AbsPath("/api").Do(ctx).Raw()
	var v metav1.APIVersions
	if err == nil {
		err = json.Unmarshal(raw, &v)
	}
	if err != nil {
		// A cluster may keep this from service accounts.
		b.Log.Warn("the API server's own addresses can't be read; if dast.allow_private_cidrs covers them, list them in dast.deny_cidrs", "err", err)
		return out, nil
	}
	for _, a := range v.ServerAddressByClientCIDRs {
		host, _, err := net.SplitHostPort(a.ServerAddress)
		if err != nil {
			host = a.ServerAddress
		}
		if ip, err := netip.ParseAddr(host); err == nil && !slices.Contains(out, ip.Unmap()) {
			out = append(out, ip.Unmap())
		}
	}
	return out, nil
}

type egressProc struct {
	b      *Backend
	pod    string
	uid    types.UID
	ref    sandbox.EgressRef
	stdin  *io.PipeWriter
	stdout *io.PipeReader
	cancel context.CancelFunc

	done chan struct{}
	err  error // set before done closes

	mu     sync.Mutex
	closed bool
}

// run execs the proxy. The stream outlives StartEgress's context and ends with
// the worker's process: the API server then closes the proxy's stdin.
func (p *egressProc) run() {
	ctx, cancel := context.WithCancel(context.Background())
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	p.stdin, p.stdout, p.cancel = inW, outR, cancel
	go func() {
		defer cancel()
		stderr := &tail{n: sandbox.StderrTail}
		err := p.b.Exec.Exec(ctx, p.b.Namespace, p.pod, containerEgress, []string{sandbox.EgressBinary}, inR, outW, stderr)
		p.err = sandbox.EgressError(err, stderr.String())
		// Nobody reads or writes these any more; the other ends must not hang.
		_ = inR.CloseWithError(errors.New("the egress proxy ended"))
		_ = outW.Close()
		close(p.done)
	}()
}

func (p *egressProc) Stdin() io.WriteCloser  { return p.stdin }
func (p *egressProc) Stdout() io.Reader      { return p.stdout }
func (p *egressProc) Ref() sandbox.EgressRef { return p.ref }
func (p *egressProc) Done() <-chan struct{}  { return p.done }

func (p *egressProc) Err() error {
	select {
	case <-p.done:
		return p.err
	default:
		return nil
	}
}

// Close cuts the connection, which ends the proxy, and deletes its Pod. It may
// be called again after a failure, to try again.
func (p *egressProc) Close() error {
	_ = p.stdin.Close()
	p.cancel()
	_ = p.stdout.Close() // an unread report must not hold the stream
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), opTimeout)
	defer cancel()
	if err := p.b.deletePod(ctx, p.pod, &p.uid); err != nil {
		return fmt.Errorf("egress pod not deleted: %w", err)
	}
	p.closed = true
	return nil
}

// EgressForbidden are what no proxy may reach whatever a target's name
// resolves to: the API server and cloud metadata. The proxy refuses private and
// link-local addresses itself; the NetworkPolicy must hold without it.
var EgressForbidden = []string{"$KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT", "169.254.169.254:80"}

// DASTCanary proves the DAST namespace's NetworkPolicies with two Pods that
// have the labels and settings of the real ones: a proxy's, listening on its
// port, and a scanner's, which must reach that and none of Targets. The
// proxy's then tries EgressForbidden.
func (b *Backend) DASTCanary(ctx context.Context) (CanaryResult, error) {
	var res CanaryResult
	if b.DASTNamespace == "" {
		return res, errors.New("no namespace for dynamic scans")
	}
	b = b.dast()
	b.removeCanaries(ctx, labels.Set{LabelCanary: "true"})
	ctx, cancel := context.WithTimeout(ctx, canaryTimeout+workerGrace)
	defer cancel()

	proxy := dastCanaryProxy(b.Config, canaryName())
	uid, err := b.create(ctx, proxy)
	if err != nil {
		return res, err
	}
	defer b.remove(proxy.Name, uid)
	running, err := b.waitFor(ctx, proxy.Name, uid, egressRunning)
	if err != nil {
		return res, fmt.Errorf("canary pod: %w", err)
	}
	addr := net.JoinHostPort(running.Status.PodIP, strconv.Itoa(dast.EgressPort))
	r, err := b.runProbe(ctx, dastCanaryScanner(b.Config, canaryName(), addr, b.Targets()))
	if err != nil {
		return res, err
	}
	res = CanaryResult{Reached: r.Reached, Tried: r.Tried, Early: r.Early, GVisor: r.GVisor, NoProxy: len(r.Missing) > 0}

	r, err = b.probeAsProxy(ctx, proxy.Name, canaryWithin)
	res.ProxyReached = r.Reached
	return res, err
}

// probeAsProxy tries EgressForbidden from a proxy's Pod until none connects,
// for at most within.
func (b *Backend) probeAsProxy(ctx context.Context, pod string, within time.Duration) (r sandboxio.ProbeReport, err error) {
	var out bytes.Buffer
	stderr := &tail{n: 1024}
	cmd := append([]string{ioBinary}, probeArgs(EgressForbidden, within)...)
	err = b.Exec.Exec(ctx, b.Namespace, pod, containerEgress, cmd, nil, &capped{&out, 4097}, stderr)
	code := 0
	if err != nil {
		if code = ExitCode(err); code != sandboxio.ExitReached {
			return r, execErr("probing from the proxy's pod", err, stderr)
		}
	}
	return parseReport(code, out.String())
}

func dastCanaryProxy(cfg Config, name string) *corev1.Pod {
	return holdPod(cfg, name, cfg.IOImage, map[string]string{LabelRole: RoleDASTEgress, LabelCanary: "true", labelManagedBy: managedBy},
		[]string{"hold", "-listen", ":" + strconv.Itoa(dast.EgressPort)}, canaryTimeout)
}

func dastCanaryScanner(cfg Config, name, proxy string, targets []string) *corev1.Pod {
	return probePod(cfg, name, map[string]string{LabelRole: RoleDASTScanner, LabelCanary: "true", labelManagedBy: managedBy},
		append(probeArgs(targets, canaryWithin), "-reach", proxy))
}

// capped keeps the first n bytes.
type capped struct {
	b *bytes.Buffer
	n int
}

func (c *capped) Write(p []byte) (int, error) {
	c.b.Write(p[:min(len(p), c.n-c.b.Len())])
	return len(p), nil
}

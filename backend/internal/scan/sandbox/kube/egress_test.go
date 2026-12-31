package kube

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	utilexec "k8s.io/client-go/util/exec"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	"github.com/aupv9/warden/backend/internal/scan/sandbox/sandboxio"
)

const proxyAddr = "10.244.0.9:3128"

var dastConfig = func() Config {
	c := testConfig
	c.Namespace, c.DASTNamespace = dastNS, dastNS
	return c
}()

func networkTool(name string) sandbox.ToolSpec {
	return sandbox.ToolSpec{Name: name, Network: true, Command: []string{"/bin/" + name, "-x"}, Timeout: time.Hour,
		CPUs: "2", Memory: "4g", Pids: 1024, SarifName: "report.json"}
}

func egressSpec() sandbox.EgressSpec {
	return sandbox.EgressSpec{ScanID: testScan, Image: testIO, Timeout: 4 * time.Hour}
}

func TestDASTPodsGolden(t *testing.T) {
	pod, err := scannerPod(networkTool(dast.ToolNuclei), sandbox.RunConfig{ScanID: testScan, Image: testImage, Egress: sandbox.EgressRef{Addr: proxyAddr}},
		dastConfig, input{names: []string{"src"}, bytes: 100, entries: 2, srcDisk: 4096})
	if err != nil {
		t.Fatal(err)
	}
	assertGolden(t, pod, "dast-scanner-pod.golden.json")
	// A tool that cleans up when it is stopped differs in its deadline alone.
	graced := networkTool(dast.ToolNuclei)
	graced.StopGrace = 30 * time.Second
	other, err := scannerPod(graced, sandbox.RunConfig{ScanID: testScan, Image: testImage, Egress: sandbox.EgressRef{Addr: proxyAddr}},
		dastConfig, input{names: []string{"src"}, bytes: 100, entries: 2, srcDisk: 4096})
	if err != nil {
		t.Fatal(err)
	}
	if *other.Spec.ActiveDeadlineSeconds != *pod.Spec.ActiveDeadlineSeconds+30 {
		t.Errorf("deadline %d", *other.Spec.ActiveDeadlineSeconds)
	}
	other.Spec.ActiveDeadlineSeconds = pod.Spec.ActiveDeadlineSeconds
	assertGolden(t, other, "dast-scanner-pod.golden.json")
	if pod, err = egressPod(egressSpec(), dastConfig); err != nil {
		t.Fatal(err)
	}
	assertGolden(t, pod, "dast-egress-pod.golden.json")
}

func TestDASTPodSecurity(t *testing.T) {
	for _, tool := range sandbox.NetworkTools {
		pod, err := scannerPod(networkTool(tool), sandbox.RunConfig{ScanID: testScan, Image: testImage, Egress: sandbox.EgressRef{Addr: proxyAddr}},
			dastConfig, input{names: []string{"src"}})
		if err != nil {
			t.Fatal(err)
		}
		assertHardened(t, pod)
		if pod.Namespace != dastNS || pod.Labels[LabelRole] != RoleDASTScanner {
			t.Errorf("%s: %s %v", tool, pod.Namespace, pod.Labels)
		}
		m := mountsOf(pod, containerScanner)
		if d, ok := m["/data"]; ok != (tool == dast.ToolNuclei) || ok && (d.SubPath != "nuclei" || !d.ReadOnly) {
			t.Errorf("%s: /data %+v", tool, d)
		}
		for _, p := range []string{"/rules", "/run/warden"} {
			if _, ok := m[p]; ok {
				t.Errorf("%s: mounts %s", tool, p)
			}
		}
		want := ioBinary + " wait -marker /ctl/ready -within 1m0s -reach " + proxyAddr +
			" -connect 1.1.1.1:443 -connect $KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT -connect 10.96.0.10:53"
		if got := strings.Join(pod.Spec.InitContainers[0].Command, " "); got != want {
			t.Errorf("%s: io-in command %q", tool, got)
		}
	}
	proxy, err := egressPod(egressSpec(), dastConfig)
	if err != nil {
		t.Fatal(err)
	}
	canaries := []*corev1.Pod{dastCanaryProxy(dastConfig, "warden-canary-0"), dastCanaryScanner(dastConfig, "warden-canary-1", proxyAddr, ProbeTargets)}
	for _, p := range append(canaries, proxy) {
		assertHardened(t, p)
		if len(p.Spec.Volumes) != 0 || len(p.Spec.Containers) != 1 || len(p.Spec.Containers[0].Env) != 0 {
			t.Errorf("%s: %+v", p.Name, p.Spec)
		}
	}
	if canaries[0].Labels[LabelRole] != proxy.Labels[LabelRole] || canaries[1].Labels[LabelRole] != RoleDASTScanner ||
		canaries[0].Labels[LabelScan]+canaries[1].Labels[LabelScan] != "" {
		t.Error("a canary's labels aren't those of the pod it stands for")
	}
}

func TestDASTPodRefusals(t *testing.T) {
	ref := sandbox.EgressRef{Addr: proxyAddr}
	mutate := func(f func(*sandbox.ToolSpec)) sandbox.ToolSpec {
		s := networkTool("zap")
		f(&s)
		return s
	}
	for name, c := range map[string]struct {
		spec sandbox.ToolSpec
		ref  sandbox.EgressRef
		cfg  Config
	}{
		"no proxy":              {networkTool("zap"), sandbox.EgressRef{}, dastConfig},
		"a name":                {networkTool("zap"), sandbox.EgressRef{Addr: "proxy:3128"}, dastConfig},
		"another port":          {networkTool("zap"), sandbox.EgressRef{Addr: "10.244.0.9:443"}, dastConfig},
		"sandbox namespace":     {networkTool("zap"), ref, testConfig},
		"a scanner of uploads":  {mutate(func(s *sandbox.ToolSpec) { s.Name = "trivy" }), ref, dastConfig},
		"the HMAC key":          {mutate(func(s *sandbox.ToolSpec) { s.NeedsHMACKey = true }), ref, dastConfig},
		"a proxy for the rest":  {sandbox.Tools["trivy"], ref, testConfig},
		"no network, DAST tool": {mutate(func(s *sandbox.ToolSpec) { s.Network = false }), ref, dastConfig},
	} {
		if _, err := scannerPod(c.spec, sandbox.RunConfig{ScanID: testScan, Image: testImage, Egress: c.ref}, c.cfg, input{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, f := range map[string]func(*sandbox.EgressSpec){
		"scan id": func(s *sandbox.EgressSpec) { s.ScanID = "x" },
		"tag":     func(s *sandbox.EgressSpec) { s.Image = "warden:dev" },
		"timeout": func(s *sandbox.EgressSpec) { s.Timeout = 0 },
	} {
		s := egressSpec()
		f(&s)
		if _, err := egressPod(s, dastConfig); err == nil {
			t.Errorf("egress %s: accepted", name)
		}
	}
}

// dastCluster is a cluster whose worker runs dynamic scans; its proxies' Pods
// start at once.
func dastCluster(t *testing.T) *cluster {
	c := newCluster(t)
	c.b.DASTNamespace, c.b.DASTIsolationTargets = dastNS, ProbeTargets
	scanner := c.onCreate
	c.onCreate = func(p *corev1.Pod) {
		if p.Labels[LabelRole] != RoleDASTEgress {
			scanner(p)
			return
		}
		p.Status = corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.244.0.9", ContainerStatuses: []corev1.ContainerStatus{running(containerEgress)}}
	}
	c.probe = func(_ []string, stdout io.Writer) error {
		_, err := io.WriteString(stdout, `{"reached":[],"early":["10.96.0.1:443"],"gvisor":true}`)
		return err
	}
	return c
}

func (c *cluster) dastPods(t *testing.T) []string {
	t.Helper()
	list, err := c.cs.CoreV1().Pods(dastNS).List(context.Background(), metav1.ListOptions{})
	must(t, err)
	var out []string
	for _, p := range list.Items {
		out = append(out, p.Name)
	}
	return out
}

func TestRunWithNetwork(t *testing.T) {
	c := dastCluster(t)
	c.scanner = func(d string) []corev1.ContainerStatus {
		if got := c.dastPods(t); !slices.Equal(got, []string{sandbox.ContainerName(testScan, "zap")}) {
			t.Errorf("pods %v", got)
		}
		return []corev1.ContainerStatus{terminated(containerScanner, 1, "Error", "seen"), running(containerOut)}
	}
	rc := runConfig(scanDir(t, false, false))
	rc.Egress.Addr = proxyAddr
	if r := c.b.Run(context.Background(), networkTool("zap"), rc); r.Status != sandbox.Failed || r.Error != "seen" {
		t.Fatalf("%+v", r)
	}
	if got := c.dastPods(t); len(got) != 0 {
		t.Fatalf("left %v", got)
	}

	// A worker that runs no dynamic scans.
	c = newCluster(t)
	if r := c.b.Run(context.Background(), networkTool("zap"), rc); r.Status != sandbox.Failed || !strings.Contains(r.Error, "no namespace") {
		t.Fatalf("%+v", r)
	}
	if _, err := c.b.StartEgress(context.Background(), egressSpec()); err == nil {
		t.Fatal("proxy started")
	}
	if len(c.pods) != 0 {
		t.Fatalf("made %v", c.pods)
	}
}

// A tool with a StopGrace is asked to end through pods/exec, and its report is
// still fetched; ending the context removes the Pod without asking.
func TestRunStopsInGoodOrder(t *testing.T) {
	for name, c := range map[string]struct {
		grace, timeout time.Duration
		deaf           bool
		stop, cancel   time.Duration // -1: before the input is complete
		status         sandbox.ToolStatus
		asked          bool
	}{
		"stopped":              {grace: 10 * time.Second, timeout: time.Minute, stop: 200 * time.Millisecond, status: sandbox.Succeeded, asked: true},
		"out of time":          {grace: 10 * time.Second, timeout: 300 * time.Millisecond, status: sandbox.Succeeded, asked: true},
		"stopped and deaf":     {grace: 300 * time.Millisecond, timeout: time.Minute, deaf: true, stop: 200 * time.Millisecond, status: sandbox.Failed, asked: true},
		"out of time and deaf": {grace: 300 * time.Millisecond, timeout: 300 * time.Millisecond, deaf: true, status: sandbox.Timeout, asked: true},
		"killed":               {grace: 10 * time.Second, timeout: time.Minute, cancel: 300 * time.Millisecond, status: sandbox.Failed},
		"stopped before":       {grace: 10 * time.Second, timeout: time.Minute, stop: -1, status: sandbox.Failed},
	} {
		t.Run(name, func(t *testing.T) {
			cl := dastCluster(t)
			cl.scanner = func(string) []corev1.ContainerStatus {
				return []corev1.ContainerStatus{running(containerScanner), running(containerOut)}
			}
			asked := make(chan []string, 100)
			cl.stop = func(pod string, cmd []string) error {
				if asked <- cmd; c.deaf {
					return nil
				}
				if len(asked) == 1 {
					return errors.New("not running yet") // it is asked again
				}
				must(t, os.WriteFile(filepath.Join(cl.pods[pod], "out", "report.json"), []byte("{}"), 0o644))
				cl.setStatus(pod, corev1.PodRunning, "", nil, []corev1.ContainerStatus{terminated(containerScanner, 0, "Completed", ""), running(containerOut)})
				return nil
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			stop := make(chan struct{})
			switch {
			case c.stop < 0:
				create := cl.onCreate
				cl.onCreate = func(p *corev1.Pod) {
					create(p)
					p.Status.InitContainerStatuses = nil // never ready for its input
				}
				time.AfterFunc(200*time.Millisecond, func() { close(stop) })
			case c.stop > 0:
				time.AfterFunc(c.stop, func() { close(stop) })
			case c.cancel > 0:
				time.AfterFunc(c.cancel, cancel)
			}
			spec, rc := networkTool("scenario"), runConfig(scanDir(t, false, false))
			spec.Timeout, spec.StopGrace = c.timeout, c.grace
			rc.Egress.Addr, rc.Stop = proxyAddr, stop
			began := time.Now()
			r := cl.b.Run(ctx, spec, rc)
			if r.Status != c.status || time.Since(began) > 15*time.Second || (r.Status == sandbox.Failed && r.Error != "cancelled") {
				t.Errorf("%+v after %s", r, time.Since(began))
			}
			if (len(asked) > 0) != c.asked {
				t.Errorf("asked %d times", len(asked))
			}
			if c.asked {
				if cmd := <-asked; !slices.Equal(cmd, []string{"/bin/scenario", "stop"}) {
					t.Errorf("ran %q", cmd)
				}
			}
			if got := cl.dastPods(t); len(got) != 0 {
				t.Errorf("left %v", got)
			}
		})
	}
}

// The API server is reserved: its service's address and those behind it.
func TestReserved(t *testing.T) {
	answer := `{"kind":"APIVersions","versions":["v1"],"serverAddressByClientCIDRs":[{"clientCIDR":"0.0.0.0/0","serverAddress":"172.20.0.3:6443"},{"clientCIDR":"::/0","serverAddress":"[fd00::3]:6443"},{"clientCIDR":"10.0.0.0/8","serverAddress":"api.example"}]}`
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api" {
			status = http.StatusNotFound
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		fmt.Fprint(w, answer)
	}))
	defer srv.Close()
	cs, err := kubernetes.NewForConfig(&rest.Config{Host: srv.URL})
	must(t, err)
	b := dastCluster(t).b
	b.Client, b.InCluster = cs, true
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
	if got, err := b.Reserved(t.Context(), ""); err != nil || fmt.Sprint(got) != "[10.96.0.1 172.20.0.3 fd00::3]" {
		t.Error(got, err)
	}
	status = http.StatusForbidden
	if got, err := b.Reserved(t.Context(), ""); err != nil || fmt.Sprint(got) != "[10.96.0.1]" {
		t.Error(got, err)
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	if got, err := b.Reserved(t.Context(), ""); err == nil {
		t.Error("the API's address is unknown, and that is fine?", got)
	}
}

func TestStartEgress(t *testing.T) {
	c := dastCluster(t)
	eof := make(chan struct{})
	c.egress = func(ctx context.Context, stdin io.Reader, stdout, _ io.Writer) error {
		sc := bufio.NewScanner(stdin)
		for sc.Scan() {
			fmt.Fprintln(stdout, "got", sc.Text())
		}
		close(eof)
		<-ctx.Done()
		return ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	p, err := c.b.StartEgress(ctx, egressSpec())
	if err != nil {
		t.Fatal(err)
	}
	cancel() // the proxy isn't tied to the context it was started with
	if p.Ref() != (sandbox.EgressRef{Addr: proxyAddr}) {
		t.Fatalf("%+v", p.Ref())
	}
	// The policy goes over stdin; nothing of it is in the Pod.
	const word = "in-the-policy"
	fmt.Fprintln(p.Stdin(), word)
	if s, err := bufio.NewReader(p.Stdout()).ReadString('\n'); err != nil || s != "got "+word+"\n" {
		t.Fatal(s, err)
	}
	pod, err := c.cs.CoreV1().Pods(dastNS).Get(context.Background(), sandbox.ContainerName(testScan, "egress"), metav1.GetOptions{})
	must(t, err)
	if b, _ := json.Marshal(pod); strings.Contains(string(b), word) {
		t.Fatal("the policy is in the pod")
	}
	if p.Err() != nil {
		t.Fatal(p.Err())
	}
	for range 2 {
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
	}
	<-eof
	<-p.Done()
	if got := c.dastPods(t); len(got) != 0 {
		t.Fatalf("left %v", got)
	}
	if _, err := p.Stdin().Write([]byte("x")); err == nil {
		t.Fatal("stdin open after Close")
	}
}

// The proxy ends by itself: what it wrote can be read, its error is told
// without anything it printed besides its own message, and a writer is not
// left hanging.
func TestEgressEnds(t *testing.T) {
	c := dastCluster(t)
	c.egress = func(_ context.Context, _ io.Reader, stdout, stderr io.Writer) error {
		fmt.Fprintln(stdout, "report")
		fmt.Fprintln(stderr, "goroutine 1: password")
		fmt.Fprintln(stderr, "warden-egress: gave up")
		return utilexec.CodeExitError{Err: errors.New("command terminated with exit code 3"), Code: 3}
	}
	p, err := c.b.StartEgress(context.Background(), egressSpec())
	if err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(p.Stdout()); err != nil || string(b) != "report\n" {
		t.Fatalf("%q %v", b, err)
	}
	<-p.Done()
	if err := p.Err(); err == nil || !strings.Contains(err.Error(), "gave up") || !strings.Contains(err.Error(), "code 3") || strings.Contains(err.Error(), "password") {
		t.Fatal(err)
	}
	if _, err := p.Stdin().Write([]byte("ping\n")); err == nil {
		t.Fatal("wrote to a proxy that ended")
	}
	must(t, p.Close())
}

func TestStartEgressFailures(t *testing.T) {
	c := dastCluster(t)
	c.onCreate = func(p *corev1.Pod) {
		p.Status.ContainerStatuses = []corev1.ContainerStatus{waiting(containerEgress, "ImagePullBackOff")}
	}
	if _, err := c.b.StartEgress(context.Background(), egressSpec()); err == nil || !strings.Contains(err.Error(), "ImagePullBackOff") {
		t.Fatal(err)
	}
	c.onCreate = func(p *corev1.Pod) { p.Status.Phase = corev1.PodPending }
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := c.b.StartEgress(ctx, egressSpec()); err == nil || !strings.Contains(err.Error(), "timeout") {
		t.Fatal(err)
	}
	if got := c.dastPods(t); len(got) != 0 {
		t.Fatalf("left %v", got)
	}

	// The proxy gets neither its policy nor credentials where the
	// NetworkPolicy doesn't hold, or nobody can tell.
	c = dastCluster(t)
	c.egress = func(context.Context, io.Reader, io.Writer, io.Writer) error {
		t.Error("the proxy was started")
		return nil
	}
	for report, want := range map[string]string{`{"reached":["10.96.0.1:443"],"gvisor":true}`: "NetworkPolicy", "": "without a readable report"} {
		c.probe = func(cmd []string, stdout io.Writer) error {
			if s := strings.Join(cmd, " "); !strings.Contains(s, "-connect 169.254.169.254:80") || !strings.Contains(s, "-within 1m0s") {
				t.Errorf("probe %q", s)
			}
			_, _ = io.WriteString(stdout, report)
			return utilexec.CodeExitError{Err: errors.New("exit"), Code: sandboxio.ExitReached}
		}
		if _, err := c.b.StartEgress(context.Background(), egressSpec()); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", report, err)
		}
	}
	if got := c.dastPods(t); len(got) != 0 {
		t.Fatalf("left %v", got)
	}
}

func TestDASTPodsListedAndKilled(t *testing.T) {
	ctx := context.Background()
	c := dastCluster(t)
	mk := func(namespace, tool string) {
		_, err := c.cs.CoreV1().Pods(namespace).Create(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: sandbox.ContainerName(testScan, tool), Namespace: namespace,
			Labels: map[string]string{labelManagedBy: managedBy, LabelScan: testScan}}}, metav1.CreateOptions{})
		must(t, err)
	}
	for _, tool := range []string{"egress", "zap", "nuclei", "scenario"} {
		mk(dastNS, tool)
	}
	mk(ns, "gitleaks")
	pods, err := c.b.ScannerPods(ctx)
	if err != nil || len(pods) != 5 {
		t.Fatal(pods, err)
	}
	c.b.Kill(testScan, "zap")
	c.b.Kill(testScan, "gitleaks")
	for _, p := range pods {
		must(t, c.b.RemovePod(ctx, p.Name))
	}
	if pods, err = c.b.ScannerPods(ctx); err != nil || len(pods) != 0 {
		t.Fatal(pods, err)
	}
}

func TestDASTCanary(t *testing.T) {
	const ok = `{"tried":["1.1.1.1:443"],"reached":[],"gvisor":true}`
	for _, c := range []struct {
		name        string
		code        int32
		report      string
		probeCode   int
		probeReport string
		want        CanaryResult
		errHas      string
	}{
		{"good", 0, ok, 0, ok, CanaryResult{Tried: []string{"1.1.1.1:443"}, GVisor: true}, ""},
		{"open", sandboxio.ExitReached, `{"reached":["1.1.1.1:443"],"gvisor":true}`, 0, ok, CanaryResult{Reached: []string{"1.1.1.1:443"}, GVisor: true}, ""},
		{"no proxy", sandboxio.ExitReached, `{"missing":["` + proxyAddr + `"],"gvisor":true}`, 0, ok, CanaryResult{NoProxy: true, GVisor: true}, ""},
		{"missing hidden by the exit", 0, `{"missing":["` + proxyAddr + `"],"gvisor":true}`, 0, ok, CanaryResult{}, "disagrees"},
		{"proxy reaches the API", 0, ok, sandboxio.ExitReached, `{"reached":["10.96.0.1:443"],"gvisor":true}`,
			CanaryResult{Tried: []string{"1.1.1.1:443"}, GVisor: true, ProxyReached: []string{"10.96.0.1:443"}}, ""},
		{"probe fails", 0, ok, 2, "", CanaryResult{}, "probing from the proxy's pod"},
		{"probe floods", 0, ok, 0, strings.Repeat("x", 1<<20), CanaryResult{}, "without a readable report"},
	} {
		t.Run(c.name, func(t *testing.T) {
			cl := dastCluster(t)
			mk := func(name string, age time.Duration) {
				_, err := cl.cs.CoreV1().Pods(dastNS).Create(context.Background(), &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: dastNS,
					CreationTimestamp: metav1.NewTime(time.Now().Add(-age)),
					Labels:            map[string]string{labelManagedBy: managedBy, LabelCanary: "true", LabelRole: RoleDASTEgress}}}, metav1.CreateOptions{})
				must(t, err)
			}
			mk("warden-canary-old", time.Hour)
			mk("warden-canary-new", time.Second) // another worker's
			inner := cl.onCreate
			cl.onCreate = func(p *corev1.Pod) {
				inner(p)
				if p.Labels[LabelRole] == RoleDASTScanner {
					if args := strings.Join(p.Spec.Containers[0].Args, " "); !strings.Contains(args, "-reach "+proxyAddr) || !strings.Contains(args, "-connect 1.1.1.1:443") {
						t.Errorf("args %q", args)
					}
					p.Status = corev1.PodStatus{Phase: corev1.PodFailed, ContainerStatuses: []corev1.ContainerStatus{terminated(containerCanary, c.code, "", c.report)}}
				}
			}
			cl.probe = func(cmd []string, stdout io.Writer) error {
				if s := strings.Join(cmd, " "); !strings.Contains(s, "-connect 169.254.169.254:80") || !strings.Contains(s, "KUBERNETES_SERVICE_HOST") {
					t.Errorf("probe %q", s)
				}
				io.WriteString(stdout, c.probeReport)
				if c.probeCode != 0 {
					return utilexec.CodeExitError{Err: errors.New("exit"), Code: c.probeCode}
				}
				return nil
			}
			res, err := cl.b.DASTCanary(context.Background())
			if c.errHas != "" {
				if err == nil || !strings.Contains(err.Error(), c.errHas) {
					t.Fatal(err)
				}
			} else if err != nil || !equalResult(res, c.want) {
				t.Fatalf("%+v %v", res, err)
			}
			if got := cl.dastPods(t); !slices.Equal(got, []string{"warden-canary-new"}) {
				t.Fatalf("pods %v", got)
			}
		})
	}
}

func equalResult(a, b CanaryResult) bool {
	return slices.Equal(a.Reached, b.Reached) && slices.Equal(a.Tried, b.Tried) && slices.Equal(a.ProxyReached, b.ProxyReached) &&
		a.GVisor == b.GVisor && a.NoProxy == b.NoProxy
}

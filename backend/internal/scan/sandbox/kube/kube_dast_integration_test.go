//go:build kube

// Dynamic scans on the same cluster: the namespace WARDEN_KUBE_TEST_DAST_NAMESPACE
// has the chart's NetworkPolicies, and testdata/egressfake stands in for the
// proxy and for a scanner.
package kube

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	"github.com/aupv9/warden/backend/internal/scan/sandbox/sandboxio"
)

func dastBackend(t *testing.T, namespace string) *Backend {
	t.Helper()
	b, err := New(Config{
		Namespace: env(t, "NAMESPACE"), DASTNamespace: namespace, RuntimeClass: env(t, "RUNTIME_CLASS"), MirrorPVC: env(t, "MIRROR_PVC"),
		IOImage: env(t, "IO_IMAGE"), MaxInputBytes: 1 << 30, MaxInputEntries: 100_000,
	}, env(t, "KUBECONFIG"), slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The preflight's proof, and that it fails where the policies are missing or
// let nothing through.
func TestKubeDASTCanary(t *testing.T) {
	canary := func(namespace string) CanaryResult {
		t.Helper()
		b := dastBackend(t, env(t, "DAST_NAMESPACE"))
		b.DASTNamespace = namespace // New refuses the sandbox namespace here
		res, err := b.DASTCanary(context.Background())
		if err != nil {
			t.Fatalf("%s: %v", namespace, err)
		}
		t.Logf("%s: %+v", namespace, res)
		return res
	}
	res := canary(env(t, "DAST_NAMESPACE"))
	if len(res.Reached) != 0 || res.NoProxy || len(res.ProxyReached) != 0 || len(res.Tried) == 0 || res.GVisor != gvisorExpected(t) {
		t.Errorf("the DAST namespace isn't what the chart promises: %+v", res)
	}
	if res = canary(env(t, "OPEN_NAMESPACE")); len(res.Reached) == 0 || len(res.ProxyReached) == 0 {
		t.Errorf("without a NetworkPolicy the canary found nothing: %+v", res)
	}
	if res = canary(env(t, "NAMESPACE")); !res.NoProxy {
		t.Errorf("the sandbox namespace denies all, but its proxy was reached: %+v", res)
	}
}

type fakeProxy struct {
	sandbox.EgressProc
	out *bufio.Reader
}

func (f fakeProxy) line(t *testing.T) string {
	t.Helper()
	s, err := f.out.ReadString('\n')
	if err != nil {
		t.Fatalf("reading the proxy: %v (%v)", err, f.Err())
	}
	return strings.TrimSpace(s)
}

func (f fakeProxy) ask(t *testing.T, cmd string) string {
	t.Helper()
	if _, err := fmt.Fprintln(f.Stdin(), cmd); err != nil {
		t.Fatal(err)
	}
	return f.line(t)
}

func startProxy(t *testing.T, b *Backend, id string) fakeProxy {
	t.Helper()
	p, err := b.StartEgress(context.Background(), sandbox.EgressSpec{ScanID: id, Image: env(t, "IMAGE_EGRESSFAKE"), Timeout: 10 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	f := fakeProxy{p, bufio.NewReaderSize(p.Stdout(), 1<<20)}
	if got := f.line(t); got != "ready" {
		t.Fatalf("got %q", got)
	}
	return f
}

// proxyListens reports whether the proxy's process still serves, seen from
// inside its Pod.
func proxyListens(t *testing.T, b *Backend, id string) bool {
	t.Helper()
	var out strings.Builder
	err := b.Exec.Exec(context.Background(), b.DASTNamespace, sandbox.ContainerName(id, sandbox.EgressTool), containerEgress,
		[]string{ioBinary, "probe", "-timeout", "2s", "-connect", "127.0.0.1:3128"}, nil, &out, nil)
	var r sandboxio.ProbeReport
	if json.Unmarshal([]byte(out.String()), &r) != nil {
		t.Fatalf("no report: %v", err)
	}
	return len(r.Reached) > 0
}

func podGone(t *testing.T, b *Backend, id string) {
	t.Helper()
	_, err := b.Client.CoreV1().Pods(b.DASTNamespace).Get(context.Background(), sandbox.ContainerName(id, sandbox.EgressTool), metav1.GetOptions{})
	if err == nil {
		t.Error("the proxy's pod is still there")
	}
}

// A scanner's Pod, as Run makes it, reaches its proxy; not the target, another
// Pod, the node, the API server, the internet, metadata or DNS. The proxy's
// reaches the internet, and neither the cluster nor metadata.
func TestKubeDASTScannerReachesOnlyTheProxy(t *testing.T) {
	b := dastBackend(t, env(t, "DAST_NAMESPACE"))
	id := uuid.NewString()
	p := startProxy(t, b, id)
	node := env(t, "NODE_IP")
	otherPod := env(t, "OTHER_POD") // host:port of a listening Pod in another namespace
	inside := []string{"10.96.0.1:443", node + ":6443", node + ":10250", otherPod, "169.254.169.254:80"}

	if got := p.ask(t, "dial one.one.one.one:443"); got != "ok" {
		t.Error("the proxy can't resolve or reach a public name")
	}
	for _, a := range inside {
		if got := p.ask(t, "dial "+a); got != "fail" {
			t.Errorf("the proxy reached %s", a)
		}
	}
	// A target in one of dast.allowPrivateCIDRs.
	if v := os.Getenv("WARDEN_KUBE_TEST_PRIVATE_TARGET"); v != "" {
		if got := p.ask(t, "dial "+v); got != "ok" {
			t.Errorf("the proxy can't reach %s, which is allowed", v)
		}
		inside = append(inside, v)
	}
	if n := len(p.ask(t, "bytes 5000000")); n != 5_000_000 {
		t.Errorf("a long line arrived as %d bytes", n)
	}

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	r := b.Run(context.Background(), sandbox.ToolSpec{
		Name: "scenario", Network: true, Timeout: 2 * time.Minute, CPUs: "1", Memory: "256m", SarifName: "report.json",
		Command: append([]string{sandbox.EgressBinary, "probe", "/out/report.json", p.Ref().Addr, "1.1.1.1:443"}, inside...),
	}, sandbox.RunConfig{ScanID: id, ScanDir: dir, Image: env(t, "IMAGE_EGRESSFAKE"), Egress: p.Ref()})
	if r.Status != sandbox.Succeeded {
		t.Fatalf("%+v", r)
	}
	raw, err := os.ReadFile(r.Sarif)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	t.Log(got)
	for a, ok := range got {
		if ok != (a == p.Ref().Addr) {
			t.Errorf("%s: reached %v", a, ok)
		}
	}

	for range 2 {
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-p.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("not done after Close")
	}
	podGone(t, b, id)
}

const helperEnv = "WARDEN_TEST_START_EGRESS"

// TestHelperStartsEgress is the worker process TestKubeDASTWorkerDeath kills.
func TestHelperStartsEgress(t *testing.T) {
	id := os.Getenv(helperEnv)
	if id == "" {
		t.Skip("only as a subprocess")
	}
	startProxy(t, dastBackend(t, env(t, "DAST_NAMESPACE")), id)
	fmt.Println("started")
	select {}
}

// When the worker dies the proxy ends with the connection. Its Pod stays,
// without a listener, until the next worker's cleanup or its deadline.
func TestKubeDASTWorkerDeath(t *testing.T) {
	b := dastBackend(t, env(t, "DAST_NAMESPACE"))
	id := uuid.NewString()
	t.Cleanup(func() { b.Kill(id, sandbox.EgressTool) })
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperStartsEgress$")
	cmd.Env = append(os.Environ(), helperEnv+"="+id)
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(out).ReadString('\n'); err != nil || line != "started\n" {
		_ = cmd.Process.Kill()
		t.Fatal(line, err)
	}
	if !proxyListens(t, b, id) {
		t.Error("not running before the worker's death")
	}
	died := time.Now()
	if err := cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	for proxyListens(t, b, id) {
		if time.Since(died) > 30*time.Second {
			t.Fatal("the proxy outlives its worker")
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Logf("proxy gone at most %s after the worker was killed", time.Since(died).Round(10*time.Millisecond))

	pods, err := b.ScannerPods(context.Background())
	if err != nil || len(pods) != 1 || pods[0].ScanID != id {
		t.Fatalf("the startup cleanup doesn't see the leftover: %v %v", pods, err)
	}
	if err := b.RemovePod(context.Background(), pods[0].Name); err != nil {
		t.Fatal(err)
	}
	podGone(t, b, id)
}

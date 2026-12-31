//go:build integration

package sandbox

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
)

// These need a Docker Engine 28 or later on this machine (its containers'
// view of the host is the point) and run on every runtime it has of runsc and
// runc: runsc is what production uses.

func docker(t *testing.T, args ...string) string {
	t.Helper()
	out, err := ExecRunner{}.Run(context.Background(), append([]string{"docker"}, args...)...)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// fakeImage builds testdata/egressfake into an image, as warden-egress.
func fakeImage(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(dir, "warden-egress"), "./testdata/egressfake")
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM scratch\nCOPY warden-egress "+EgressBinary+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return docker(t, "build", "-q", dir)
}

func eachRuntime(t *testing.T, fn func(t *testing.T, runtime string)) {
	known, err := Runtimes(context.Background(), ExecRunner{})
	if err != nil {
		t.Fatal(err)
	}
	for _, rt := range []string{"runsc", "runc"} {
		t.Run(rt, func(t *testing.T) {
			if !slices.Contains(known, rt) {
				t.Skip("docker has no " + rt)
			}
			fn(t, rt)
		})
	}
}

// egressNet is a dast.docker_network of the test's own.
func egressNet(t *testing.T) string {
	name := "sandbox-test-egress-" + uuid.NewString()[:8]
	t.Cleanup(func() {
		_, _ = ExecRunner{}.Run(context.Background(), "docker", "network", "rm", "--", name)
	})
	return name
}

type fake struct {
	EgressProc
	out *bufio.Reader
}

func startFake(t *testing.T, spec EgressSpec) fake {
	t.Helper()
	p, err := StartEgress(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	f := fake{p, bufio.NewReaderSize(p.Stdout(), 1<<20)}
	if got := f.line(t); got != "ready" {
		t.Fatalf("got %q", got)
	}
	return f
}

func (f fake) line(t *testing.T) string {
	t.Helper()
	s, err := f.out.ReadString('\n')
	if err != nil {
		t.Fatalf("reading the proxy: %v (%v)", err, f.Err())
	}
	return strings.TrimSpace(s)
}

func (f fake) ask(t *testing.T, cmd string) string {
	t.Helper()
	if _, err := fmt.Fprintln(f.Stdin(), cmd); err != nil {
		t.Fatal(err)
	}
	return f.line(t)
}

func gone(t *testing.T, scanID string, within time.Duration) {
	t.Helper()
	for end := time.Now().Add(within); ; time.Sleep(100 * time.Millisecond) {
		if docker(t, "ps", "--all", "--quiet", "--filter", "name="+ContainerName(scanID, EgressTool)) == "" {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("proxy still there after %s", within)
		}
	}
}

// hostListener accepts on every address of the host and returns one address
// per interface.
func hostListener(t *testing.T) (port string, addrs []string) {
	t.Helper()
	l, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, port, _ = net.SplitHostPort(l.Addr().String())
	ifs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range ifs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			addrs = append(addrs, net.JoinHostPort(n.IP.String(), port))
		}
	}
	return port, addrs
}

func firstHost(t *testing.T, network string) string {
	t.Helper()
	_, n, err := net.ParseCIDR(docker(t, "network", "inspect", "--format", "{{(index .IPAM.Config 0).Subnet}}", network))
	if err != nil {
		t.Fatal(err)
	}
	ip := n.IP.To4()
	ip[3]++
	return ip.String()
}

func probe(t *testing.T, image, runtime, scanID string, ref EgressRef, addrs []string) map[string]bool {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	spec := ToolSpec{
		Name: "scenario", Network: true, Timeout: time.Minute, CPUs: "1", Memory: "256m", SarifName: "report.json",
		Command: append([]string{EgressBinary, "probe", "/out/report.json"}, addrs...),
	}
	r := Run(context.Background(), spec, RunConfig{ScanID: scanID, ScanDir: dir, Image: image, Runtime: runtime, Egress: ref})
	if r.Status != Succeeded {
		t.Fatalf("%+v", r)
	}
	b, err := os.ReadFile(r.Sarif)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	return got
}

// A scanner reaches its proxy and nothing else: not the host (a listener on
// 0.0.0.0, at every address the host has), not the target it scans, another
// scan's proxy, the internet, cloud metadata or DNS. The proxy reaches out.
func TestScannerReachesOnlyItsProxy(t *testing.T) {
	image := fakeImage(t)
	eachRuntime(t, func(t *testing.T, rt string) {
		network := egressNet(t)
		id, otherID := uuid.NewString(), uuid.NewString()
		spec := EgressSpec{ScanID: id, Image: image, Runtime: rt, Network: network, Timeout: 5 * time.Minute}
		p := startFake(t, spec)
		spec.ScanID = otherID
		other := startFake(t, spec)

		// A target the proxy could be told to scan, on the way out.
		target := docker(t, "run", "--detach", "--interactive", "--rm", "--network", network, "--entrypoint", EgressBinary, image)
		t.Cleanup(func() { _, _ = ExecRunner{}.Run(context.Background(), "docker", "rm", "--force", target) })
		targetIP := docker(t, "inspect", "--format", `{{(index .NetworkSettings.Networks "`+network+`").IPAddress}}`, target)
		proxyOut := docker(t, "inspect", "--format", `{{(index .NetworkSettings.Networks "`+network+`").IPAddress}}`, ContainerName(id, EgressTool))

		// After the networks exist, so their bridges' addresses are included.
		port, host := hostListener(t)
		gateway := net.JoinHostPort(firstHost(t, network), port)
		if !slices.Contains(host, gateway) {
			t.Fatalf("the egress network's gateway %s isn't the host's: %v", gateway, host)
		}
		if res, err := Reserved(context.Background(), network); err != nil || !slices.Contains(res, netip.MustParseAddr(firstHost(t, network))) {
			t.Errorf("the host's address isn't reserved: %v %v", res, err)
		}
		if s := p.Ref().Subnet; !s.Contains(netip.MustParseAddrPort(p.Ref().Addr).Addr()) || s.Contains(netip.MustParseAddr(proxyOut)) {
			t.Errorf("the scan's network is %s", s)
		}
		unreachable := append(slices.Clone(host),
			net.JoinHostPort(firstHost(t, p.Ref().Network), port),
			net.JoinHostPort(targetIP, "3128"), net.JoinHostPort(proxyOut, "3128"), other.Ref().Addr,
			"1.1.1.1:443", "169.254.169.254:80")

		if got := p.ask(t, "dial "+gateway); got != "ok" {
			t.Error("the proxy has no way out")
		}
		if got := p.ask(t, "dial "+net.JoinHostPort(targetIP, "3128")); got != "fail" {
			t.Error("containers on the egress network reach each other")
		}
		got := probe(t, image, rt, id, p.Ref(), append([]string{p.Ref().Addr}, unreachable...))
		t.Log(got)
		if !got[p.Ref().Addr] {
			t.Error("the scanner can't reach its proxy")
		}
		for a, ok := range got {
			if ok && a != p.Ref().Addr {
				t.Errorf("the scanner reached %s", a)
			}
		}

		// The control: on a merely internal network the same listener answers.
		plain := "sandbox-test-plain-" + id[:8]
		docker(t, "network", "create", "--internal", plain)
		t.Cleanup(func() { _, _ = ExecRunner{}.Run(context.Background(), "docker", "network", "rm", plain) })
		out := t.TempDir()
		_ = os.Chmod(out, 0o777)
		addr := net.JoinHostPort(firstHost(t, plain), port)
		docker(t, "run", "--rm", "--runtime", rt, "--network", plain, "-v", out+":/out", "--entrypoint", EgressBinary, image, "probe", "/out/r.json", addr)
		if b, _ := os.ReadFile(filepath.Join(out, "r.json")); !strings.Contains(string(b), `"`+addr+`":true`) {
			t.Errorf("control: the host isn't reachable on a plain internal network (%s); the test proves nothing", b)
		}

		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-p.Done():
		case <-time.After(10 * time.Second):
			t.Fatal("not done after Close")
		}
		gone(t, id, 0)
		if nets, err := ScanNetworks(context.Background(), ExecRunner{}); err != nil || nets[id] != "" || nets[otherID] == "" {
			t.Fatal(nets, err)
		}
	})
}

func TestProbeIsolationForReal(t *testing.T) {
	if err := ProbeIsolation(context.Background(), ExecRunner{}); err != nil {
		t.Fatal(err)
	}
}

func TestEgressProtocolStreams(t *testing.T) {
	image := fakeImage(t)
	eachRuntime(t, func(t *testing.T, rt string) {
		network := egressNet(t)
		id := uuid.NewString()
		spec := EgressSpec{ScanID: id, Image: image, Runtime: rt, Network: network, Timeout: 5 * time.Minute}
		p := startFake(t, spec)
		if n := len(p.ask(t, "bytes 20000000")); n != 20_000_000 {
			t.Fatalf("a long line arrived as %d bytes", n)
		}
		// Closing stdin alone ends the proxy.
		_ = p.Stdin().Close()
		select {
		case <-p.Done():
		case <-time.After(10 * time.Second):
			t.Fatal("still running with stdin closed")
		}
		if p.Err() != nil {
			t.Fatal(p.Err())
		}
		gone(t, id, 5*time.Second)

		// The same scan id again (a network was left), and an exit status.
		// What was written before the exit can still be read.
		p = startFake(t, spec)
		fmt.Fprintln(p.Stdin(), "bytes 50000")
		fmt.Fprintln(p.Stdin(), "exit 3")
		<-p.Done()
		b, _ := io.ReadAll(p.out)
		if len(b) != 50_001 {
			t.Errorf("%d bytes of the last words", len(b))
		}
		if err := p.Err(); err == nil || !strings.Contains(err.Error(), "exit status 3") || !strings.Contains(err.Error(), "gave up") ||
			strings.Contains(err.Error(), "password") {
			t.Fatal(err)
		}

		// The backstop.
		spec.ScanID, spec.Timeout = uuid.NewString(), 2*time.Second
		p = startFake(t, spec)
		<-p.Done()
		gone(t, spec.ScanID, 5*time.Second)
	})
}

// Close while a scanner still runs: its network goes at once.
func TestCloseCutsARunningScannerOff(t *testing.T) {
	image := fakeImage(t)
	eachRuntime(t, func(t *testing.T, rt string) {
		id := uuid.NewString()
		p := startFake(t, EgressSpec{ScanID: id, Image: image, Runtime: rt, Network: egressNet(t), Timeout: 5 * time.Minute})
		dir := t.TempDir()
		_ = os.MkdirAll(filepath.Join(dir, "src"), 0o755)
		done := make(chan ToolRun)
		go func() {
			done <- Run(context.Background(), ToolSpec{Name: "zap", Network: true, Timeout: time.Minute, CPUs: "1", Memory: "256m",
				Command: []string{"/usr/local/bin/warden-egress"}, // without stdin it ends at once; -i isn't given
			}, RunConfig{ScanID: id, ScanDir: dir, Image: image, Runtime: rt, Egress: p.Ref()})
		}()
		<-done
		// A container that stays: started by hand on the scan's network.
		c := docker(t, "run", "--detach", "--interactive", "--runtime", rt, "--network", p.Ref().Network, "--entrypoint", EgressBinary, image)
		t.Cleanup(func() { _, _ = ExecRunner{}.Run(context.Background(), "docker", "rm", "--force", c) })
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
		if nets, err := ScanNetworks(context.Background(), ExecRunner{}); err != nil || nets[id] != "" {
			t.Fatal(nets, err)
		}
	})
}

const helperEnv = "WARDEN_TEST_START_EGRESS"

// TestHelperStartsEgress is the worker process TestWorkerDeathEndsTheProxy kills.
func TestHelperStartsEgress(t *testing.T) {
	v := os.Getenv(helperEnv)
	if v == "" {
		t.Skip("only as a subprocess")
	}
	var spec EgressSpec
	if err := json.Unmarshal([]byte(v), &spec); err != nil {
		t.Fatal(err)
	}
	p, err := StartEgress(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("started", p.Ref().Addr)
	select {}
}

func TestWorkerDeathEndsTheProxy(t *testing.T) {
	image := fakeImage(t)
	eachRuntime(t, func(t *testing.T, rt string) {
		network := egressNet(t)
		// Alone, or with its docker CLI, as when its container is killed.
		for _, group := range []bool{false, true} {
			spec := EgressSpec{ScanID: uuid.NewString(), Image: image, Runtime: rt, Network: network, Timeout: 5 * time.Minute}
			t.Cleanup(func() { _ = removeEgress(ExecRunner{}, spec.ScanID) })
			v, _ := json.Marshal(spec)
			cmd := exec.Command(os.Args[0], "-test.run=^TestHelperStartsEgress$")
			cmd.Env = append(os.Environ(), helperEnv+"="+string(v))
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			line, err := bufio.NewReader(out).ReadString('\n')
			if err != nil || !strings.HasPrefix(line, "started ") {
				t.Fatal(line, err)
			}
			if docker(t, "ps", "--quiet", "--filter", "name="+ContainerName(spec.ScanID, EgressTool)) == "" {
				t.Fatal("not running")
			}
			pid := cmd.Process.Pid
			if group {
				pid = -pid
			}
			died := time.Now()
			if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
				t.Fatal(err)
			}
			_ = cmd.Wait()
			gone(t, spec.ScanID, 8*time.Second)
			t.Logf("%s, with its docker CLI %v: proxy gone %s after the worker was killed", rt, group, time.Since(died).Round(10*time.Millisecond))

			// What stays is the network, which the next start removes.
			nets, err := ScanNetworks(context.Background(), ExecRunner{})
			if err != nil || nets[spec.ScanID] == "" {
				t.Fatal(nets, err)
			}
			if err := RemoveScanNetwork(context.Background(), ExecRunner{}, nets[spec.ScanID]); err != nil {
				t.Fatal(err)
			}
		}
	})
}

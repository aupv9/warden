//go:build integration

package egress

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aupv9/warden/backend/internal/dast"
	worker "github.com/aupv9/warden/backend/internal/dast/session"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
)

func command(t *testing.T, env []string, name string, args ...string) string {
	t.Helper()
	c := exec.CommandContext(context.Background(), name, args...)
	c.Env = append(os.Environ(), env...)
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

type containerProc struct {
	name string
	in   io.WriteCloser
	out  io.Reader
	done chan struct{}
	once sync.Once
}

func (p *containerProc) Stdin() io.WriteCloser  { return p.in }
func (p *containerProc) Stdout() io.Reader      { return p.out }
func (p *containerProc) Ref() sandbox.EgressRef { return sandbox.EgressRef{} }
func (p *containerProc) Done() <-chan struct{}  { return p.done }
func (p *containerProc) Err() error             { return nil }
func (p *containerProc) Close() error {
	p.once.Do(func() { _ = p.in.Close(); _ = exec.Command("docker", "rm", "-f", p.name).Run() })
	return nil
}

// TestBinaryInContainer drives the real binary, with the hardening of a
// sandbox, against a target in another container, through the worker's client.
// WARDEN_TEST_RUNTIME=runsc runs it under gVisor. Linux only: the test talks to
// the containers' addresses.
func TestBinaryInContainer(t *testing.T) {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	id := "egress-test-" + hex.EncodeToString(b)
	runtime := os.Getenv("WARDEN_TEST_RUNTIME")
	if runtime == "" {
		runtime = "runc"
	}
	dir := t.TempDir()
	static := []string{"CGO_ENABLED=0"}
	command(t, static, "go", "build", "-o", filepath.Join(dir, "warden-egress"), "../../../cmd/warden-egress")
	command(t, static, "go", "build", "-o", filepath.Join(dir, "target"), "./testdata/target/main.go")
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM scratch\nCOPY warden-egress target /\nUSER 65532:65532\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	command(t, nil, "docker", "build", "-q", "-t", id, dir)
	inside, outside := id+"-in", id+"-out"
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "-f", id, id+"-target").Run()
		_ = exec.Command("docker", "network", "rm", inside, outside).Run()
		_ = exec.Command("docker", "rmi", "-f", id).Run()
	})
	command(t, nil, "docker", "network", "create", "--internal", inside)
	command(t, nil, "docker", "network", "create", outside)
	pass := secret()
	command(t, []string{"PASS=" + pass}, "docker", "run", "-d", "--name", id+"-target", "--network", outside, "-e", "PASS", id, "/target")
	address := func(name, network string) string {
		return command(t, nil, "docker", "inspect", "-f", `{{(index .NetworkSettings.Networks "`+network+`").IPAddress}}`, name)
	}
	ip := address(id+"-target", outside)

	begin := func() (*worker.Session, string, *syncBuffer) {
		_ = exec.Command("docker", "rm", "-f", id).Run()
		command(t, nil, "docker", "create", "-i", "--name", id, "--runtime", runtime, "--network", inside, "--network", outside,
			"--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--memory=512m", "--pids-limit=128", id, "/warden-egress")
		c := exec.CommandContext(context.Background(), "docker", "start", "-ai", id)
		stderr := &syncBuffer{}
		in, _ := c.StdinPipe()
		out, _ := c.StdoutPipe()
		c.Stderr = stderr
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		proc := &containerProc{name: id, in: in, out: out, done: make(chan struct{})}
		t.Cleanup(func() { _ = proc.Close() })
		pol := testPolicy(t, "https://"+ip+":8443")
		pol.InsecureTLS = true
		pol.Address = dast.AddressPolicy{AllowPrivate: []netip.Prefix{netip.PrefixFrom(netip.MustParseAddr(ip), 32)}}
		pol.Actors = []dast.EgressActor{loginActor("alice", "alice", pass)}
		pol.Clients[0].Actor = "alice"
		pol.AuthCheck = &dast.AuthCheck{Path: "/me", Status: 200}
		start := time.Now()
		s, err := worker.Start(t.Context(), proc, pol)
		if err != nil {
			t.Fatalf("%v\n%s", err, stderr)
		}
		t.Logf("%s: ready after %v", runtime, time.Since(start))
		return s, net.JoinHostPort(address(id, inside), "3128"), stderr
	}

	s, addr, stderr := begin()
	r := &rig{t: t, addr: addr, ca: x509.NewCertPool()}
	r.ca.AppendCertsFromPEM(s.CA())
	base := "https://" + ip + ":8443"
	c := r.client("zap")
	if got := get(t, c, base+"/echo"); got.body != "true|sid="+redacted+"|"+redacted {
		t.Errorf("%+v", got)
	}
	if got := get(t, c, base+"/away"); got.status != 302 {
		t.Errorf("%+v", got)
	}
	if got := get(t, c, base+"/admin"); got.why() != dast.BlockScope {
		t.Errorf("%+v", got)
	}
	if got := r.raw("CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n" + proxyAuth("zap") + "\r\n"); got.why() != dast.BlockOrigin {
		t.Errorf("%+v", got)
	}
	rep := s.Stop(t.Context())
	if rep.Halted != "" || len(rep.Endpoints) != 2 || !rep.Endpoints[0].Normal || rep.Auth["alice"] != dast.AuthOK || rep.TLS == nil || rep.TLS.VerifyError == "" ||
		rep.Blocked[dast.BlockScope] != 1 || rep.Blocked[dast.BlockOrigin] != 1 {
		t.Errorf("%+v %+v", rep, rep.TLS)
	}
	if strings.Contains(stderr.String(), pass) {
		t.Error("a secret in the log")
	}

	// The worker goes away with a request under way.
	s, r.addr, _ = begin()
	r.ca.AppendCertsFromPEM(s.CA())
	go func() { _, _ = r.client("zap").Get(base + "/slow") }()
	time.Sleep(time.Second)
	killed := time.Now()
	s.Kill()
	for !strings.Contains(command(t, nil, "docker", "logs", id+"-target"), "slow ended") {
		if time.Since(killed) > 5*time.Second {
			t.Fatal("the request goes on")
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Logf("traffic ended %v after Kill", time.Since(killed))
	if d := time.Since(killed); d > 2*time.Second { // with docker's own time
		t.Errorf("Kill took %v", d)
	}
}

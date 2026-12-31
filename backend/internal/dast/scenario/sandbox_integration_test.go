//go:build integration

package scenario

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/engine"
)

// The runner as it is deployed: a static binary in an empty image, hardened
// like every scanner, under gVisor where it is installed. The fake proxy
// listens on the docker bridge; isolating the network is the sandbox's matter.
func TestInSandbox(t *testing.T) {
	docker := func(args ...string) string {
		t.Helper()
		b, err := exec.Command("docker", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %s: %v\n%s", args[0], err, b)
		}
		return strings.TrimSpace(string(b))
	}
	runtime := "runc"
	if strings.Contains(docker("info", "--format", "{{json .Runtimes}}"), `"runsc"`) {
		runtime = "runsc"
	}
	t.Log("runtime", runtime)
	gateway := docker("network", "inspect", "bridge", "--format", "{{(index .IPAM.Config 0).Gateway}}")

	dir := t.TempDir()
	build := exec.Command("go", "build", "-trimpath", "-o", dir+"/warden-scenario", "github.com/aupv9/warden/backend/cmd/warden-scenario")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	writeFile(t, dir+"/Dockerfile", []byte("FROM scratch\nCOPY warden-scenario /usr/local/bin/warden-scenario\nENV PATH=/usr/local/bin\n"))
	image := "scenario-test-" + randomText(8)
	docker("build", "-q", "-t", image, dir)
	t.Cleanup(func() { _ = exec.Command("docker", "rmi", "-f", image).Run() })

	start := func(t *testing.T, in engine.Input) (name, out string) {
		t.Helper()
		spec := Tool{}.Spec(in)
		files, err := Tool{}.Files(in)
		if err != nil {
			t.Fatal(err)
		}
		src, out := t.TempDir(), t.TempDir()
		for n, b := range files {
			writeFile(t, src+"/"+n, b)
			_ = os.Chmod(src+"/"+n, 0o644)
		}
		for _, d := range []string{src, out, filepath.Dir(src)} {
			_ = os.Chmod(d, 0o777)
		}
		name = "scenario-run-" + randomText(8)
		t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
		docker(append([]string{"run", "-d", "--name", name, "--runtime=" + runtime, "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
			"--user", "65532:65532", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=256", "--cpus=" + spec.CPUs,
			"--memory=" + spec.Memory, "-v", src + ":/src:ro", "-v", out + ":/out:rw", "--entrypoint", spec.Command[0], image}, spec.Command[1:]...)...)
		return name, out
	}
	serve := func(t *testing.T, h http.Handler) *fakeProxy {
		p := newFakeProxy(t, h)
		l, err := net.Listen("tcp", net.JoinHostPort(gateway, "0"))
		if err != nil {
			t.Fatal(err)
		}
		h = p.Config.Handler
		p.Close()
		p.Server = &httptest.Server{Listener: l, Config: &http.Server{Handler: h}}
		p.Start()
		t.Cleanup(p.Close)
		return p
	}
	result := func(t *testing.T, name, out string, in engine.Input) engine.Output {
		t.Helper()
		if code := docker("wait", name); code != "0" {
			t.Fatalf("exit %s: %s", code, docker("logs", name))
		}
		o, err := Tool{}.Parse(t.Context(), out+"/scenario.json", in)
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	var bodies [][]byte
	for _, e := range Examples() {
		bodies = append(bodies, e.Body)
	}

	t.Run("race", func(t *testing.T) {
		s := newShop("withdraw-race")
		p := serve(t, s)
		in := p.input(bodies...)
		in.Minutes = 2
		name, out := start(t, in)
		o := result(t, name, out, in)
		for _, x := range o.Outcomes {
			want := dast.Passed
			if x.Key == "withdraw-race" {
				want = dast.Violated
			}
			if x.Result != want {
				t.Errorf("%+v", x)
			}
		}
		if left := s.left(); len(left) > 0 {
			t.Errorf("left behind %v", left)
		}
	})

	t.Run("stopped", func(t *testing.T) {
		s := newShop("")
		reached := make(chan struct{})
		p := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/voucher") {
				close(reached)
				<-r.Context().Done() // hangs
				return
			}
			s.ServeHTTP(w, r)
		}))
		in := p.input(bodies[slices.IndexFunc(Examples(), func(d Draft) bool { return d.Key == "voucher-once" })])
		name, out := start(t, in)
		select {
		case <-reached:
		case <-time.After(time.Minute):
			t.Fatal("never got there")
		}
		began := time.Now()
		docker("stop", "--time", "30", name)
		if d := time.Since(began); d > 20*time.Second {
			t.Errorf("took %v", d)
		}
		o := result(t, name, out, in)
		if x := o.Outcomes[0]; x.Result != dast.Inconclusive || !strings.Contains(*x.Reason, "stopped") || len(x.Leftover) > 0 || len(s.left()) > 0 {
			t.Errorf("%+v %s, left %v", x, *x.Reason, s.left())
		}
	})
}

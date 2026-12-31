package worker

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"

	"github.com/aupv9/warden/backend/internal/config"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	"github.com/aupv9/warden/backend/internal/scan/sandbox/kube"
)

func TestDASTSandboxNeedsTheQueue(t *testing.T) {
	cfg := &config.Config{}
	for _, c := range []struct {
		enabled bool
		queues  config.List
		want    bool
	}{
		{true, config.List{"scan", "dast"}, true}, {true, config.List{"scan", "default"}, false}, {false, config.List{"dast"}, false},
	} {
		cfg.DAST.Enabled, cfg.Worker.Queues = c.enabled, c.queues
		if got := dastSandbox(cfg).Enabled; got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

// dockerScript answers "docker network …" and "docker version" besides
// fakeDocker's commands.
type dockerScript struct {
	fakeDocker
	version, inspect, networks string
	isolated, probed           string // a scan's network
	inspectErr                 error
}

func (d *dockerScript) Run(ctx context.Context, argv ...string) ([]byte, error) {
	d.fakeDocker.out["version"] = d.version
	if argv[1] == "network" {
		d.calls = append(d.calls, argv)
		switch argv[2] {
		case "create":
			if slices.Contains(argv, "--internal") {
				d.probed = argv[len(argv)-1]
			}
			return nil, nil
		case "ls":
			return []byte(d.networks), nil
		case "inspect":
			if slices.Contains(argv, "{{json .}}") && argv[len(argv)-1] == d.probed {
				return []byte(d.isolated), nil
			}
			if slices.Contains(argv, "{{json .}}") {
				return []byte(d.inspect), d.inspectErr
			}
		}
		return nil, nil
	}
	return d.fakeDocker.Run(ctx, argv...)
}

func (d *dockerScript) did(prefix string) bool {
	return slices.ContainsFunc(d.calls, func(c []string) bool { return strings.HasPrefix(strings.Join(c[1:], " "), prefix) })
}

var dastImages = map[string]string{"egress": testDigest("e"), "zap": testDigest("f"), "nuclei": testDigest("0")}

func testDigest(c string) string {
	return "registry.example/x@sha256:" + strings.Repeat(c, 64)
}

func goodDocker() *dockerScript {
	present := map[string]bool{}
	for _, m := range []map[string]string{testImages, dastImages} {
		for _, ref := range m {
			present[ref] = true
		}
	}
	return &dockerScript{fakeDocker: fakeDocker{out: map[string]string{"info": runtimesJSON}, present: present}, version: "1.57 29.0",
		isolated: `{"Internal":true,"IPAM":{"Config":[{"Subnet":"172.18.0.0/16"}]}}`,
		inspect:  `{"Name":"warden-dast-egress","Driver":"bridge","Options":{"com.docker.network.bridge.enable_icc":"false"}}`}
}

func TestPreflightDASTDocker(t *testing.T) {
	for _, c := range []struct {
		name   string
		mutate func(*dockerScript, *Env)
		want   string
	}{
		{"good", nil, ""},
		{"old docker", func(d *dockerScript, _ *Env) { d.version = "1.47 27.5.1" }, "Docker Engine 28"},
		{"the host in a scan's network", func(d *dockerScript, _ *Env) {
			d.isolated = `{"Internal":true,"IPAM":{"Config":[{"Subnet":"172.18.0.0/16","Gateway":"172.18.0.1"}]}}`
		}, "without the host in them"},
		{"no resolver", func(_ *dockerScript, e *Env) { e.DAST.Resolvers = nil }, "WARDEN_DAST__RESOLVERS"},
		{"no image", func(_ *dockerScript, e *Env) {
			e.DASTSandbox.Images = map[string]string{"egress": dastImages["egress"]}
		}, "dast.images.zap is not set"},
		{"image not pulled", func(d *dockerScript, _ *Env) {
			delete(d.present, dastImages["zap"])
			d.err = map[string]error{"pull": errors.New("denied")}
		}, "dast.images.zap"},
		{"not a bridge", func(d *dockerScript, _ *Env) { d.inspect = `{"Name":"warden-dast-egress","Driver":"overlay"}` }, "dast.docker_network"},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, enabled := range []bool{true, false} {
				d := goodDocker()
				env, _ := preflightEnv(t, nil, nil)
				env.DASTSandbox = DASTSandbox{Enabled: enabled, Images: dastImages, DockerNetwork: "warden-dast-egress"}
				env.DAST.Resolvers = []string{"10.0.0.53:53"}
				if c.mutate != nil {
					c.mutate(d, env)
				}
				err := env.Preflight(context.Background(), d, true)
				if enabled && c.want != "" {
					if err == nil || !strings.Contains(err.Error(), c.want) {
						t.Fatalf("got %v, want %q", err, c.want)
					}
				} else if err != nil {
					t.Fatalf("enabled %v: %v", enabled, err)
				}
				if !enabled && (d.did("version") || d.did("network inspect") || d.did("network create")) {
					t.Fatalf("checked without dynamic scans: %v", d.calls)
				}
				env.DASTSandbox.Enabled = enabled
				if err := env.Preflight(context.Background(), d, false); err != nil {
					t.Fatalf("dev: %v", err)
				}
			}
		})
	}
	d := goodDocker()
	d.inspect, d.inspectErr = "", errors.New("Error response from daemon: network warden-dast-egress not found")
	env, _ := preflightEnv(t, nil, nil)
	env.DASTSandbox = DASTSandbox{Enabled: true, Images: dastImages, DockerNetwork: "warden-dast-egress"}
	env.DAST.Resolvers = []string{"10.0.0.53:53"}
	if err := env.Preflight(context.Background(), d, true); err != nil || !d.did("network create") {
		t.Fatal(err, d.calls)
	}
}

func TestPreflightRemovesOrphanedNetworks(t *testing.T) {
	running, orphan := uuid.New(), uuid.New()
	d := goodDocker()
	for _, id := range []uuid.UUID{running, orphan} {
		d.networks += sandbox.ScanNetwork(id.String()) + "\t" + id.String() + "\n"
	}
	d.networks += "warden-dast-egress\t\n"
	env, _ := preflightEnv(t, []uuid.UUID{running}, nil)
	if err := env.Preflight(context.Background(), d, true); err != nil {
		t.Fatal(err)
	}
	var removed []string
	for _, c := range d.calls {
		if c[1] == "network" && c[2] == "rm" {
			removed = append(removed, c[len(c)-1])
		}
	}
	if !slices.Equal(removed, []string{sandbox.ScanNetwork(orphan.String())}) {
		t.Fatal(removed)
	}
}

// probeExec answers the probe the canary runs in the proxy's Pod.
type probeExec struct{ report string }

func (p probeExec) Exec(_ context.Context, _, _, _ string, _ []string, _ io.Reader, stdout, _ io.Writer) error {
	_, err := io.WriteString(stdout, p.report)
	return err
}

func TestPreflightDASTKube(t *testing.T) {
	const dastNS = "warden-dast"
	for _, c := range []struct {
		name    string
		report  string
		code    int32
		mutate  func(*Env)
		want    string
		openDev bool
	}{
		{"good", isolated, 0, nil, "", false},
		{"open", `{"reached":["1.1.1.1:443"],"gvisor":true}`, 10, nil, "connected to 1.1.1.1:443", true},
		{"proxy cut off", `{"missing":["10.244.0.9:3128"],"gvisor":true}`, 10, nil, "can't reach the egress proxy", false},
		{"no canary", "", 1, nil, "is unknown", false},
		{"local image", isolated, 0, func(e *Env) {
			e.DASTSandbox.Images = map[string]string{"egress": dastImages["egress"], "zap": "sha256:" + strings.Repeat("d", 64), "nuclei": dastImages["nuclei"]}
		}, "dast.images.zap", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, strict := range []bool{true, false} {
				orphan := uuid.New()
				left := scannerPod(orphan.String(), "egress")
				left.Namespace = dastNS
				env, cs := kubeEnv(t, nil, 0, isolated, gvisorRC, left)
				cs.PrependReactor("create", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
					p := a.(k8stesting.CreateAction).GetObject().(*corev1.Pod)
					switch p.Labels[kube.LabelRole] {
					case kube.RoleDASTEgress:
						p.Status = corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.244.0.9", ContainerStatuses: []corev1.ContainerStatus{{Name: "egress",
							State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}}}
					case kube.RoleDASTScanner:
						p.Status = corev1.PodStatus{Phase: corev1.PodFailed, ContainerStatuses: []corev1.ContainerStatus{{Name: "canary",
							State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: c.code, Message: c.report}}}}}
					}
					return false, nil, nil
				})
				env.Kube.DASTNamespace, env.Kube.DASTIsolationTargets, env.Kube.Exec = dastNS, kube.ProbeTargets, probeExec{isolated}
				env.DASTSandbox = DASTSandbox{Enabled: true, Images: dastImages}
				if c.mutate != nil {
					c.mutate(env)
				}
				err := env.Preflight(context.Background(), nil, strict)
				if strict && c.want != "" {
					if err == nil || !strings.Contains(err.Error(), c.want) {
						t.Fatalf("got %v, want %q", err, c.want)
					}
				} else if err != nil {
					t.Fatalf("strict %v: %v", strict, err)
				}
				// The gate goes only in development, and the sandbox
				// namespace's never because of this one.
				if gate := len(env.Kube.DASTIsolationTargets) > 0; gate == (c.openDev && !strict) || len(env.Kube.IsolationTargets) == 0 {
					t.Fatalf("strict %v: gate %v", strict, gate)
				}
				if pods, _ := cs.CoreV1().Pods(dastNS).List(context.Background(), metav1.ListOptions{}); len(pods.Items) != 0 {
					t.Fatalf("left %d pods", len(pods.Items))
				}
			}
		})
	}
}

package sandbox

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aupv9/warden/backend/internal/dast"
)

const (
	scanUUIDTest = "0b6f1a52-6c9e-4c52-9a7e-3f0f8c1d2e4a"
	testAddr     = "172.30.0.2:3128"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// Every tool that reads an upload, exactly as docker gets it: what dynamic
// scans need must not show in these.
func TestDockerArgvGolden(t *testing.T) {
	specs := map[string]ToolSpec{}
	for name, s := range Tools {
		specs[name] = s
		if r, err := WithOrgRules(s); err == nil {
			specs[name+" with rules"] = r
		}
	}
	for _, name := range ImageToolNames {
		s, ok := ImageTool(name, ImageLimits{MaxBytes: 1 << 30, ScanTimeout: time.Hour})
		if !ok {
			t.Fatal(name)
		}
		specs["image "+name] = s
	}
	specs["history"] = HistoryTool(HistoryLimits{MaxBytes: 1 << 30, MaxCommits: 10, ScanTimeout: time.Hour})
	names := make([]string, 0, len(specs))
	for n := range specs {
		names = append(names, n)
	}
	slices.Sort(names)
	var b strings.Builder
	for _, n := range names {
		fmt.Fprintf(&b, "%s\n%q\n", n, argv(t, specs[n], "/scan"))
	}
	golden := filepath.Join("testdata", "docker-argv.golden")
	if *update {
		if err := os.WriteFile(golden, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != b.String() {
		t.Fatalf("argv differs from %s (rerun with -update after reviewing)", golden)
	}
}

func networkSpec(name string) ToolSpec {
	return ToolSpec{Name: name, Network: true, Command: []string{"/bin/" + name}, CPUs: "2", Memory: "4g", Timeout: time.Hour, Pids: 1024}
}

func networkRun() RunConfig {
	return RunConfig{ScanID: scanUUIDTest, ScanDir: "/scan", Image: digest, Runtime: "runsc", MirrorDir: "/mirror",
		Egress: EgressRef{Addr: testAddr, Network: "warden-dast-" + scanUUIDTest}}
}

func TestDockerArgvWithNetwork(t *testing.T) {
	for _, tool := range NetworkTools {
		a, err := DockerArgv(networkSpec(tool), networkRun())
		if err != nil {
			t.Fatal(err)
		}
		for _, flag := range []string{
			"--network=warden-dast-" + scanUUIDTest, "--dns=192.0.2.1", "--pids-limit=1024", "--runtime=runsc", "--read-only",
			"--cap-drop=ALL", "--security-opt=no-new-privileges", "--memory-swap=4g", "HOME=/tmp",
		} {
			if !slices.Contains(a, flag) {
				t.Errorf("%s: missing %s", tool, flag)
			}
		}
		if n := strings.Count(strings.Join(a, " "), "--network"); n != 1 {
			t.Errorf("%s: %d networks", tool, n)
		}
		if got := slices.Contains(a, "/mirror/nuclei:/data:ro"); got != (tool == dast.ToolNuclei) || strings.Count(strings.Join(a, " "), "/data") > 1 {
			t.Errorf("%s: mirror %v", tool, a)
		}
	}
	s := networkSpec("zap")
	s.Pids = 0
	if a, _ := DockerArgv(s, networkRun()); !slices.Contains(a, "--pids-limit=256") {
		t.Error("no default pids limit")
	}
}

func TestDockerArgvNetworkRefusals(t *testing.T) {
	for name, f := range map[string]func(*ToolSpec, *RunConfig){
		"no proxy":                 func(_ *ToolSpec, c *RunConfig) { c.Egress = EgressRef{} },
		"no network":               func(_ *ToolSpec, c *RunConfig) { c.Egress.Network = "" },
		"the egress network":       func(_ *ToolSpec, c *RunConfig) { c.Egress.Network = "warden-dast-egress" },
		"host":                     func(_ *ToolSpec, c *RunConfig) { c.Egress.Network = "host" },
		"another scan's":           func(_ *ToolSpec, c *RunConfig) { c.Egress.Network = "warden-dast-" + strings.Repeat("0", 8) },
		"a name":                   func(_ *ToolSpec, c *RunConfig) { c.Egress.Addr = "localhost:3128" },
		"loopback":                 func(_ *ToolSpec, c *RunConfig) { c.Egress.Addr = "127.0.0.1:3128" },
		"any address":              func(_ *ToolSpec, c *RunConfig) { c.Egress.Addr = "0.0.0.0:3128" },
		"another port":             func(_ *ToolSpec, c *RunConfig) { c.Egress.Addr = "172.30.0.2:80" },
		"a scanner of uploads":     func(s *ToolSpec, _ *RunConfig) { s.Name = "opengrep" },
		"the key":                  func(s *ToolSpec, _ *RunConfig) { s.NeedsHMACKey = true },
		"org rules":                func(s *ToolSpec, _ *RunConfig) { s.OrgRules = "opengrep.yml" },
		"a proxy without the flag": func(s *ToolSpec, _ *RunConfig) { s.Network = false },
		"a network alone, no flag": func(s *ToolSpec, c *RunConfig) { s.Network = false; c.Egress.Addr = "" },
	} {
		s, c := networkSpec("zap"), networkRun()
		f(&s, &c)
		if a, err := DockerArgv(s, c); err == nil {
			t.Errorf("%s: accepted: %v", name, a)
		}
	}
	c := networkRun()
	if _, err := DockerArgv(Tools["trivy"], c); err == nil {
		t.Error("an upload's scanner was given a proxy")
	}
}

func TestEgressArgv(t *testing.T) {
	good := EgressSpec{ScanID: scanUUIDTest, Image: digest, Runtime: "runsc", Network: "warden-dast-egress", Timeout: time.Hour}
	a, err := egressArgv(good)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"docker", "create", "--rm", "--interactive", "--name", "warden-" + scanUUIDTest + "-egress",
		"--label", "warden.scan=" + scanUUIDTest, "--runtime=runsc", "--network=warden-dast-" + scanUUIDTest, "--read-only",
		"--user", "65532:65532", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=256", "--cpus=1", "--memory=1g",
		"--memory-swap=1g", "--ulimit", "core=0:0", "--log-driver=none", "--workdir", "/", "--entrypoint", "/usr/local/bin/warden-egress", digest}
	if !slices.Equal(a, want) {
		t.Fatalf("%q", a)
	}
	n := strings.Join(scanNetworkArgv(scanUUIDTest), " ")
	for _, s := range []string{"--internal", "--ipv6=false", "gateway_mode_ipv4=isolated", "gateway_mode_ipv6=isolated", "warden.scan=" + scanUUIDTest} {
		if !strings.Contains(n, s) {
			t.Errorf("network: missing %s", s)
		}
	}
	for name, f := range map[string]func(*EgressSpec){
		"id":      func(s *EgressSpec) { s.ScanID = "--privileged" },
		"image":   func(s *EgressSpec) { s.Image = "warden:dev" },
		"runtime": func(s *EgressSpec) { s.Runtime = "" },
	} {
		s := good
		f(&s)
		if _, err := egressArgv(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// scriptRunner answers by the longest prefix of the argv (after "docker").
type scriptRunner struct {
	answers map[string]func() (string, error)
	calls   []string
}

func (r *scriptRunner) Run(_ context.Context, argv ...string) ([]byte, error) {
	line := strings.Join(argv[1:], " ")
	r.calls = append(r.calls, line)
	best := ""
	for p := range r.answers {
		if strings.HasPrefix(line, p) && len(p) > len(best) {
			best = p
		}
	}
	if best == "" {
		return nil, nil
	}
	out, err := r.answers[best]()
	return []byte(out), err
}

func says(out string, err error) func() (string, error) {
	return func() (string, error) { return out, err }
}

func (r *scriptRunner) count(prefix string) (n int) {
	for _, c := range r.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func TestCheckIsolatedNetworks(t *testing.T) {
	for v, ok := range map[string]bool{
		"1.48 28.0.0": true, "1.57 29.10.2": true, "2.0 40": true, "1.47 27.5.1": false, "1.41 20.10": false, "": false, "x.y 1": false, "1 28": false,
	} {
		err := CheckIsolatedNetworks(context.Background(), &scriptRunner{answers: map[string]func() (string, error){"version": says(v+"\n", nil)}})
		if (err == nil) != ok {
			t.Errorf("%q: %v", v, err)
		}
	}
	if CheckIsolatedNetworks(context.Background(), &scriptRunner{answers: map[string]func() (string, error){"version": says("", errors.New("down"))}}) == nil {
		t.Error("error lost")
	}
}

func TestEnsureEgressNetwork(t *testing.T) {
	gone := says("", errors.New("Error response from daemon: network x not found"))
	r := &scriptRunner{answers: map[string]func() (string, error){"network inspect": gone}}
	if icc, err := EnsureEgressNetwork(context.Background(), r, "x"); err != nil || icc || r.count("network create --driver bridge --opt com.docker.network.bridge.enable_icc=false -- x") != 1 {
		t.Fatal(icc, err, r.calls)
	}
	for _, c := range []struct {
		json    string
		icc, ok bool
	}{
		{`{"Name":"x","Driver":"bridge","Options":{"com.docker.network.bridge.enable_icc":"false"}}`, false, true},
		{`{"Name":"x","Driver":"bridge","Options":{}}`, true, true},
		{`{"Name":"x","Driver":"host"}`, false, false},
		{`{"Name":"xyz","Driver":"bridge"}`, false, false},
	} {
		r := &scriptRunner{answers: map[string]func() (string, error){"network inspect": says(c.json, nil)}}
		icc, err := EnsureEgressNetwork(context.Background(), r, "x")
		if icc != c.icc || (err == nil) != c.ok || r.count("network create") != 0 {
			t.Errorf("%s: %v %v %v", c.json, icc, err, r.calls)
		}
	}
	for _, name := range []string{"", "host", "bridge", "none", "default", "-x", "a b", ScanNetwork(scanUUIDTest)} {
		r := &scriptRunner{}
		if _, err := EnsureEgressNetwork(context.Background(), r, name); err == nil || len(r.calls) != 0 {
			t.Errorf("%q: %v %v", name, err, r.calls)
		}
	}
}

// The host's address on every bridge is reserved: its services answer there.
func TestReserved(t *testing.T) {
	const (
		mine   = `{"Name":"x","Driver":"bridge","IPAM":{"Config":[{"Subnet":"10.1.0.0/16","Gateway":"10.1.0.1"},{"Subnet":"fd00:1::/64","Gateway":"fd00:1::1"}]}}`
		other  = `{"Name":"bridge","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.17.0.0/16","Gateway":"172.17.0.1"}]}}`
		scan   = `{"Name":"warden-dast-y","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16"}]}}`
		listed = "network inspect --format {{json .}} -- aa bb cc"
	)
	world := func(answer func() (string, error)) *scriptRunner {
		return &scriptRunner{answers: map[string]func() (string, error){
			"network ls": says("aa\nbb\ncc\n", nil), "network inspect": says(mine, nil), listed: answer}}
	}
	times := 0
	got, err := reserved(context.Background(), world(func() (string, error) {
		if times++; times == 1 { // another scan's network was removed since the listing
			return mine, errors.New("Error response from daemon: network cc not found")
		}
		return mine + "\n" + other + "\n" + scan + "\n", nil
	}), "x")
	if want := "[10.1.0.1 fd00:1::1 172.17.0.1]"; err != nil || fmt.Sprint(got) != want {
		t.Fatal(got, err)
	}
	for name, answer := range map[string]func() (string, error){
		"daemon":          says("", errors.New("down")),
		"no gateway of x": says(other+"\n"+scan, nil),
		"nonsense":        says("x", nil),
		"a bad gateway":   says(strings.Replace(mine, "10.1.0.1", "host", 1), nil),
	} {
		if got, err := reserved(context.Background(), world(answer), "x"); err == nil {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestProbeIsolation(t *testing.T) {
	const inspect = "network inspect --format {{json .}}"
	for name, c := range map[string]struct {
		create, inspect func() (string, error)
		ok              bool
	}{
		"isolated":     {says("", nil), says(`{"Internal":true,"IPAM":{"Config":[{"Subnet":"172.18.0.0/16"}]}}`, nil), true},
		"with a host":  {says("", nil), says(`{"Internal":true,"IPAM":{"Config":[{"Subnet":"172.18.0.0/16","Gateway":"172.18.0.1"}]}}`, nil), false},
		"with a way":   {says("", nil), says(`{"IPAM":{"Config":[{"Subnet":"172.18.0.0/16"}]}}`, nil), false},
		"no subnet":    {says("", nil), says(`{"Internal":true}`, nil), false},
		"not made":     {says("", errors.New("no")), nil, false},
		"not readable": {says("", nil), says("", errors.New("down")), false},
	} {
		r := &scriptRunner{answers: map[string]func() (string, error){"network create": c.create, inspect: c.inspect, "network inspect --format {{range": says("", nil)}}
		if err := ProbeIsolation(context.Background(), r); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
		if name != "not made" && r.count("network rm -- warden-dast-") != 1 {
			t.Errorf("%s: left its network: %v", name, r.calls)
		}
	}
}

// Nothing is made on a daemon that can't isolate, and a start that fails
// halfway takes its container and network with it.
func TestStartEgressCleansUp(t *testing.T) {
	spec := EgressSpec{ScanID: scanUUIDTest, Image: digest, Runtime: "runsc", Network: "x", Timeout: time.Hour}
	r := &scriptRunner{answers: map[string]func() (string, error){"version": says("1.47 27.0", nil)}}
	if _, err := startEgress(context.Background(), r, spec); err == nil || !strings.Contains(err.Error(), "Docker Engine 28") || len(r.calls) != 1 {
		t.Fatal(err, r.calls)
	}
	for _, step := range []string{"network create --driver bridge --internal", "create", "network connect"} {
		r := &scriptRunner{answers: map[string]func() (string, error){
			"version":                          says("1.57 29.0", nil),
			"network inspect":                  says(`{"Name":"x","Driver":"bridge"}`, nil),
			"network inspect --format {{range": says("", nil),
			step:                               says("", errors.New("no")),
		}}
		if _, err := startEgress(context.Background(), r, spec); err == nil {
			t.Fatal(step)
		}
		last := strings.Join(r.calls[len(r.calls)-3:], "\n")
		if !strings.Contains(last, "rm --force") || !strings.Contains(last, "network rm -- warden-dast-"+scanUUIDTest) || r.count("start") != 0 {
			t.Errorf("%s: ends with\n%s", step, last)
		}
	}
	spec.Timeout = 0
	if _, err := startEgress(context.Background(), r, spec); err == nil {
		t.Error("no timeout")
	}
}

func TestRemoveScanNetwork(t *testing.T) {
	r := &scriptRunner{answers: map[string]func() (string, error){"network inspect": says("aa\nbb\n", nil)}}
	name := ScanNetwork(scanUUIDTest)
	if err := RemoveScanNetwork(context.Background(), r, name); err != nil {
		t.Fatal(err)
	}
	want := []string{"network disconnect --force -- " + name + " aa", "network disconnect --force -- " + name + " bb", "network rm -- " + name}
	if !slices.Equal(r.calls[1:], want) {
		t.Fatal(r.calls)
	}
	for _, bad := range []string{"warden-dast-egress", "bridge", "warden_default", "warden-dast-x"} {
		r := &scriptRunner{}
		if err := RemoveScanNetwork(context.Background(), r, bad); err == nil || len(r.calls) != 0 {
			t.Errorf("%s: removed", bad)
		}
	}
}

func TestScanNetworks(t *testing.T) {
	other := "1b6f1a52-6c9e-4c52-9a7e-3f0f8c1d2e4a"
	r := &scriptRunner{answers: map[string]func() (string, error){"network ls": says(strings.Join([]string{
		ScanNetwork(scanUUIDTest) + "\t" + scanUUIDTest,
		ScanNetwork(other) + "\t" + scanUUIDTest, // label disagrees
		ScanNetwork(other) + "\t",
		"warden-dast-egress\t",
		"x-" + ScanNetwork(other) + "\t" + other,
		"",
	}, "\n"), nil)}}
	got, err := ScanNetworks(context.Background(), r)
	if err != nil || len(got) != 1 || got[scanUUIDTest] != ScanNetwork(scanUUIDTest) {
		t.Fatal(got, err)
	}
}

func TestEgressErrorRepeatsNoSecrets(t *testing.T) {
	word := "swordfish"
	if EgressError(nil, word) != nil {
		t.Fatal("an error")
	}
	exit := errors.New("exit status 2")
	err := EgressError(exit, "panic: "+word+"\nwarden-egress: bad\x1b[31m policy\n")
	if !errors.Is(err, exit) || strings.Contains(err.Error(), word) || strings.Contains(err.Error(), "\x1b") || !strings.Contains(err.Error(), "bad") {
		t.Fatal(err)
	}
	if err := EgressError(exit, "panic: "+word); strings.Contains(err.Error(), word) {
		t.Fatal(err)
	}
	if err := EgressError(exit, "warden-egress: "+strings.Repeat("x", 4000)); len(err.Error()) > 700 {
		t.Fatal(len(err.Error()))
	}
}

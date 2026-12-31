package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// scriptedDocker puts a docker into PATH whose "run" goes on until a TERM (then
// it writes its report, unless deaf) and returns the commands it was given.
func scriptedDocker(t *testing.T, scanDir string, deaf bool) (calls func() string) {
	t.Helper()
	dir := t.TempDir()
	onTerm := "echo '{}' > " + scanDir + "/out/scenario/result.sarif; exit 0"
	if deaf {
		onTerm = "sleep 60"
	}
	script := "#!/bin/sh\necho \"$@\" >> " + dir + "/calls\ncase $1 in\n" +
		"run) while [ ! -e " + dir + "/term ]; do sleep 0.05; done; " + onTerm + ";;\n" +
		"kill) touch " + dir + "/term;;\nesac\n"
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	return func() string {
		b, _ := os.ReadFile(filepath.Join(dir, "calls"))
		return string(b)
	}
}

func TestRunStopsInGoodOrder(t *testing.T) {
	const term = "kill --signal=TERM warden-" + scanUUIDTest + "-scenario"
	const rm = "rm -f warden-" + scanUUIDTest + "-scenario"
	for name, c := range map[string]struct {
		grace, timeout time.Duration
		deaf           bool
		stop, cancel   time.Duration // after which either happens; 0 is never, -1 before the start
		status         ToolStatus
		has, hasNot    []string
	}{
		"stopped":              {grace: 10 * time.Second, timeout: time.Minute, stop: 200 * time.Millisecond, status: Succeeded, has: []string{term}, hasNot: []string{rm}},
		"out of time":          {grace: 10 * time.Second, timeout: 200 * time.Millisecond, status: Succeeded, has: []string{term}, hasNot: []string{rm}},
		"stopped and deaf":     {grace: 300 * time.Millisecond, timeout: time.Minute, deaf: true, stop: 200 * time.Millisecond, status: Failed, has: []string{term, rm}},
		"out of time and deaf": {grace: 300 * time.Millisecond, timeout: 200 * time.Millisecond, deaf: true, status: Timeout, has: []string{term, rm}},
		"killed":               {grace: 10 * time.Second, timeout: time.Minute, cancel: 200 * time.Millisecond, status: Failed, has: []string{rm}, hasNot: []string{term}},
		"stopped before":       {grace: 10 * time.Second, timeout: time.Minute, stop: -1, status: Failed, hasNot: []string{"run"}},
		"without a grace":      {timeout: 400 * time.Millisecond, stop: 100 * time.Millisecond, status: Timeout, has: []string{rm}, hasNot: []string{term}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			calls := scriptedDocker(t, dir, c.deaf)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			stop := make(chan struct{})
			switch {
			case c.stop < 0:
				close(stop)
			case c.stop > 0:
				time.AfterFunc(c.stop, func() { close(stop) })
			case c.cancel > 0:
				time.AfterFunc(c.cancel, cancel)
			}
			spec, run := networkSpec("scenario"), networkRun()
			spec.Timeout, spec.StopGrace = c.timeout, c.grace
			run.ScanDir, run.Stop = dir, stop
			began := time.Now()
			r := Run(ctx, spec, run)
			if r.Status != c.status || time.Since(began) > 15*time.Second {
				t.Errorf("%+v after %s", r, time.Since(began))
			}
			for _, x := range c.has {
				if !strings.Contains(calls(), x) {
					t.Errorf("never ran %q:\n%s", x, calls())
				}
			}
			for _, x := range c.hasNot {
				if strings.Contains(calls(), x) {
					t.Errorf("ran %q:\n%s", x, calls())
				}
			}
		})
	}
}

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aupv9/warden/backend/internal/scan/sandbox"
	"github.com/aupv9/warden/backend/internal/scan/sarif"
)

// scanner runs Opengrep over a staged corpus the way a Warden scan does.
type scanner struct {
	spec    sandbox.ToolSpec // the production spec, plus -extra-args
	mirror  string
	work    string // one directory per corpus is made here
	image   string // docker mode: the image id
	runtime string
	local   string // local mode: the opengrep binary
	reports string // each corpus's SARIF is kept here
	rescore bool   // score the SARIF kept by an earlier run, without scanning
}

// scanResult is what one corpus's scan gave.
type scanResult struct {
	Findings []sarif.Finding
	Version  string // Opengrep's
	// Notices are the scanner's own complaints (a rule timed out, a file didn't
	// parse): a drop in recall may come from there, not from the rules.
	Notices  []string
	Duration time.Duration
}

// productionSpec is Opengrep's ToolSpec as the worker runs it. Extra arguments
// (for experiments) go right after "scan"; ones it already has are dropped, so
// that a flag can be tried before and after it becomes the default.
func productionSpec(extra []string) (sandbox.ToolSpec, error) {
	spec := sandbox.Tools["opengrep"]
	extra = slices.DeleteFunc(slices.Clone(extra), func(a string) bool {
		return strings.HasPrefix(a, "--") && slices.Contains(spec.Command, a)
	})
	if len(extra) == 0 {
		return spec, nil
	}
	i := slices.Index(spec.Command, "scan")
	if i < 0 {
		return spec, errors.New("-extra-args: the opengrep command has no scan argument to add them to")
	}
	spec.Command = slices.Insert(slices.Clone(spec.Command), i+1, extra...)
	return spec, nil
}

func (s *scanner) scan(ctx context.Context, c *corpus) (*scanResult, error) {
	dir := filepath.Join(s.work, c.Name)
	src := filepath.Join(dir, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		return nil, err
	}
	if err := c.stage(src); err != nil {
		return nil, err
	}
	started := time.Now()
	kept := filepath.Join(s.reports, c.Name+".sarif")
	var file string
	var err error
	switch {
	case s.rescore:
		file = kept
	case s.local != "":
		if file, err = s.runLocal(ctx, dir); err != nil {
			return nil, fmt.Errorf("%s: %w", c.Name, err)
		}
	default:
		run := sandbox.Run(ctx, s.spec, sandbox.RunConfig{
			ScanID: fmt.Sprintf("bench-%d-%s", os.Getpid(), c.Name), ScanDir: dir,
			Image: s.image, Runtime: s.runtime, MirrorDir: s.mirror,
		})
		if run.Status != sandbox.Succeeded {
			return nil, fmt.Errorf("%s: opengrep %s: %s", c.Name, run.Status, strings.TrimSpace(run.Error))
		}
		file = run.Sarif
	}
	took := time.Since(started)
	if file != kept {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(kept, b, 0o644); err != nil {
			return nil, err
		}
	}
	doc, err := sarif.Load(file)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", c.Name, err)
	}
	res := &scanResult{Duration: took}
	if res.Findings, err = sarif.Parse(doc, "opengrep", sarif.Options{SourceRoot: src}); err != nil {
		return nil, fmt.Errorf("%s: %w", c.Name, err)
	}
	res.Version, res.Notices, err = runInfo(file)
	return res, err
}

// runInfo reads the parts of the SARIF that sarif.Parse has no use for.
func runInfo(file string) (version string, notices []string, err error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return "", nil, err
	}
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					SemanticVersion string `json:"semanticVersion"`
				} `json:"driver"`
			} `json:"tool"`
			Invocations []struct {
				Notifications []struct {
					Message struct {
						Text string `json:"text"`
					} `json:"message"`
				} `json:"toolExecutionNotifications"`
			} `json:"invocations"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", nil, err
	}
	for _, r := range doc.Runs {
		version = r.Tool.Driver.SemanticVersion
		for _, inv := range r.Invocations {
			for _, n := range inv.Notifications {
				line, _, _ := strings.Cut(strings.TrimSpace(n.Message.Text), "\n")
				notices = append(notices, line)
			}
		}
	}
	return version, notices, nil
}

// mountRe finds the sandbox's mount points in an argument: a path of its own,
// after "=", or inside a shell line.
var mountRe = regexp.MustCompile(`(^|[\s='":])/(src|data|out)(/|$|[\s'"])`)

// localArgv maps the sandbox's mounts to directories of the same name in the
// working directory. Relative on purpose: Opengrep names rules after their
// config's path, so data/rules gives the production ids ("data.rules.…").
func localArgv(command []string) []string {
	out := slices.Clone(command)
	for i := range out {
		out[i] = mountRe.ReplaceAllString(out[i], "$1$2$3")
	}
	return out
}

// runLocal runs the same command without Docker, for a machine that can't build
// the scanner image. The process isn't sandboxed: only the corpora are scanned.
func (s *scanner) runLocal(ctx context.Context, dir string) (string, error) {
	if err := os.Symlink(filepath.Join(s.mirror, "opengrep"), filepath.Join(dir, "data")); err != nil {
		return "", err
	}
	for _, d := range []string{"out", "home", "bin"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			return "", err
		}
	}
	if err := os.Symlink(s.local, filepath.Join(dir, "bin", "opengrep")); err != nil {
		return "", err
	}
	argv := localArgv(s.spec.Command)
	if argv[0] == "opengrep" {
		argv[0] = filepath.Join(dir, "bin", "opengrep")
	}
	ctx, cancel := context.WithTimeout(ctx, s.spec.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = dir
	// Nothing of the caller's environment: SEMGREP_* variables change results.
	cmd.Env = []string{
		"HOME=" + filepath.Join(dir, "home"), "LC_ALL=C.UTF-8", "PYTHONUTF8=1",
		"PATH=" + filepath.Join(dir, "bin") + ":/usr/local/bin:/usr/bin:/bin",
		"OPENGREP_ENABLE_VERSION_CHECK=0", "SEMGREP_ENABLE_VERSION_CHECK=0",
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.WaitDelay = 10 * time.Second
	err := cmd.Run()
	if ctx.Err() != nil {
		return "", fmt.Errorf("opengrep: %w", ctx.Err())
	}
	var exit *exec.ExitError
	if err != nil && (!errors.As(err, &exit) || !s.spec.OKExit(exit.ExitCode())) {
		msg := stderr.String()
		return "", fmt.Errorf("opengrep: %w: %s", err, msg[max(0, len(msg)-sandbox.StderrTail):])
	}
	if err := scannedFiles(stderr.String()); err != nil {
		return "", err
	}
	return filepath.Join(dir, "out", s.spec.SarifFile()), nil
}

var ranRe = regexp.MustCompile(`Ran \d+ rules? on (\d+) files?`)

// scannedFiles refuses a run that read nothing: Opengrep exits 0 when an ignore
// rule covers every file, and the scores would read as "nothing detected".
func scannedFiles(stderr string) error {
	m := ranRe.FindStringSubmatch(stderr)
	if m == nil {
		return errors.New("opengrep didn't say how many files it scanned")
	}
	if m[1] == "0" {
		return errors.New("opengrep scanned no files")
	}
	return nil
}

// resolveImage returns the immutable id of a local image, building Warden's
// own Dockerfile when ref is empty.
func resolveImage(root, ref string) (string, error) {
	if ref == "" {
		ref = "warden/opengrep:bench"
		cmd := exec.Command("docker", "build", "-q", "-f", "scanners/opengrep/Dockerfile", "-t", ref, ".")
		cmd.Dir, cmd.Stderr = root, os.Stderr
		if err := cmd.Run(); err != nil {
			return "", fmt.Errorf("build %s: %w", ref, err)
		}
	}
	out, err := exec.Command("docker", "image", "inspect", "-f", "{{.Id}}", ref).Output()
	if err != nil {
		return "", fmt.Errorf("image %s: %w", ref, err)
	}
	return strings.TrimSpace(string(out)), nil
}

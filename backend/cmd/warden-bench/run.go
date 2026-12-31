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
	"syscall"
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
	Corpus   string
	Findings []sarif.Finding
	Version  string // Opengrep's
	Notices  []notice
	Notes    sarif.Notifications // the same, by file
	Duration time.Duration
}

// notice is a complaint of the scanner about its own run. A drop in recall may
// come from there and not from the rules.
type notice struct {
	Corpus string `json:"corpus"`
	Kind   string `json:"kind"` // Opengrep's descriptor id: "Timeout", "Syntax error", …
	Text   string `json:"text"`
}

// repeatable are the kinds that depend on the rules and the code alone, so the
// next run has them too. Any other kind (Timeout, Out of memory, one this list
// doesn't know) means findings were lost to this run's circumstances.
var repeatable = []string{"Syntax error", "Lexical error", "Rule parse error", "Partial parsing"}

func (n notice) lossy() bool { return !slices.Contains(repeatable, n.Kind) }

func lossyNotices(ns []notice) (out []notice) {
	for _, n := range ns {
		if n.lossy() {
			out = append(out, n)
		}
	}
	return out
}

// productionSpec is Opengrep's ToolSpec as the worker runs it. Extra arguments
// (for experiments) go right after "scan"; a flag it already has is dropped,
// with its value, so that one can be tried before and after it becomes the
// default, and production's value always wins.
func productionSpec(args []string) (sandbox.ToolSpec, error) {
	spec := sandbox.Tools["opengrep"]
	var extra []string
	for i := 0; i < len(args); i++ {
		if !strings.HasPrefix(args[i], "-") || !slices.Contains(spec.Command, args[i]) {
			extra = append(extra, args[i])
		} else if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			i++
		}
	}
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
	defer os.RemoveAll(dir) // -mode cve scans many projects, one after the other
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
		if run.Status != sandbox.Succeeded && !run.Partial {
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
	res := &scanResult{Corpus: c.Name, Duration: took}
	if res.Findings, err = sarif.Parse(doc, "opengrep", sarif.Options{SourceRoot: src}); err != nil {
		return nil, fmt.Errorf("%s: %w", c.Name, err)
	}
	if res.Version, res.Notices, err = runInfo(file); err != nil {
		return nil, fmt.Errorf("%s: %w", c.Name, err)
	}
	for i := range res.Notices {
		res.Notices[i].Corpus = c.Name
	}
	if res.Notes, err = sarif.ParseNotifications(doc, func(rel string) bool { return c.Files[rel] != "" }); err != nil {
		return nil, fmt.Errorf("%s: %w", c.Name, err)
	}
	return res, nil
}

// driverLists are the lists of files in the SARIF's properties.warden, which
// says what Warden's Opengrep driver gave less than the full analysis, or none.
var driverLists = []struct{ key, kind string }{
	{"reduced", "Shorter analysis"}, {"timeout", "Not analyzed, out of time"}, {"tool_error", "Not analyzed, Opengrep failed"},
}

// notFully returns whether the scan gave less than the full analysis of the
// rule to the file, so that a finding missing there isn't the rule's miss.
func (r *scanResult) notFully(file, rule string) bool {
	return slices.ContainsFunc(r.Notes.Files, func(n sarif.FileNote) bool {
		return n.Path == file && (len(n.Rules) == 0 || slices.Contains(n.Rules, rule))
	})
}

// runInfo reads Opengrep's version and notices from its SARIF. A file it could
// parse only in part isn't among them: Opengrep says that on stderr alone.
func runInfo(file string) (version string, notices []notice, err error) {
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
			Properties struct {
				Warden map[string]json.RawMessage `json:"warden"`
			} `json:"properties"`
			Invocations []struct {
				Notifications []struct {
					Descriptor struct {
						ID string `json:"id"`
					} `json:"descriptor"`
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
		for _, l := range driverLists {
			var files []string
			if raw := r.Properties.Warden[l.key]; raw != nil {
				if err := json.Unmarshal(raw, &files); err != nil {
					return "", nil, fmt.Errorf("%s: %w", l.key, err)
				}
			}
			for _, f := range files {
				notices = append(notices, notice{Kind: l.kind, Text: fmt.Sprintf("%s: %q", l.kind, f)})
			}
		}
		for _, inv := range r.Invocations {
			for _, n := range inv.Notifications {
				line, _, _ := strings.Cut(strings.TrimSpace(n.Message.Text), "\n")
				notices = append(notices, notice{Kind: n.Descriptor.ID, Text: line})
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
	// Opengrep starts its engine as a child: a cancel has to stop both.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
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

// resolveImage returns the immutable id of a local image of the tool, building
// Warden's own Dockerfile when ref is empty.
func resolveImage(root, tool, ref string) (string, error) {
	if ref == "" {
		ref = "warden/" + tool + ":bench"
		cmd := exec.Command("docker", "build", "-q", "-f", "scanners/"+tool+"/Dockerfile", "-t", ref, ".")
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

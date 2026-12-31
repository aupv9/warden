// Package sandbox runs one scanner in a throw-away container: gVisor, no
// network, read-only rootfs, non-root, no capabilities, pids/cpu/memory limits. The argv is built here and nowhere else.
package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"time"
)

const (
	SandboxUID = "65532:65532"
	StderrTail = 4096
)

var immutableImage = regexp.MustCompile(`^(\S+@sha256:[0-9a-f]{64}|sha256:[0-9a-f]{64})$`)

type ToolSpec struct {
	Name         string
	Timeout      time.Duration
	CPUs         string
	Memory       string
	Command      []string // Command[0] becomes --entrypoint
	SarifName    string
	NeedsHMACKey bool
	TmpExec      bool // Opengrep's binary self-extracts into /tmp and execs
	OKExitCodes  []int
	// IncompleteExit is the exit code of a tool that wrote its report but
	// couldn't analyze part of the upload (which part, the report says): its run
	// is a Timeout with results (ToolRun.Partial). 0 for tools that don't.
	IncompleteExit int
	// TmpfsSize sizes /tmp (default 256m); Trivy unpacks image layers there.
	TmpfsSize string
	// Artifacts are reports the tool writes to /out besides its SARIF, by name.
	Artifacts map[string]ArtifactSpec
	// OrgRules is the file under <ScanDir>/rules holding the org's rendered
	// rules for this tool (OrgRulesFile), mounted read-only at /rules/<file>;
	// "" when the tool runs Warden's rules only. Set by WithOrgRules and
	// RuleTestTool, never from the upload.
	OrgRules string
	// BudgetArg is where in Command the seconds stand that the tool plans its
	// work with, 0 for a tool that doesn't. ForDeadline lowers them. What
	// Timeout is longer is for starting up and writing the report.
	BudgetArg int
	// NoData: the tool needs nothing from the mirror, so it gets no /data. The
	// mirror has no directory for it, which docker would create there and a
	// Pod would fail to mount.
	NoData bool
}

// ArtifactSpec is one extra report: its file name under /out and the largest
// size Warden reads. Like the SARIF, it is derived from hostile input.
type ArtifactSpec struct {
	File     string
	MaxBytes int64
}

// Trivy's artifacts (see trivyScript).
const (
	ArtifactTrivyJSON = "trivy_json"
	ArtifactSBOM      = "sbom"
	ArtifactSPDX      = "spdx"
)

// trivyFlags: offline, nothing read from the scanned tree. The JSON report
// lists every package (--list-all-pkgs) with its licenses, for the license
// policy and the SBOM.
const trivyFlags = "--scanners vuln,license --list-all-pkgs --cache-dir /data --cache-backend memory " +
	"--skip-db-update --skip-java-db-update --offline-scan --format json --output /out/trivy.json"

// trivyScript runs one Trivy scan and derives from its JSON report the SARIF
// (vulnerabilities and licenses; the SARIF parser keeps only vulnerabilities)
// and the CycloneDX and SPDX SBOMs. It is a constant: nothing from the upload
// is interpolated. A failed SBOM conversion loses only that SBOM (a partial
// file is removed), not the results.
func trivyScript(scan string) string {
	return "set -eu; trivy " + scan + " " + trivyFlags +
		" && trivy convert --format sarif --output /out/result.sarif /out/trivy.json" +
		" && { trivy convert --format cyclonedx --output /out/sbom.cdx.json /out/trivy.json || rm -f /out/sbom.cdx.json; }" +
		" && { trivy convert --format spdx-json --output /out/sbom.spdx.json /out/trivy.json || rm -f /out/sbom.spdx.json; }"
}

var trivyArtifacts = map[string]ArtifactSpec{
	ArtifactTrivyJSON: {File: "trivy.json", MaxBytes: 256 << 20},
	ArtifactSBOM:      {File: "sbom.cdx.json", MaxBytes: 64 << 20},
	ArtifactSPDX:      {File: "sbom.spdx.json", MaxBytes: 64 << 20},
}

// OpengrepMaxTargetBytes is the largest file Opengrep analyzes; it skips a
// larger one without a word in its SARIF, so the scan's coverage has to count
// those itself. Opengrep's default is 1 MB.
const OpengrepMaxTargetBytes = 5_000_000

// OpengrepTimeoutThreshold: once this many rules ran out of time on a file,
// Opengrep skips its remaining rules, without saying which.
const OpengrepTimeoutThreshold = 20

// opengrepTmp: Opengrep unpacks itself into 246 MB of /tmp, which left 6 MB of
// the default 256m for its rules, results and log; a scan with many findings
// ran out of space. The pages count towards the memory limit only once used.
const opengrepTmp = "1g"

// opengrepFlags are the flags of every Opengrep run (scans and rule tests).
// None of them can be set from the upload: "nosemgrep" comments, .semgrepignore
// and .gitignore files are ignored.
//
//   - --x-ignore-semgrepignore-files also drops Opengrep's built-in ignore list,
//     which applies when the upload has no .semgrepignore and skips tests/, test/,
//     *_test.go, *.min.js, vendor/, build/ and more. What is left out is zipcheck's
//     decision alone, and it is reported. The flag is marked internal, and an
//     Opengrep without it fails the scan (unknown option) rather than
//     skipping files again.
//   - --taint-intrafile follows data through the functions of a file;
//     --dataflow-traces puts the path into the SARIF (codeFlows).
//   - --timeout is per rule and file. A rule that runs out of time is reported
//     in the SARIF, and only that rule is lost, up to --timeout-threshold rules
//     per file: then the file's remaining rules don't run. Opengrep's defaults
//     (5 s, 3 rules) let one slow file part hide the rest of the file. No
//     threshold at all would let one generated file use up the scan's time.
//     Reading a file for --taint-intrafile has no limit at all, so in a scan
//     the driver stops runs that take too long (opengrep_driver.py), and leaves
//     that flag out for minified, bundled and very large files.
//   - -j: Opengrep starts one process per CPU of the host by default, each
//     with its own copy of the rules and the file, whatever --cpus says.
func opengrepFlags(jobs string) []string {
	return []string{
		"--disable-nosem", "--x-ignore-semgrepignore-files", "--no-git-ignore",
		"--max-target-bytes", strconv.Itoa(OpengrepMaxTargetBytes),
		"--taint-intrafile", "--dataflow-traces",
		"--timeout", "10", "--timeout-threshold", strconv.Itoa(OpengrepTimeoutThreshold), "-j", jobs,
		"--sarif", "--output", "/out/result.sarif", "/src",
	}
}

// Tools is the fixed scanner set. Uploaded code can't configure its own scan:
// every config path is explicit, and no scanner reads config, ignore files or
// suppression comments from the scanned directory. Trivy looks for trivy.yaml,
// .trivyignore and the like only in its working directory, which is /tmp.
var Tools = map[string]ToolSpec{
	"gitleaks": {
		Name: "gitleaks", Timeout: 5 * time.Minute, CPUs: "0.25", Memory: "512m",
		Command:      []string{"warden-gitleaks"},
		NeedsHMACKey: true,
	},
	"opengrep": {
		// Measured with the mirror's 1028 rules and these flags (runc, -j 1): the
		// OWASP Benchmark (5.7k files) took 308 CPU seconds and 1.0 GB at its peak,
		// Gitea (6.9k files) 189 s and 0.8 GB, Warden 95 s and 0.6 GB. Ghost (10.2k
		// files, large JS/TS) took 2348 s and 3.6 GB in one run; in batches, with
		// these limits, all of it took 18 minutes on a busy machine, with at most
		// 1.2 GB for the two runs at a time. gVisor needs more, by a factor not
		// measured for Opengrep; Checkov took 349 MB and 27 CPU seconds on Warden
		// with runc, and over 2 GB and about 130 s with gVisor (see below). Hence
		// the margin.
		Name: "opengrep", Timeout: opengrepTimeout, CPUs: "2", Memory: "4g", TmpfsSize: opengrepTmp,
		Command:        batched(append([]string{"opengrep", "scan", "--config", "/data/rules"}, opengrepFlags("2")...)),
		TmpExec:        true,
		IncompleteExit: exitIncomplete,
		BudgetArg:      opengrepBudgetArg,
	},
	"trivy": {
		// The pinned upstream image is Alpine, so it has sh: no Warden-built image needed.
		Name: "trivy", Timeout: 10 * time.Minute, CPUs: "0.5", Memory: "1g",
		Command:   []string{"sh", "-c", trivyScript("fs /src")},
		Artifacts: trivyArtifacts,
	},
	"checkov": {
		// 512m and 1g were SIGKILLed under gVisor, which accounts sentry memory to
		// the container; so was 2g on Warden's own repository (exit 137 in CI, once
		// it held a Helm chart), and at a quarter CPU the same scan took 535 s of
		// a 600 s timeout. A real repository of that size would fail the same way.
		Name: "checkov", Timeout: 15 * time.Minute, CPUs: "1", Memory: "3g",
		//
		// The directory must be one argument, --directory=/src. For "-d DIR" and
		// "--directory DIR" (compared literally with sys.argv) Checkov also loads
		// DIR/.checkov.yaml or .yml, whose skip-path and skip-check switch the scan
		// off; --config-file adds a file and doesn't stop that. The two other
		// places it looks, the working directory and HOME, are /tmp.
		//
		// The variables: by default Checkov leaves out hidden directories,
		// node_modules, .terraform and .serverless without a word. What is left
		// out is zipcheck's decision, and it is reported.
		Command: []string{
			"env", "CKV_IGNORE_HIDDEN_DIRECTORIES=False", "CKV_IGNORED_DIRECTORIES=",
			"checkov", "--directory=/src", "--output", "sarif", "--output-file-path", "/out",
			"--skip-download", "--skip-framework", "secrets", "sca_package", "sca_image", // Gitleaks is the only secret scanner: only its output is redacted
			"--quiet", "--soft-fail",
		},
		SarifName: "results_sarif.sarif",
	},
	"joern": joernTool,
}

// ToolNames is the canonical order.
var ToolNames = []string{"gitleaks", "opengrep", "trivy", "checkov", "joern"}

// DefaultToolNames are the scanners that run unless somebody chooses others.
// Joern isn't one: a project opts in, and an installation may have no image for
// it (config.OptionalScanners).
var DefaultToolNames = []string{"gitleaks", "opengrep", "trivy", "checkov"}

// ImageToolNames are the scanners of image scans (kind image), in canonical
// order: Trivy and Gitleaks, each reading the verified `docker save` tarball
// mounted read-only at /src/image.tar (see ImageTool).
var ImageToolNames = []string{"gitleaks", "trivy"}

// ImageLimits size the image scan's sandboxes.
type ImageLimits struct {
	MaxBytes int64 // the largest image tarball (scan.image_upload_max_mb)
	// ScanTimeout bounds the whole scan (scan.timeout); Gitleaks gets at most that.
	ScanTimeout time.Duration
}

// ArtifactLayers is the layer report of an image scan's Gitleaks run: the
// layers' digests by index (layerscan.Report).
const ArtifactLayers = "layers"

// Exit codes of warden-gitleaks in image mode for layers Warden won't read.
const (
	ExitImageTooLarge   = 5 // the layers expand past the limit, or hold too many entries
	ExitImageUnreadable = 6 // a layer is not a (gzip or zstd compressed) tar
)

// imageExpansion: layers may hold this many times the tarball's size
// uncompressed (gzip packs an image to about a third), and this much at least.
const (
	imageExpansion    = 4
	minImageExpansion = 1 << 30
)

// ImageTool is a scanner of image scans (kind image), or false for a tool
// that doesn't scan images. Images are larger than source trees: more /tmp,
// memory and time.
//
//   - Trivy reads the tarball itself.
//   - Gitleaks (warden-gitleaks image) unpacks the layers in its sandbox,
//     never in the worker, a batch of at most 256 MB at a time, so /tmp and
//     memory don't grow with the image; the image limit sets how much the
//     layers may expand to (a decompression bomb ends the scan as
//     IMAGE_TOO_LARGE). Findings go through warden-redact as always.
func ImageTool(tool string, l ImageLimits) (ToolSpec, bool) {
	switch tool {
	case "trivy":
		return ToolSpec{
			Name: "trivy", Timeout: 15 * time.Minute, CPUs: "1", Memory: "3g", TmpfsSize: "1g",
			Command:   []string{"sh", "-c", trivyScript("image --input /src/image.tar")},
			Artifacts: trivyArtifacts,
		}, true
	case "gitleaks":
		timeout := imageGitleaksTimeout
		if l.ScanTimeout > 0 && l.ScanTimeout < timeout {
			timeout = l.ScanTimeout
		}
		expand := max(l.MaxBytes*imageExpansion, minImageExpansion)
		return ToolSpec{
			// /tmp: a batch (256 MB) and Gitleaks' raw SARIF of the batch and
			// of the image; memory: that and Gitleaks reading the batch.
			Name: "gitleaks", Timeout: timeout, CPUs: "1", Memory: "2g", TmpfsSize: "768m",
			Command:      []string{"warden-gitleaks", "image", strconv.FormatInt(expand, 10)},
			NeedsHMACKey: true,
			Artifacts:    map[string]ArtifactSpec{ArtifactLayers: {File: "layers.json", MaxBytes: 64 << 10}},
		}, true
	}
	return ToolSpec{}, false
}

// imageGitleaksTimeout: every layer is read, deleted files included.
const imageGitleaksTimeout = 20 * time.Minute

// ArtifactHistory is a history scan's commit count (see HistoryStats).
const ArtifactHistory = "history"

// Exit codes of warden-gitleaks in history mode for a bundle git can't use.
const (
	ExitHistoryIncomplete = 3 // commits are missing (a shallow clone's bundle)
	ExitHistoryUnreadable = 4 // git refused the bundle (fsck errors)
)

// HistoryLimits size the history scan's sandbox (scan.history_*).
type HistoryLimits struct {
	MaxBytes   int64 // the largest bundle
	MaxCommits int
	// ScanTimeout bounds the whole scan (scan.timeout); Gitleaks gets at most that.
	ScanTimeout time.Duration
}

// historyTimeout: reading every commit takes longer than reading one tree.
const historyTimeout = 25 * time.Minute

// HistoryTool is the scanner of history scans (kind history): Gitleaks in git
// mode over the verified bundle mounted read-only at /src/repo.bundle (see
// scanners/gitleaks/warden-gitleaks). git fetches the bundle into a fresh
// repository in /tmp, which holds about the bundle's size again (tmpfs pages
// count towards the memory limit). The commit limit is an argument set here,
// never anything from the upload.
func HistoryTool(l HistoryLimits) ToolSpec {
	repoMB := l.MaxBytes>>20 + l.MaxBytes>>22 + 256 // the pack, its index, the raw SARIF
	timeout := historyTimeout
	if l.ScanTimeout > 0 && l.ScanTimeout < timeout {
		timeout = l.ScanTimeout
	}
	return ToolSpec{
		Name: "gitleaks", Timeout: timeout, CPUs: "1",
		Memory:       strconv.FormatInt(repoMB+1536, 10) + "m",
		TmpfsSize:    strconv.FormatInt(repoMB, 10) + "m",
		Command:      []string{"warden-gitleaks", "history", strconv.Itoa(max(l.MaxCommits, 1))},
		NeedsHMACKey: true,
		Artifacts:    map[string]ArtifactSpec{ArtifactHistory: {File: "history.json", MaxBytes: 256}},
	}
}

// HistoryToolNames: history scans run Gitleaks only.
var HistoryToolNames = []string{"gitleaks"}

// RulesDir is the directory under the scan directory that holds the org's
// rendered rules, one file per tool (OrgRulesFile). Warden writes it; the
// sandbox mounts only the running tool's file, read-only, at /rules/<file>.
const RulesDir = "rules"

// orgRulesFiles: the tools that take org rules (internal/rules) and the file
// each one's rules are rendered to.
var orgRulesFiles = map[string]string{
	"opengrep": "opengrep.yml",
	"gitleaks": "gitleaks.toml",
}

// OrgRulesFile is the file name of tool's org rules under RulesDir, or ""
// when the tool takes none.
func OrgRulesFile(tool string) string { return orgRulesFiles[tool] }

// WithOrgRules returns spec running the org's rules in addition to Warden's
// (never instead of them):
//
//   - Opengrep gets a second --config /rules/opengrep.yml. It names rules after
//     their config's directory, so their ids come out as "rules.org.<key>"
//     (sarif.Parse maps them back to "org.<key>").
//   - warden-gitleaks gets the mode org-rules, which extends Warden's config
//     with /rules/gitleaks.toml (see scanners/gitleaks/warden-gitleaks); the
//     findings still go through warden-redact.
//
// The mode is an argument set here, never anything from the upload. spec's
// own Command is not modified.
func WithOrgRules(spec ToolSpec) (ToolSpec, error) {
	file := OrgRulesFile(spec.Name)
	if file == "" || len(spec.Command) == 0 {
		return ToolSpec{}, fmt.Errorf("%s takes no org rules", spec.Name)
	}
	cmd := slices.Clone(spec.Command)
	switch spec.Name {
	case "opengrep":
		i := slices.Index(cmd, "/data/rules")
		if i < 1 || cmd[i-1] != "--config" {
			return ToolSpec{}, errors.New("opengrep command has no --config /data/rules")
		}
		cmd = slices.Insert(cmd, i+1, "--config", "/rules/"+file)
	case "gitleaks":
		if cmd[0] != "warden-gitleaks" {
			return ToolSpec{}, errors.New("gitleaks command is not warden-gitleaks")
		}
		cmd = slices.Insert(cmd, 1, "org-rules")
	}
	spec.Command, spec.OrgRules = cmd, file
	return spec, nil
}

// RuleTestTimeout bounds one rule test run (job test_rules).
const RuleTestTimeout = 2 * time.Minute

// RuleTestTool is the sandbox of a rule test: one draft org rule against a
// snippet under /src, with none of Warden's rules, so the results are the
// draft's alone. Gitleaks still goes through warden-redact (mode rules-only):
// the snippet may hold a real secret.
func RuleTestTool(tool string) (ToolSpec, error) {
	file := OrgRulesFile(tool)
	switch tool {
	case "opengrep":
		return ToolSpec{
			Name: "opengrep", Timeout: RuleTestTimeout, CPUs: "1", Memory: "2g", TmpfsSize: opengrepTmp,
			Command:     append([]string{"opengrep", "scan", "--config", "/rules/" + file}, opengrepFlags("1")...),
			TmpExec:     true,
			OKExitCodes: []int{0, 2},
			OrgRules:    file,
		}, nil
	case "gitleaks":
		return ToolSpec{
			Name: "gitleaks", Timeout: RuleTestTimeout, CPUs: "0.25", Memory: "512m",
			Command:      []string{"warden-gitleaks", "rules-only"},
			NeedsHMACKey: true,
			OrgRules:     file,
		}, nil
	}
	return ToolSpec{}, fmt.Errorf("%s takes no org rules", tool)
}

func (s ToolSpec) tmpfsSize() string {
	if s.TmpfsSize == "" {
		return "256m"
	}
	return s.TmpfsSize
}

func (s ToolSpec) sarifName() string {
	if s.SarifName == "" {
		return "result.sarif"
	}
	return s.SarifName
}

// okExit: the tool wrote its report, incomplete or not.
func (s ToolSpec) okExit(code int) bool {
	if code != 0 && code == s.IncompleteExit {
		return true
	}
	if len(s.OKExitCodes) == 0 {
		return code == 0
	}
	return slices.Contains(s.OKExitCodes, code)
}

// The accessors below are for other sandbox backends (sandbox/kube), which
// must treat a tool exactly as Run does.

// TmpSize is the size of the tool's /tmp, in docker's units ("256m").
func (s ToolSpec) TmpSize() string { return s.tmpfsSize() }

// SarifFile is the name of the SARIF the tool writes to /out.
func (s ToolSpec) SarifFile() string { return s.sarifName() }

// OKExit reports whether the tool's exit code means it wrote its report.
func (s ToolSpec) OKExit(code int) bool { return s.okExit(code) }

// Finished is the run of a tool that exited with code (OKExit) and left its
// SARIF at sarif, and its artifacts under outDir.
func (s ToolSpec) Finished(code int, durationMS int64, sarif, outDir string) ToolRun {
	r := ToolRun{Tool: s.Name, Status: Succeeded, DurationMS: durationMS, Sarif: sarif, Artifacts: artifacts(s, outDir)}
	if code != 0 && code == s.IncompleteExit {
		r.Status, r.Partial, r.Error = Timeout, true, "timeout: some files were not analyzed"
	}
	return r
}

type ToolStatus string

const (
	Queued    ToolStatus = "queued"
	Running   ToolStatus = "running"
	Succeeded ToolStatus = "succeeded"
	Failed    ToolStatus = "failed"
	Timeout   ToolStatus = "timeout"
	Skipped   ToolStatus = "skipped"
)

type ToolRun struct {
	Tool       string
	Status     ToolStatus
	DurationMS int64
	Sarif      string // path of the SARIF file when Succeeded or Partial
	Error      string
	// Partial: a Timeout that left results. They are complete for every file but
	// those the SARIF names as not analyzed (sarif.Notifications).
	Partial bool
	// ExitCode is the tool's exit status when it failed by exiting (0 otherwise).
	ExitCode int
	// Artifacts: the path of each artifact the tool wrote as a regular file
	// within its size cap. A missing or oversized one is left out; that doesn't
	// fail the tool.
	Artifacts map[string]string
}

func ContainerName(scanID, tool string) string {
	return "warden-" + scanID + "-" + tool
}

type RunConfig struct {
	ScanID    string
	ScanDir   string // holds src/, out/<tool>/, secrets/hmac
	Image     string // must be pinned by digest
	Runtime   string // runsc in CI/prod
	MirrorDir string
}

func DockerArgv(spec ToolSpec, c RunConfig) ([]string, error) {
	if !immutableImage.MatchString(c.Image) {
		return nil, errors.New("scanner image must be pinned by digest")
	}
	tmpExec := "noexec"
	if spec.TmpExec {
		tmpExec = "exec"
	}
	argv := []string{
		"docker", "run", "--rm",
		"--name", ContainerName(c.ScanID, spec.Name),
		"--label", LabelScan + "=" + c.ScanID,
		"--runtime=" + c.Runtime,
		"--network=none",
		"--read-only",
		"--tmpfs", "/tmp:rw," + tmpExec + ",nosuid,size=" + spec.tmpfsSize() + ",mode=1777",
		"--user", SandboxUID,
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges",
		"--pids-limit=256",
		"--cpus=" + spec.CPUs,
		"--memory=" + spec.Memory,
		"--memory-swap=" + spec.Memory,
		"--workdir", "/tmp",
		"--env", "HOME=/tmp",
		"-v", filepath.Join(c.ScanDir, "src") + ":/src:ro",
		"-v", filepath.Join(c.ScanDir, "out", spec.Name) + ":/out:rw",
	}
	if !spec.NoData {
		argv = append(argv, "-v", filepath.Join(c.MirrorDir, spec.Name)+":/data:ro")
	}
	if spec.NeedsHMACKey {
		argv = append(argv, "-v", filepath.Join(c.ScanDir, "secrets", "hmac")+":/run/warden/hmac:ro")
	}
	if spec.OrgRules != "" {
		// Only this tool's file: no tool sees another's rules.
		if spec.OrgRules != OrgRulesFile(spec.Name) {
			return nil, fmt.Errorf("%s: unexpected org rules file %q", spec.Name, spec.OrgRules)
		}
		argv = append(argv, "-v", filepath.Join(c.ScanDir, RulesDir, spec.OrgRules)+":/rules/"+spec.OrgRules+":ro")
	}
	argv = append(argv, "--entrypoint", spec.Command[0], c.Image)
	return append(argv, spec.Command[1:]...), nil
}

// Kill removes the tool's container; used on timeout and cancel.
func Kill(scanID, tool string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_ = exec.CommandContext(ctx, "docker", "rm", "-f", ContainerName(scanID, tool)).Run()
}

// tailWriter keeps the last n bytes written.
type tailWriter struct {
	n   int
	buf []byte
}

func (w *tailWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	if len(w.buf) > w.n {
		w.buf = w.buf[len(w.buf)-w.n:]
	}
	return len(p), nil
}

func Run(ctx context.Context, spec ToolSpec, c RunConfig) ToolRun {
	outDir := filepath.Join(c.ScanDir, "out", spec.Name)
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return ToolRun{Tool: spec.Name, Status: Failed, Error: err.Error()}
	}
	// The container runs as 65532 and must be able to write its report.
	if err := os.Chmod(outDir, 0o777); err != nil {
		return ToolRun{Tool: spec.Name, Status: Failed, Error: err.Error()}
	}
	spec = spec.ForDeadline(ctx)
	argv, err := DockerArgv(spec, c)
	if err != nil {
		return ToolRun{Tool: spec.Name, Status: Failed, Error: err.Error()}
	}

	ctx, cancel := context.WithTimeout(ctx, spec.Timeout)
	defer cancel()
	started := time.Now()
	stderr := &tailWriter{n: StderrTail}
	cmd := exec.CommandContext(ctx, "docker", argv[1:]...) // argv[0] is always "docker"
	cmd.Stdout = io.Discard
	cmd.Stderr = stderr
	cmd.WaitDelay = 10 * time.Second
	err = cmd.Run()
	ms := time.Since(started).Milliseconds()

	// Killing the docker CLI doesn't stop the container; remove it explicitly.
	if ctx.Err() != nil {
		Kill(c.ScanID, spec.Name)
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return ToolRun{Tool: spec.Name, Status: Timeout, DurationMS: ms, Error: "timeout"}
		}
		return ToolRun{Tool: spec.Name, Status: Failed, DurationMS: ms, Error: "cancelled"}
	}
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			return ToolRun{Tool: spec.Name, Status: Failed, DurationMS: ms, Error: err.Error()}
		}
		code = exitErr.ExitCode()
	}
	sarif := filepath.Join(outDir, spec.sarifName())
	st, statErr := os.Lstat(sarif)
	if !spec.okExit(code) || statErr != nil || !st.Mode().IsRegular() {
		msg := string(stderr.buf)
		if msg == "" {
			msg = fmt.Sprintf("exit %d", code)
		}
		return ToolRun{Tool: spec.Name, Status: Failed, DurationMS: ms, Error: msg, ExitCode: code}
	}
	return spec.Finished(code, ms, sarif, outDir)
}

// artifacts returns the tool's artifacts that are regular files (Lstat: a
// symlink the tool planted is not followed) within their size caps.
func artifacts(spec ToolSpec, outDir string) map[string]string {
	if len(spec.Artifacts) == 0 {
		return nil
	}
	out := map[string]string{}
	for name, a := range spec.Artifacts {
		p := filepath.Join(outDir, a.File)
		if st, err := os.Lstat(p); err == nil && st.Mode().IsRegular() && st.Size() <= a.MaxBytes {
			out[name] = p
		}
	}
	return out
}

// Package engine is what the worker needs from a DAST tool: the files it
// reads, how to run it, and how to read its report. Implementations: zap,
// nuclei and scenario.
package engine

import (
	"context"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/apispec"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
)

// Input describes one scan to a tool. It holds no credential of the target:
// the proxy adds those. ProxyToken only opens this scan's proxy.
type Input struct {
	ScanID  string
	Profile dast.Profile
	Origin  dast.Origin
	Config  dast.Config
	Spec    *apispec.API // nil without an API description

	// ProxyAddr is "ip:port"; the tool signs in as its Name with ProxyToken.
	ProxyAddr  string
	ProxyToken string
	CAPEM      []byte // the scan's CA, to trust the proxy's certificates

	// Minutes is the time left for this tool.
	Minutes int
	Retest  *Retest
	// Scenarios to run (scenario only): canonical bodies.
	Scenarios []Scenario
}

// Retest limits a scan to one rule on one endpoint.
type Retest struct{ RuleID, Method, Path, Param string }

type Scenario struct {
	Key     string
	Version int
	Body    []byte
}

// Output is a tool's normalized report. Everything in a report was shaped by
// the target and is hostile.
type Output struct {
	Findings []dast.Finding
	// Rules that ran to the end: only these can prove an issue fixed.
	Rules map[string]bool
	// Passed and Outcomes: scenario only.
	Passed   map[[2]string]bool
	Outcomes []dast.ScenarioOutcome
	Warnings []string
	// Cut: the tool was stopped, or stopped itself, before it was done.
	// Incomplete: part of what it did or found is missing here. Neither may
	// read as a clean scan, whatever the tool's exit code was.
	Cut, Incomplete bool
}

type Tool interface {
	Name() string
	// Files are written to the tool's /src before it runs, by name.
	Files(Input) (map[string][]byte, error)
	// Spec has Network set and SarifName naming the main report.
	Spec(Input) sandbox.ToolSpec
	// Parse reads the main report (at most MaxReport bytes) from path. It
	// returns soon after ctx is done: a target can shape a report that takes
	// long to read, and a cancel must stop that too.
	Parse(ctx context.Context, path string, in Input) (Output, error)
}

const MaxReport = 256 << 20

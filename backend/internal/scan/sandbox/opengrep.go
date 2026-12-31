package sandbox

import (
	"context"
	_ "embed"
	"slices"
	"strconv"
	"time"
)

// opengrepDriver is the program that runs Opengrep in the scan's sandbox (see
// its own comment). It is an argument of the image's python3 rather than a file
// in the image, so that it always is the worker's own version. It is a
// constant: nothing from the upload is interpolated.
//
// Its report is one SARIF, as Opengrep's own, plus which files got less than
// the full analysis or none (sarif.Notifications). Like all output of a sandbox
// it is untrusted.
//
//go:embed opengrep_driver.py
var opengrepDriver string

const (
	// opengrepTimeout is the sandbox's limit; opengrepBudget, what the driver
	// plans with, leaves time to unpack Opengrep and to write the results of the
	// runs that finished.
	opengrepTimeout = 25 * time.Minute
	opengrepBudget  = 22 * time.Minute
	// minOpengrepBudget is planned with even when less is left.
	minOpengrepBudget = time.Minute
	// exitIncomplete is the driver's exit code when it wrote its report but
	// some files got no analysis at all.
	exitIncomplete = 10
	// budgetArg is where batched puts the budget (seconds).
	budgetArg = 4
)

// batched is cmd, an `opengrep scan … /src`, run by the driver.
func batched(cmd []string) []string {
	return append([]string{"python3", "-I", "-c", opengrepDriver, seconds(opengrepBudget)}, cmd...)
}

func seconds(d time.Duration) string { return strconv.Itoa(int(d / time.Second)) }

// ForDeadline returns spec planning with the time ctx leaves, for a tool that
// can give up part of its work: scan.timeout may end the scan before the tool's
// own limit, and would take the results of finished runs with it. Every sandbox
// backend calls it before it starts the tool.
func (s ToolSpec) ForDeadline(ctx context.Context) ToolSpec {
	end, ok := ctx.Deadline()
	if !ok || len(s.Command) <= budgetArg || s.Command[budgetArg-1] != opengrepDriver {
		return s
	}
	left := time.Until(end) - (opengrepTimeout - opengrepBudget)
	if left < opengrepBudget {
		s.Command = slices.Clone(s.Command)
		s.Command[budgetArg] = seconds(max(left, minOpengrepBudget))
	}
	return s
}

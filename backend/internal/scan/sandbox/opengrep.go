package sandbox

import (
	_ "embed"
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
	// exitIncomplete is the driver's exit code when it wrote its report but
	// some files got no analysis at all.
	exitIncomplete = 10
	// opengrepBudgetArg is where batched puts the budget.
	opengrepBudgetArg = 4
)

// batched is cmd, an `opengrep scan … /src`, run by the driver.
func batched(cmd []string) []string {
	return append([]string{"python3", "-I", "-c", opengrepDriver, seconds(opengrepBudget)}, cmd...)
}

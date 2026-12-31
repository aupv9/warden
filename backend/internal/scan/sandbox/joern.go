package sandbox

import "time"

const (
	// joernTimeout is the sandbox's limit; joernBudget, what warden-flow plans
	// with, leaves time to start the JVM and to write the report.
	joernTimeout = 15 * time.Minute
	joernBudget  = 13 * time.Minute
)

// joernTool runs warden-flow (scanners/joern), which builds Joern's code
// property graph of the project and follows request data from file to file. Its
// rules, class path and JVM flags are in the image, so nothing of it can be set
// from the upload, and the mirror holds nothing for it.
//
// Joern leaves out files without saying so and still exits with 0. warden-flow
// therefore lists every file it didn't read, and sarif.ParseFlow checks what it
// says against the upload.
var joernTool = ToolSpec{
	Name: "joern", Timeout: joernTimeout, CPUs: "2", Memory: "4g",
	Command:        []string{"java", "@/opt/warden/flow.args", seconds(joernBudget), "/src", "/out/result.sarif"},
	IncompleteExit: exitIncomplete,
	BudgetArg:      2,
	NoData:         true,
}

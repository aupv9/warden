// warden-scenario runs a dynamic scan's business scenarios inside the scanner
// sandbox: it reads /src/run.json, talks to the target only through the scan's
// egress proxy, and writes /out/scenario.json. See internal/dast/scenario.
//
// SIGTERM stops the running scenario, but not its teardown: whoever stops the
// container waits 30 seconds before killing it (sandbox.ToolSpec.StopGrace).
// "warden-scenario stop", run inside the container, sends that signal to the
// runner there: kubernetes only offers a way to run commands.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/aupv9/warden/backend/internal/dast/scenario"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "stop" {
		if err := syscall.Kill(1, syscall.SIGTERM); err != nil {
			os.Exit(1)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	code := scenario.Main(ctx, "/src", "/out", os.Stderr)
	stop()
	os.Exit(code)
}

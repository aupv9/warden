// warden-egress is the only way out of a dynamic scan: a proxy in a sandbox of
// its own, one per scan, driven over stdin and stdout. It takes no arguments
// and reads no environment, so its policy has one source: the worker. See
// internal/dast/egress.
package main

import (
	"fmt"
	"os"

	"github.com/aupv9/warden/backend/internal/dast/egress"
)

func main() {
	if len(os.Args) > 1 {
		fmt.Fprintln(os.Stderr, "warden-egress takes no arguments; the policy comes on stdin")
		os.Exit(2)
	}
	os.Exit(egress.Main(os.Stdin, os.Stdout, os.Stderr))
}

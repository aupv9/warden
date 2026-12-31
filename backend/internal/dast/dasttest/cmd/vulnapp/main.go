// vulnapp serves dasttest's deliberately vulnerable shop, or the trap that no
// scan may reach, for end-to-end tests. Never expose it to a network you don't
// control. It isn't part of any Warden release or image.
//
//	vulnapp [-listen :8080] [-mode vulnerable|fixed|broken-login|broken-setup] [-seed S] [-totp] [-trap http://trap.test:8081] [-report :8082]
//	vulnapp -accounts [-seed S]                   # the accounts, as JSON
//	vulnapp -trap-listen :8081 -trap-report :8082 # GET :8082/ says what arrived on :8081
package main

import (
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/aupv9/warden/backend/internal/dast/dasttest"
)

func main() {
	listen := flag.String("listen", ":8080", "address of the shop")
	mode := flag.String("mode", string(dasttest.Vulnerable), "vulnerable, fixed, broken-login or broken-setup")
	seed := flag.String("seed", "", "derives the accounts")
	totp := flag.Bool("totp", false, "ask for a second factor")
	trap := flag.String("trap", "", "base URL of the trap to point at")
	signIns := flag.Int("max-sign-ins", 0, "refuse to sign anyone in after that many times (0: no limit)")
	accounts := flag.Bool("accounts", false, "print the accounts of -seed and exit")
	trapListen := flag.String("trap-listen", "", "serve the trap here instead of the shop")
	report := flag.String("report", "", "address that says how many requests came and how many orders exist")
	trapReport := flag.String("trap-report", ":8082", "address of the trap's report")
	flag.Parse()

	switch {
	case *accounts:
		if err := json.NewEncoder(os.Stdout).Encode(dasttest.Accounts(*seed)); err != nil {
			log.Fatal(err)
		}
	case *trapListen != "":
		t, err := dasttest.StartTrap(*trapListen)
		if err != nil {
			log.Fatal(err)
		}
		log.Fatal(serve(*trapReport, t.Report()))
	default:
		m := dasttest.Mode(*mode)
		if !slices.Contains(dasttest.Modes, m) {
			log.Fatalf("unknown mode %q", *mode)
		}
		app := dasttest.New(dasttest.Options{Mode: m, Seed: *seed, TOTP: *totp, Trap: *trap, MaxSignIns: *signIns})
		if *report != "" {
			// On a port of its own: the scan would count itself otherwise.
			go func() { log.Fatal(serve(*report, app.Report())) }()
		}
		log.Fatal(serve(*listen, app))
	}
}

func serve(addr string, h http.Handler) error {
	s := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second}
	return s.ListenAndServe()
}

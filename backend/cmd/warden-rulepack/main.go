// warden-rulepack builds the Opengrep rules of the offline mirror from
// upstream's repository and Warden's own pack (scripts/sync-mirror.sh runs it):
//
//	warden-rulepack -upstream opengrep-rules -pack rules/pack -out .cache/mirror/opengrep
//
// It writes OUT/rules and OUT/manifest.json. It needs no network.
package main

import (
	"flag"
	"fmt"
	"maps"
	"os"
	"slices"

	"github.com/aupv9/warden/backend/internal/rulepack"
)

func main() {
	upstream := flag.String("upstream", "", "upstream's repository, unpacked")
	pack := flag.String("pack", "", "Warden's own rules (rules/pack)")
	out := flag.String("out", "", "the mirror's opengrep directory")
	flag.Parse()
	if *upstream == "" || *pack == "" || *out == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	p, err := rulepack.Build(*upstream, *pack)
	if err == nil {
		err = p.Write(*out)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "warden-rulepack:", err)
		os.Exit(1)
	}
	for _, n := range p.Notes {
		fmt.Println("    note:", n)
	}
	for _, why := range slices.Sorted(maps.Keys(p.Dropped)) {
		fmt.Printf("    left out %4d: %s\n", p.Dropped[why], why)
	}
	if p.SharedIDs > 0 {
		fmt.Printf("    %d more rules share another's id; all of them run\n", p.SharedIDs)
	}
	fmt.Print(p.Manifest.Table())
}

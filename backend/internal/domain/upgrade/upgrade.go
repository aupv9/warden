// Package upgrade picks the one version of a vulnerable package that fixes all
// of its known vulnerabilities, from the fixed versions Trivy lists per
// vulnerability. It would rather give none than a version that is still
// vulnerable: every doubtful reading counts as "not fixed".
//
// Trivy joins the fixed versions of all affected ranges into one list and
// drops the ranges: "4.17.21, 5.0.1" (each branch has its fix),
// "2.12.3, 2.17.0, 2.3.1" (2.13 to 2.16 need 2.17.0), but also, for some
// advisories, the end of one affected range where the next one starts:
// "5.0.0, 5.1.0, 5.4.59, 6.0.0, 6.4.53" doesn't fix anything in 5.0.0.
// RubyGems lists constraints ("~> 5.2.4, >= 5.2.4.3, >= 6.0.3.1").
package upgrade

import (
	"regexp"
	"slices"
	"strings"

	"github.com/aupv9/warden/backend/internal/domain/ecosystem"
)

// maxEntries bounds the listed versions of one package that are compared; each
// candidate is checked against all of them.
const maxEntries = 1000

// pseudo is a Go pseudo-version: a commit, which SemVer orders as a
// pre-release but `go get` takes like any version.
var pseudo = regexp.MustCompile(`[-.]\d{14}-[0-9a-f]{12}$`)

// notPlain are the characters of constraints; Maven would read them as part of
// a version.
const notPlain = "<>=~^!*,|()[] "

type entry struct {
	text string
	v    ecosystem.Version
	// RubyGems constraints with an upper end: within limits a "~>" entry to
	// versions with this start, below is the version of a "<" after it.
	within []string
	below  *ecosystem.Version
}

// closed: the entry says itself where its range ends.
func (e entry) closed() bool { return e.within != nil || e.below != nil }

func (e entry) has(v ecosystem.Version) bool {
	return v.Compare(e.v) >= 0 && (e.within == nil || in(v, e.within)) && (e.below == nil || v.Compare(*e.below) < 0)
}

// Recommend returns the lowest version above installed that fixes everything
// in fixed: one Trivy FixedVersion per vulnerability, leaving out those
// without a fix (repeats are fine). Being the lowest, it stays in installed's
// major version when that has all the fixes. Versions for which rejected
// returns true are never recommended, nor are pre-releases (unless installed
// is one). ok is false when there is nothing to fix or no version is certain.
func Recommend(eco, installed string, fixed []string, rejected func(version string) bool) (version string, ok bool) {
	fixed = distinct(fixed)
	if len(fixed) == 0 {
		return "", false
	}
	if _, known := ecosystem.Compare(eco, "1", "1"); !known {
		// OS packages: their versions aren't compared here, but one fix that
		// every vulnerability shares needs no comparison.
		v := strings.TrimSpace(fixed[0])
		if len(fixed) > 1 || strings.ContainsAny(v, notPlain) || v == installed || rejected(v) {
			return "", false
		}
		return v, true
	}
	from, known := ecosystem.ParseVersion(eco, installed)
	if !known {
		return "", false
	}
	n := 0
	vulns := make([][]entry, len(fixed))
	var candidates []entry
	for i, f := range fixed {
		es, ok := parse(eco, f)
		if n += len(es); !ok || n > maxEntries {
			return "", false
		}
		// What isn't above the vulnerable version can't be its fix.
		es = slices.DeleteFunc(es, func(e entry) bool { return e.v.Compare(from) <= 0 })
		if len(es) == 0 {
			return "", false
		}
		vulns[i] = es
		for _, e := range es {
			if !e.v.Pre || from.Pre || (eco == ecosystem.Go && pseudo.MatchString(e.text)) {
				candidates = append(candidates, e)
			}
		}
	}
	slices.SortStableFunc(candidates, func(a, b entry) int { return a.v.Compare(b.v) })
	for _, c := range candidates {
		if slices.ContainsFunc(vulns, func(es []entry) bool { return !fixes(c.v, es) }) {
			continue
		}
		v := c.text
		switch {
		case eco == ecosystem.Go && strings.HasPrefix(installed, "v") && !strings.HasPrefix(v, "v"):
			v = "v" + v // as in go.mod; advisories leave it out
		case eco == ecosystem.Maven && strings.HasSuffix(installed, "-jre"):
			// Guava releases every version twice; advisories name one.
			if base, ok := strings.CutSuffix(v, "-android"); ok {
				v = base + "-jre"
			}
		}
		if !rejected(v) {
			return v, true
		}
	}
	return "", false
}

func distinct(fixed []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, f := range fixed {
		if f = strings.TrimSpace(f); f != "" && !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	return out
}

// parse reads one FixedVersion.
func parse(eco, list string) ([]entry, bool) {
	if strings.Count(list, ",") >= maxEntries {
		return nil, false
	}
	var out []entry
	for _, s := range strings.Split(list, ",") {
		s = strings.TrimSpace(s)
		if rest, ok := strings.CutPrefix(s, "<"); ok && eco == ecosystem.RubyGems && len(out) > 0 && !out[len(out)-1].closed() {
			end, ok := ecosystem.ParseVersion(eco, strings.TrimSpace(rest))
			if !ok {
				return nil, false
			}
			out[len(out)-1].below = &end // ">= 7.2.4, < 8.0.0"
			continue
		}
		tilde := false
		for _, op := range []string{"~>", ">=", "==", "="} {
			if rest, ok := strings.CutPrefix(s, op); ok {
				s, tilde = strings.TrimSpace(rest), op == "~>"
				break
			}
		}
		v, ok := ecosystem.ParseVersion(eco, s)
		if !ok || strings.ContainsAny(s, notPlain) || (tilde && eco != ecosystem.RubyGems) {
			return nil, false
		}
		e := entry{text: s, v: v}
		if tilde {
			// ~> 5.2.4 is 5.2.4 up to 5.3: all but the last number as written.
			parts := strings.Split(s, ".")
			e.within = parts[:max(1, len(parts)-1)]
		} else if n := len(out); n > 0 && out[n-1].within != nil && in(v, out[n-1].within) && v.Compare(out[n-1].v) >= 0 {
			// "~> 5.2.4, >= 5.2.4.3" is one constraint; the list lost the grouping.
			out[n-1].text, out[n-1].v = s, v
			continue
		}
		out = append(out, e)
	}
	return out, true
}

// num is the i-th number of a version, "0" when it has fewer.
func num(v ecosystem.Version, i int) string {
	if i < len(v.Release) {
		return v.Release[i]
	}
	return "0"
}

func in(v ecosystem.Version, start []string) bool {
	for i, s := range start {
		if num(v, i) != s {
			return false
		}
	}
	return true
}

// zeroFrom reports whether v's numbers are 0 from the i-th on.
func zeroFrom(v ecosystem.Version, i int) bool {
	for ; i < len(v.Release); i++ {
		if v.Release[i] != "0" {
			return false
		}
	}
	return true
}

// fixes reports whether v certainly has the fix of a vulnerability fixed in es.
func fixes(v ecosystem.Version, es []entry) bool {
	newest := es[0]
	for _, e := range es[1:] {
		if e.v.Compare(newest.v) > 0 {
			newest = e
		}
	}
	last := newest.v
	if v.Compare(last) >= 0 && !newest.closed() {
		return true
	}
	// A x.0.0 that isn't the newest fix is likely where the next affected
	// range starts; then so may any x.y.0 be.
	ranges := false
	for _, e := range es {
		ranges = ranges || (zeroFrom(e.v, 1) && e.v.Compare(last) < 0)
	}
	for _, e := range es {
		if v.Compare(e.v) < 0 {
			continue
		}
		if e.closed() {
			if e.has(v) {
				return true
			}
			continue
		}
		if num(v, 0) != num(e.v, 0) || (ranges && zeroFrom(e.v, 2)) {
			continue
		}
		// v is in the fix's major version, at or after it. That is enough if
		// no later fix is listed for the major version, or if both are in the
		// same minor version and that has none after v.
		major, minor := true, num(v, 1) == num(e.v, 1) && !zeroFrom(e.v, 2)
		for _, o := range es {
			if num(o.v, 0) != num(v, 0) || o.v.Compare(e.v) <= 0 {
				continue
			}
			major = false
			if num(o.v, 1) == num(v, 1) && o.v.Compare(v) > 0 {
				minor = false
			}
		}
		if major || minor {
			return true
		}
	}
	return false
}

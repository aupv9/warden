package ecosystem

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

// maxVersion bounds the versions Compare reads; longer ones aren't versions
// (a stored package version has at most 128 characters).
const maxVersion = 128

// Compare orders two versions the way eco's package manager does: SemVer for
// npm, crates.io and Go (pseudo-versions included), PEP 440 for PyPI, Maven's
// ComparableVersion, Gem::Version, NuGet's four-part SemVer and Composer's
// stability suffixes. ok is false when eco has no known order (OS packages) or
// a version isn't one of its versions; the versions are untrusted.
func Compare(eco, a, b string) (c int, ok bool) {
	va, ok := parseVersion(eco, a)
	if !ok {
		return 0, false
	}
	vb, ok := parseVersion(eco, b)
	if !ok {
		return 0, false
	}
	return va.compare(vb), true
}

// Version is one parsed version, for comparing it many times.
type Version struct {
	compared
	// Release is the numeric part (1.2.3 of 1.2.3-rc1), without leading zeros
	// in a number; Pre is true for versions that come before their release.
	Release []string
	Pre     bool
}

type compared interface{ compare(compared) int }

// ParseVersion parses v as a version of eco, with Compare's rules.
func ParseVersion(eco, v string) (Version, bool) {
	c, ok := parseVersion(eco, v)
	if !ok {
		return Version{}, false
	}
	out := Version{compared: c}
	switch c := c.(type) {
	case semver:
		out.Release, out.Pre = c.core, len(c.pre) > 0
	case composerVersion:
		out.Release, out.Pre = c.core, c.stability < stable
	case pep440:
		out.Release, out.Pre = c.release, c.pre != "" || c.dev != ""
	case gemVersion:
		for _, s := range c {
			if !s.num {
				out.Pre = true
				break
			}
			out.Release = append(out.Release, s.s)
		}
	case *mavenItem:
		out.Release, out.Pre = c.release(), c.compare(mavenRelease(c)) < 0
	}
	return out, true
}

// Compare orders two versions of the same ecosystem.
func (v Version) Compare(w Version) int { return v.compared.compare(w.compared) }

func parseVersion(eco, v string) (compared, bool) {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > maxVersion {
		return nil, false
	}
	switch eco {
	case Npm, CratesIO, Go:
		return parseSemver(v, 3)
	case NuGet:
		return parseSemver(strings.ToLower(v), 4) // labels compare without case
	case Packagist:
		return parseComposer(v)
	case PyPI:
		return parsePEP440(v)
	case RubyGems:
		return parseGem(v)
	case Maven:
		return parseMaven(v), true
	}
	return nil, false
}

// number returns a run of digits without leading zeros ("0" for zero), so
// that numbers of any length compare by length, then as text.
func number(s string) string {
	if s = strings.TrimLeft(s, "0"); s == "" {
		return "0"
	}
	return s
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func compareNumber(a, b string) int {
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}

// compareNumbers compares dotted numbers; missing ones are 0 (1.0 = 1.0.0).
func compareNumbers(a, b []string) int {
	for i := range max(len(a), len(b)) {
		x, y := "0", "0"
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if c := compareNumber(x, y); c != 0 {
			return c
		}
	}
	return 0
}

// core parses up to maxParts dotted numbers.
func core(s string, maxParts int) ([]string, bool) {
	parts := strings.Split(s, ".")
	if len(parts) > maxParts {
		return nil, false
	}
	for i, p := range parts {
		if !isDigits(p) {
			return nil, false
		}
		parts[i] = number(p)
	}
	return parts, true
}

// semver is a SemVer version; its build metadata doesn't count.
type semver struct {
	core []string
	pre  []string
}

func parseSemver(v string, parts int) (compared, bool) {
	v = strings.TrimPrefix(v, "v")
	v, _, _ = strings.Cut(v, "+")
	rel, pre, hasPre := strings.Cut(v, "-")
	c, ok := core(rel, parts)
	if !ok {
		return nil, false
	}
	s := semver{core: c}
	if hasPre {
		s.pre = strings.Split(pre, ".")
		for i, p := range s.pre {
			if p == "" {
				return nil, false
			}
			if isDigits(p) {
				s.pre[i] = number(p)
			}
		}
	}
	return s, true
}

func (s semver) compare(o compared) int {
	t := o.(semver)
	if c := compareNumbers(s.core, t.core); c != 0 {
		return c
	}
	if len(s.pre) == 0 || len(t.pre) == 0 {
		// A release comes after its pre-releases.
		return cmp.Compare(len(t.pre), len(s.pre))
	}
	return slices.CompareFunc(s.pre, t.pre, func(a, b string) int {
		switch x, y := isDigits(a), isDigits(b); {
		case x && y:
			return compareNumber(a, b)
		case x:
			return -1
		case y:
			return 1
		}
		return strings.Compare(a, b)
	})
}

// Composer's stabilities, in order.
const (
	composerDev = iota
	composerAlpha
	composerBeta
	composerRC
	stable
	composerPatch
)

var (
	composerRe = regexp.MustCompile(`^v?(\d+(?:\.\d+){0,3})(?:[._-]?(stable|beta|b|rc|alpha|a|patch|pl|p)(?:[.-]?(\d+(?:[.-]?\d+)*))?)?([.-]?dev)?$`)

	composerStability = map[string]int{"": stable, "stable": stable, "beta": composerBeta, "b": composerBeta, "rc": composerRC,
		"alpha": composerAlpha, "a": composerAlpha, "patch": composerPatch, "pl": composerPatch, "p": composerPatch}
)

type composerVersion struct {
	core      []string
	stability int
	n         []string // the stability's number: 2 of beta2
	dev       bool
}

func parseComposer(v string) (compared, bool) {
	v, _, _ = strings.Cut(strings.ToLower(v), "+")
	m := composerRe.FindStringSubmatch(v)
	if m == nil {
		return nil, false
	}
	c := composerVersion{stability: composerStability[m[2]], dev: m[4] != ""}
	c.core, _ = core(m[1], 4)
	for _, n := range strings.FieldsFunc(m[3], func(r rune) bool { return r == '.' || r == '-' }) {
		c.n = append(c.n, number(n))
	}
	if c.dev && c.stability == stable {
		c.stability = composerDev
	}
	return c, true
}

func (c composerVersion) compare(o compared) int {
	d := o.(composerVersion)
	dev := func(v composerVersion) int {
		if v.dev {
			return 0
		}
		return 1
	}
	return cmp.Or(compareNumbers(c.core, d.core), cmp.Compare(c.stability, d.stability), compareNumbers(c.n, d.n), cmp.Compare(dev(c), dev(d)))
}

// pep440Re is PEP 440's grammar (appendix B), case-insensitive.
var pep440Re = regexp.MustCompile(`^v?(?:(\d+)!)?(\d+(?:\.\d+)*)` +
	`(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?(\d*))?` +
	`(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?` +
	`(?:[-_.]?(dev)[-_.]?(\d*))?` +
	`(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?$`)

type pep440 struct {
	epoch   string
	release []string
	pre     string // "a", "b", "rc" or ""
	preN    string
	post    string // its number, "" for none
	dev     string // its number, "" for none
}

func parsePEP440(v string) (compared, bool) {
	m := pep440Re.FindStringSubmatch(strings.ToLower(v))
	if m == nil {
		return nil, false
	}
	p := pep440{epoch: number(m[1])}
	p.release, _ = core(m[2], maxVersion)
	switch m[3] {
	case "alpha", "a":
		p.pre = "a"
	case "beta", "b":
		p.pre = "b"
	case "c", "rc", "pre", "preview":
		p.pre = "rc"
	}
	p.preN = number(m[4])
	switch {
	case m[5] != "":
		p.post = number(m[5])
	case m[6] != "":
		p.post = number(m[7])
	}
	if m[8] != "" {
		p.dev = number(m[9])
	}
	return p, true
}

// compare follows PEP 440's order; a local version (+cu118) compares equal to
// the version it builds on.
func (p pep440) compare(o compared) int {
	q := o.(pep440)
	// 1.0.dev1 < 1.0a1 < 1.0rc1 < 1.0 < 1.0.post1
	phase := func(v pep440) string {
		switch {
		case v.pre != "":
			return v.pre
		case v.post == "" && v.dev != "":
			return ""
		}
		return "~" // after every letter
	}
	optional := func(a, b string, none int) int {
		switch {
		case a == b:
			return 0
		case a == "":
			return none
		case b == "":
			return -none
		}
		return compareNumber(a, b)
	}
	return cmp.Or(compareNumber(p.epoch, q.epoch), compareNumbers(p.release, q.release),
		strings.Compare(phase(p), phase(q)), compareNumber(p.preN, q.preN),
		optional(p.post, q.post, -1), optional(p.dev, q.dev, 1))
}

var (
	gemRe        = regexp.MustCompile(`^\d+(?:\.[0-9A-Za-z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)
	gemSegmentRe = regexp.MustCompile(`\d+|[A-Za-z]+`)
)

type gemSegment struct {
	s   string
	num bool
}

// gemVersion is Gem::Version's canonical segments.
type gemVersion []gemSegment

func parseGem(v string) (compared, bool) {
	if !gemRe.MatchString(v) {
		return nil, false
	}
	var num, rest gemVersion
	for _, s := range gemSegmentRe.FindAllString(strings.ReplaceAll(v, "-", ".pre."), -1) {
		seg := gemSegment{s, isDigits(s)}
		if seg.num {
			seg.s = number(s)
		}
		if seg.num && len(rest) == 0 {
			num = append(num, seg)
		} else {
			rest = append(rest, seg)
		}
	}
	trim := func(g gemVersion) gemVersion {
		for len(g) > 0 && g[len(g)-1] == (gemSegment{"0", true}) {
			g = g[:len(g)-1]
		}
		return g
	}
	return append(trim(num), trim(rest)...), true
}

func (g gemVersion) compare(o compared) int {
	h := o.(gemVersion)
	zero := gemSegment{"0", true}
	for i := range max(len(g), len(h)) {
		a, b := zero, zero
		if i < len(g) {
			a = g[i]
		}
		if i < len(h) {
			b = h[i]
		}
		switch {
		case a == b:
			continue
		case a.num && b.num:
			return compareNumber(a.s, b.s)
		case a.num:
			return 1
		case b.num:
			return -1
		}
		return strings.Compare(a.s, b.s)
	}
	return 0
}

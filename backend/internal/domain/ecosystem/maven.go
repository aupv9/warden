package ecosystem

import (
	"slices"
	"strconv"
	"strings"
)

// Maven's order (org.apache.maven.artifact.versioning.ComparableVersion of
// Maven 3.9), which Gradle's lockfiles use too: numbers and qualifiers in
// nested lists, where a hyphen or a change between digits and letters starts a
// list. Any text is a version. Checked against Maven itself on real advisory
// versions; the test keeps a sample.

type mavenKind int

const (
	mavenInt mavenKind = iota
	mavenString
	mavenCombination // a qualifier with its number: rc1
	mavenList
)

type mavenItem struct {
	kind  mavenKind
	text  string // int: the number; string, combination: the qualifier
	digit string // combination: its number
	list  []*mavenItem
}

// mavenQualifiers in order; anything unknown comes after them, by name.
var mavenQualifiers = []string{"alpha", "beta", "milestone", "rc", "snapshot", "", "sp"}

func mavenQualifier(s string, followedByDigit bool) string {
	if followedByDigit {
		switch s {
		case "a":
			return "alpha"
		case "b":
			return "beta"
		case "m":
			return "milestone"
		}
	}
	if s == "cr" {
		return "rc"
	}
	return s
}

func mavenRank(q string) string {
	switch q {
	case "ga", "final", "release":
		q = ""
	}
	if i := slices.Index(mavenQualifiers, q); i >= 0 {
		return strconv.Itoa(i)
	}
	return strconv.Itoa(len(mavenQualifiers)) + "-" + q
}

func parseMaven(v string) *mavenItem {
	v = strings.ToLower(v)
	root := &mavenItem{kind: mavenList}
	list := root
	stack := []*mavenItem{root}
	nest := func() {
		n := &mavenItem{kind: mavenList}
		list.list = append(list.list, n)
		stack = append(stack, n)
		list = n
	}
	item := func(combination, digit bool, s string) *mavenItem {
		if combination {
			i := strings.IndexFunc(s, func(r rune) bool { return r >= '0' && r <= '9' })
			q, hyphen := strings.CutSuffix(s[:i], "-")
			return &mavenItem{kind: mavenCombination, text: mavenQualifier(q, !hyphen), digit: number(s[i:])} // m3 is milestone 3, m-3 isn't
		}
		if digit {
			return &mavenItem{kind: mavenInt, text: number(s)}
		}
		return &mavenItem{kind: mavenString, text: mavenQualifier(s, false)}
	}
	digitAt := func(i int) bool { return i < len(v) && v[i] >= '0' && v[i] <= '9' }
	digit, combination, start := false, false, 0
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case c == '.':
			if i == start {
				list.list = append(list.list, &mavenItem{kind: mavenInt, text: "0"})
			} else {
				list.list = append(list.list, item(combination, digit, v[start:i]))
			}
			combination, start = false, i+1
		case c == '-':
			if i == start {
				list.list = append(list.list, &mavenItem{kind: mavenInt, text: "0"})
			} else {
				if !digit && digitAt(i+1) { // rc-1 is rc1
					combination = true
					continue
				}
				list.list = append(list.list, item(combination, digit, v[start:i]))
			}
			start = i + 1
			nest()
			combination = false
		case digitAt(i):
			if !digit && i > start {
				combination = true
				if len(list.list) > 0 {
					nest()
				}
			}
			digit = true
		default:
			if digit && i > start {
				list.list = append(list.list, item(combination, true, v[start:i]))
				start = i
				nest()
				combination = false
			}
			digit = false
		}
	}
	if len(v) > start {
		if !digit && len(list.list) > 0 {
			nest()
		}
		list.list = append(list.list, item(combination, digit, v[start:]))
	}
	for i := len(stack) - 1; i >= 0; i-- {
		stack[i].normalize()
	}
	return root
}

func (m *mavenItem) isNull() bool {
	switch m.kind {
	case mavenInt:
		return m.text == "0"
	case mavenString:
		return m.text == ""
	case mavenList:
		return len(m.list) == 0
	}
	return false
}

// normalize drops the zeros and empty items at the end, and those before the
// lists at the end (1.0-1 is 1-1).
func (m *mavenItem) normalize() {
	for i := len(m.list) - 1; i >= 0; i-- {
		if m.list[i].isNull() {
			m.list = slices.Delete(m.list, i, i+1)
		} else if m.list[i].kind != mavenList {
			break
		}
	}
}

func (m *mavenItem) compare(o compared) int { return mavenCompare(m, o.(*mavenItem)) }

// mavenCompare compares two items; b may be nil (the shorter version ended).
// It recurses once per nested list, so at most maxVersion deep.
func mavenCompare(a, b *mavenItem) int {
	if a == nil {
		if b == nil {
			return 0
		}
		return -mavenCompare(b, nil)
	}
	switch a.kind {
	case mavenInt:
		switch {
		case b == nil:
			if a.text == "0" {
				return 0
			}
			return 1
		case b.kind == mavenInt:
			return compareNumber(a.text, b.text)
		}
		return 1
	case mavenString:
		switch {
		case b == nil:
			return strings.Compare(mavenRank(a.text), mavenRank(""))
		case b.kind == mavenString:
			return strings.Compare(mavenRank(a.text), mavenRank(b.text))
		case b.kind == mavenCombination:
			if c := strings.Compare(mavenRank(a.text), mavenRank(b.text)); c != 0 {
				return c
			}
		}
		return -1
	case mavenCombination:
		switch {
		case b == nil:
			return strings.Compare(mavenRank(a.text), mavenRank(""))
		case b.kind == mavenString:
			if c := strings.Compare(mavenRank(a.text), mavenRank(b.text)); c != 0 {
				return c
			}
			return 1
		case b.kind == mavenCombination:
			if c := strings.Compare(mavenRank(a.text), mavenRank(b.text)); c != 0 {
				return c
			}
			return compareNumber(a.digit, b.digit)
		}
		return -1
	}
	if b != nil && b.kind != mavenList {
		if b.kind == mavenInt {
			return -1 // 1-1 < 1.0.x
		}
		return 1 // 1-1 > 1-sp
	}
	n := len(a.list)
	if b != nil {
		n = max(n, len(b.list))
	}
	for i := range n {
		var x, y *mavenItem
		if i < len(a.list) {
			x = a.list[i]
		}
		if b != nil && i < len(b.list) {
			y = b.list[i]
		}
		if c := mavenCompare(x, y); c != 0 {
			return c
		}
	}
	return 0
}

// release is the leading numbers of the version.
func (m *mavenItem) release() []string {
	var out []string
	for _, i := range m.list {
		if i.kind != mavenInt {
			break
		}
		out = append(out, i.text)
	}
	return out
}

// mavenRelease is the version made of m's leading numbers only.
func mavenRelease(m *mavenItem) *mavenItem {
	out := &mavenItem{kind: mavenList}
	for _, i := range m.list {
		if i.kind != mavenInt {
			break
		}
		out.list = append(out.list, i)
	}
	out.normalize()
	return out
}

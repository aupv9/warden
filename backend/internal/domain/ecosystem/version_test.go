package ecosystem

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

// TestCompareLikePackageManagers: testdata/versions.tsv holds pairs of
// published versions (and odd ones) ordered by each package manager's own code.
func TestCompareLikePackageManagers(t *testing.T) {
	b, err := os.ReadFile("testdata/versions.tsv")
	if err != nil {
		t.Fatal(err)
	}
	n := map[string]int{}
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		p := strings.Split(l, "\t")
		if strings.HasPrefix(l, "#") {
			continue
		}
		n[p[0]]++
		if c, ok := Compare(p[0], p[1], p[2]); !ok || strconv.Itoa(c) != p[3] {
			t.Errorf("%s: %s vs %s = %d %v, want %s", p[0], p[1], p[2], c, ok, p[3])
		}
	}
	if len(n) != 5 {
		t.Fatal(n)
	}
}

func TestCompare(t *testing.T) {
	for _, tc := range []struct {
		eco, a, b string
		want      int
	}{
		{Go, "v0.0.0-20200622213623-75b288015ac9", "0.0.0-20201216223049-8b5274cf687f", -1},
		{Go, "v0.0.0-20200622213623-75b288015ac9", "0.17.0", -1},
		{Go, "0.58.1-0.20261009181718-2f1f834330b2", "0.58.0", 1},
		{Go, "0.58.1-0.20261009181718-2f1f834330b2", "0.58.1", -1},
		{Go, "v2.0.0+incompatible", "2.0.0", 0},
		{NuGet, "5.0.0", "5.0.0.1", -1},
		{NuGet, "1.0.0-Beta", "1.0.0-beta", 0},
		{NuGet, "1.0", "1.0.0.0", 0},
		{CratesIO, "0.2.0-alpha.2", "0.2.0-alpha.10", -1},
		{PyPI, "1.0+cu118", "1.0", 0},
		{Maven, "5.2.20.RELEASE", "5.2.20", 0},
		{Maven, "42.2.5.jre7", "42.2.5", 1},
		{Npm, "1.99999999999999999999999.0", "1.100000000000000000000000.0", -1},
		{Npm, "1.007.0", "1.7.0", 0},
	} {
		for _, x := range []struct {
			a, b string
			want int
		}{{tc.a, tc.b, tc.want}, {tc.b, tc.a, -tc.want}} {
			if c, ok := Compare(tc.eco, x.a, x.b); !ok || c != x.want {
				t.Errorf("%s: %s vs %s = %d %v, want %d", tc.eco, x.a, x.b, c, ok, x.want)
			}
		}
	}
	for _, tc := range [][2]string{{Npm, "latest"}, {Npm, "1.2.3.4"}, {Npm, "1.2.3-"}, {Npm, ""}, {Npm, "1..2"}, {Npm, ">=1.2"}, {Go, "(devel)"}, {PyPI, "1.0-foo"},
		{PyPI, "2004d x"}, {RubyGems, "a.b"}, {Packagist, "dev-master"}, {NuGet, "1.2.3.4.5"}, {"alpine", "1.2.4-r1"}, {Unknown, "1"},
		{Maven, strings.Repeat("1", maxVersion+1)}} {
		if _, ok := Compare(tc[0], tc[1], tc[1]); ok {
			t.Errorf("%s accepts %q", tc[0], tc[1])
		}
	}
}

func TestParseVersion(t *testing.T) {
	for _, tc := range []struct {
		eco, v, release string
		pre             bool
	}{
		{Npm, "5.0.0-beta.3", "5.0.0", true}, {Npm, "v4.17.21", "4.17.21", false},
		{PyPI, "2.0rc1", "2.0", true}, {PyPI, "2.0.post1", "2.0", false}, {PyPI, "2.0.dev3", "2.0", true},
		{RubyGems, "7.0.0.rc2", "7", true}, {RubyGems, "6.0.3.7", "6.0.3.7", false},
		{Packagist, "v5.4.0-BETA1", "5.4.0", true}, {Packagist, "5.4.0-p1", "5.4.0", false},
		{Maven, "5.2.20.RELEASE", "5.2.20", false}, {Maven, "10.0.0-M1", "10", true}, {Maven, "31.1-jre", "31.1", false},
		{Maven, "4.1.100.Final", "4.1.100", false}, {Maven, "1.0-SNAPSHOT", "1", true},
	} {
		v, ok := ParseVersion(tc.eco, tc.v)
		if !ok || strings.Join(v.Release, ".") != tc.release || v.Pre != tc.pre {
			t.Errorf("%s %s: %v pre=%v %v", tc.eco, tc.v, v.Release, v.Pre, ok)
		}
	}
}

// FuzzCompare: on hostile versions the order stays an order: equal to itself,
// the same from both sides, and (but for Maven, whose own isn't) transitive.
func FuzzCompare(f *testing.F) {
	for i, eco := range OSV {
		f.Add(uint8(i), "1.0.0", "1.0.0-rc.1", "2.0")
		f.Add(uint8(i), "1.0-1", "1.0-m-3", "1.0b2.dev1")
		_ = eco
	}
	f.Add(uint8(3), "1.0-----1", "-.-.-", "1.x-1.ga")
	f.Add(uint8(5), "1.0.a.1", "1.0-1", "0.0.0")
	f.Fuzz(func(t *testing.T, e uint8, a, b, c string) {
		eco := OSV[int(e)%len(OSV)]
		for _, v := range []string{a, b, c} {
			if x, ok := Compare(eco, v, v); ok && x != 0 {
				t.Fatalf("%s: %q differs from itself", eco, v)
			}
			// Space around a version isn't part of it, however much there is.
			if p, ok := ParseVersion(eco, v); ok && (len(strings.TrimSpace(v)) > maxVersion || len(p.Release) > maxVersion) {
				t.Fatalf("%s: accepted %d bytes", eco, len(v))
			}
		}
		ab, ok1 := Compare(eco, a, b)
		ba, ok2 := Compare(eco, b, a)
		if ok1 != ok2 || ab != -ba {
			t.Fatalf("%s: %q vs %q: %d and %d", eco, a, b, ab, ba)
		}
		bc, ok3 := Compare(eco, b, c)
		if ac, _ := Compare(eco, a, c); eco != Maven && ok1 && ok3 && ab <= 0 && bc <= 0 && ac > 0 {
			t.Fatalf("%s: %q <= %q <= %q, but not the first to the last", eco, a, b, c)
		}
	})
}

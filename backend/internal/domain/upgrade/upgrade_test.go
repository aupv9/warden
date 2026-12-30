package upgrade

import (
	"slices"
	"strings"
	"testing"

	"github.com/aupv9/warden/backend/internal/domain/ecosystem"
)

func none(string) bool { return false }

// The fixed versions are Trivy's, from a real scan (trimmed).
func TestRecommend(t *testing.T) {
	symfony := "5.2.0, 6.2.0, 6.4.0, 7.4.23, 5.0.0, 5.3.0, 5.4.0, 6.1.0, 6.3.0, 6.4.50, 7.1.0, 7.4.0, 3.0.0, 5.4.57, 7.2.0, 7.3.0, 8.1.0, 8.1.11, 4.0.0, 5.1.0"
	for _, tc := range []struct {
		name, eco, installed string
		fixed                []string
		want                 string
	}{
		{"one", ecosystem.Npm, "4.17.15", []string{"4.17.19"}, "4.17.19"},
		{"the highest of the lowest", ecosystem.Npm, "4.17.15", []string{"4.17.21", ">=4.17.19", "4.18.0", "4.17.23"}, "4.18.0"},
		{"same major", ecosystem.Npm, "4.17.15", []string{"4.17.21, 5.0.1"}, "4.17.21"},
		{"same major, pre-release branch", ecosystem.Npm, "4.16.0", []string{"4.19.2, 5.0.0-beta.3", "4.20.0, 5.0.0"}, "4.20.0"},
		{"next major when one needs it", ecosystem.Npm, "4.17.15", []string{"4.17.21, 5.0.1", "5.1.0"}, "5.1.0"},
		{"many branches", ecosystem.Npm, "0.1.7", []string{"1.9.0, 0.1.10, 8.0.0, 3.3.0, 6.3.0", "0.1.12", "0.1.13"}, "0.1.13"},
		{"minor branches", ecosystem.Npm, "6.5.1", []string{"6.10.3, 6.9.7, 6.8.3, 6.7.3, 6.6.1, 6.5.3, 6.4.1"}, "6.5.3"},
		{"minor branches, later fix", ecosystem.Npm, "6.5.1", []string{"6.10.3, 6.9.7, 6.8.3, 6.5.3, 6.4.1", "6.8.1"}, "6.8.3"},
		{"between branches", ecosystem.Maven, "2.14.1", []string{"2.12.3, 2.17.0, 2.3.1", "2.15.0, 2.3.1, 2.12.2", "2.16.0, 2.12.2, 2.3.1"}, "2.17.0"},
		{"own branch", ecosystem.Maven, "2.12.1", []string{"2.12.3, 2.17.0, 2.3.1", "2.15.0, 2.3.1, 2.12.2"}, "2.12.3"},
		{"maven qualifiers", ecosystem.Maven, "5.2.0.RELEASE", []string{"5.2.20.RELEASE, 5.3.18", "5.2.3", "5.2.3.RELEASE, 5.1.13.RELEASE, 5.0.16.RELEASE"}, "5.2.20.RELEASE"},
		{"four numbers", ecosystem.Maven, "2.5.20", []string{"2.5.33, 6.3.0.2", "6.3.0.1, 6.1.2.2, 2.5.32", "2.5.22"}, "2.5.33"},
		{"range starts aren't fixes", ecosystem.Packagist, "v4.4.0", []string{symfony, "5.0.7, 4.4.7"}, "5.4.57"},
		{"range starts, own major", ecosystem.Packagist, "v6.3.1", []string{symfony}, "6.4.50"},
		{"go", ecosystem.Go, "v0.0.0-20200622213623-75b288015ac9", []string{"0.0.0-20201216223049-8b5274cf687f", "0.17.0", "0.31.0"}, "v0.31.0"},
		{"go commits", ecosystem.Go, "v0.0.0-20200622213623-75b288015ac9", []string{"0.0.0-20201216223049-8b5274cf687f", "0.0.0-20220314234659-1baeb1ce4c0b"}, "v0.0.0-20220314234659-1baeb1ce4c0b"},
		{"pypi", ecosystem.PyPI, "1.1.2", []string{"2.3.2, 2.2.5"}, "2.2.5"},
		{"nuget", ecosystem.NuGet, "6.7.1", []string{"5.7.0, 6.34.0, 7.1.2"}, "6.34.0"},
		{"ruby", ecosystem.RubyGems, "6.0.0", []string{"~> 5.2.4, >= 5.2.4.3, >= 6.0.3.1", "~> 6.0.3, >= 6.0.3.7, >= 6.1.3.2", ">= 6.0.3.2"}, "6.0.3.7"},
		{"ruby, branch without a fix", ecosystem.RubyGems, "6.0.0", []string{"~> 5.2.8, ~> 6.1.7, >= 6.1.7.1, >= 7.0.4.1", "~> 6.0.4, >= 6.0.4.8, ~> 6.1.5, >= 6.1.5.1, >= 7.0.2.4"}, "6.1.7.1"},
		{"ruby, closed ranges", ecosystem.RubyGems, "5.0.0", []string{">= 7.2.4, < 8.0.0, >= 8.0.5, < 8.1.0, >= 8.1.3", "~> 5.6.7, >= 6.3.1"}, "7.2.4"},
		{"ruby, past a closed range", ecosystem.RubyGems, "5.0.0", []string{">= 7.2.4, < 8.0.0, >= 8.0.5, < 8.1.0, >= 8.1.3", ">= 8.0.2"}, "8.0.5"},
		{"guava's flavours", ecosystem.Maven, "28.0-jre", []string{"32.0.0-android", "33.7.2-android"}, "33.7.2-jre"},
		{"ruby pre-release", ecosystem.RubyGems, "6.2.0", []string{"~> 6.0.4, >= 6.0.4.2, ~> 6.1.4, >= 6.1.4.2, >= 7.0.0.rc2"}, ""},
		{"alpine, one fix", "alpine", "1.2.4-r1", []string{"1.2.4-r3", "1.2.4-r3"}, "1.2.4-r3"},
		{"alpine, two", "alpine", "1.2.4-r1", []string{"1.2.4-r3", "1.2.4-r2"}, ""},
		{"no fix", ecosystem.Npm, "1.0.0", []string{"", " "}, ""},
		{"unreadable", ecosystem.Npm, "1.0.0", []string{"1.0.1", "see advisory"}, ""},
		{"range", ecosystem.Npm, "1.0.0", []string{">1.0.1"}, ""},
		{"installed unreadable", ecosystem.Go, "(devel)", []string{"1.0.1"}, ""},
		{"never down", ecosystem.Npm, "5.0.0", []string{"4.17.21"}, ""},
		{"only a pre-release", ecosystem.Npm, "4.0.0", []string{"5.0.0-beta.3"}, ""},
		{"from a pre-release", ecosystem.Npm, "5.0.0-beta.1", []string{"5.0.0-beta.3"}, "5.0.0-beta.3"},
	} {
		got, ok := Recommend(tc.eco, tc.installed, tc.fixed, none)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("%s: %q %v, want %q", tc.name, got, ok, tc.want)
		}
		slices.Reverse(tc.fixed)
		if again, _ := Recommend(tc.eco, tc.installed, tc.fixed, none); again != got {
			t.Errorf("%s: depends on the order: %q, %q", tc.name, got, again)
		}
	}
}

func TestRecommendNeverRejected(t *testing.T) {
	bad := func(v string) bool { return v == "4.17.21" || v == "v1.2.3" }
	if v, _ := Recommend(ecosystem.Npm, "4.17.15", []string{"4.17.21, 5.0.1", "4.17.19"}, bad); v != "5.0.1" {
		t.Fatal(v)
	}
	if v, ok := Recommend(ecosystem.Go, "v1.0.0", []string{"1.2.3"}, bad); ok {
		t.Fatal(v)
	}
	if v, ok := Recommend("alpine", "1-r0", []string{"1-r1"}, func(string) bool { return true }); ok {
		t.Fatal(v)
	}
	if _, ok := Recommend(ecosystem.Npm, "1.0.0", []string{strings.Repeat("1.0.1,", maxEntries+1) + "1.0.1"}, none); ok {
		t.Fatal("no cap")
	}
}

// FuzzRecommend: a recommendation is one of the listed versions, above the
// installed one, not rejected, and never below the lowest listed fix of any
// vulnerability.
func FuzzRecommend(f *testing.F) {
	f.Add(uint8(0), "4.17.15", "4.17.21, 5.0.1", "4.17.19")
	f.Add(uint8(5), "6.0.0", "~> 5.2.4, >= 5.2.4.3, >= 6.0.3.1", "~> 6.0.4, >= 6.0.4.1")
	f.Add(uint8(2), "v0.0.0-20200622213623-75b288015ac9", "0.0.0-20201216223049-8b5274cf687f", "0.17.0")
	f.Add(uint8(3), "5.2.0.RELEASE", "5.3.11, 5.2.18", "7.0.8, 6.2.19")
	f.Add(uint8(5), "5.0.0", ">= 7.2.4, < 8.0.0, >= 8.0.5", ">= 5.0.1")
	f.Add(uint8(9), "1.2.4-r1", "1.2.4-r3", "1.2.4-r3")
	f.Fuzz(func(t *testing.T, e uint8, installed, a, b string) {
		eco := append(slices.Clone(ecosystem.OSV), "alpine", "debian")[int(e)%(len(ecosystem.OSV)+2)]
		got, ok := Recommend(eco, installed, []string{a, b}, func(v string) bool { return strings.HasSuffix(v, "9") })
		if !ok {
			if got != "" {
				t.Fatal(got)
			}
			return
		}
		if base, ok := strings.CutSuffix(got, "-jre"); ok && eco == ecosystem.Maven && strings.Contains(a+","+b, base+"-android") {
			return // the same release for the other platform
		}
		if got == installed || strings.HasSuffix(got, "9") || (!strings.Contains(a, strings.TrimPrefix(got, "v")) && !strings.Contains(b, strings.TrimPrefix(got, "v"))) {
			t.Fatalf("recommended %q for %q: %q, %q", got, installed, a, b)
		}
		if c, comparable := ecosystem.Compare(eco, got, installed); comparable && c <= 0 {
			t.Fatalf("%q isn't above %q", got, installed)
		}
		for _, list := range []string{a, b} {
			above := strings.TrimSpace(list) == ""
			for _, x := range strings.Split(list, ",") {
				c, comparable := ecosystem.Compare(eco, got, strings.TrimLeft(strings.TrimSpace(x), "~>=< "))
				above = above || !comparable || c >= 0
			}
			if !above {
				t.Fatalf("%q fixes nothing of %q", got, list)
			}
		}
	})
}

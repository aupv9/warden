package coverage

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCollector(t *testing.T) {
	var c Collector
	if got := c.Skips(); got == nil || len(got) != 0 {
		t.Fatal(got)
	}
	for i := range 20 {
		c.Add("", ExcludedDir, fmt.Sprintf("build/%d.java", i))
	}
	c.Add("opengrep", Timeout, "a.py")
	c.Add("opengrep", TooLarge, "b.py")
	c.Add("opengrep", TooLarge, "b.py")
	c.Merge([]Skip{{Tool: "opengrep", Reason: TooLarge, Count: 3, Examples: []string{"c.py"}}, {Tool: "trivy", Reason: UnresolvedDependencies, Count: 1}})
	got := c.Skips()
	if len(got) != 4 || got[0].Count != 20 || len(got[0].Examples) != MaxExamples {
		t.Fatalf("%+v", got)
	}
	if got[1].Reason != TooLarge || got[1].Count != 5 || fmt.Sprint(got[1].Examples) != "[b.py c.py]" || got[2].Reason != Timeout {
		t.Fatalf("%+v", got)
	}
	if got[3].Examples == nil {
		t.Fatal("examples must render as [], not null")
	}
}

func FuzzCleanPath(f *testing.F) {
	for _, s := range []string{"a/b.py", "../../etc/passwd", "a\x00b\n", "\u202Egnp.exe", "\xff\xfe", strings.Repeat("é/", 2000), "/", "."} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		p := CleanPath(s)
		if !utf8.ValidString(p) || utf8.RuneCountInString(p) > MaxPath || strings.HasPrefix(p, "/") || strings.HasPrefix(p, "../") ||
			strings.ContainsAny(p, "\x00\n\r\x1b\u202E\u2028") {
			t.Fatalf("%q -> %q", s, p)
		}
	})
}

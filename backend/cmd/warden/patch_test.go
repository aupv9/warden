package main

import (
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestAddedLines(t *testing.T) {
	for name, c := range map[string]struct {
		patch string
		want  map[int]string
		ok    bool
	}{
		"one hunk":      {"@@ -1,3 +1,4 @@ func main() {\n a\n-b\n+B\n+C\n d", map[int]string{2: "B", 3: "C"}, true},
		"two hunks":     {"@@ -1 +1 @@\n-a\n+b\n@@ -10,2 +10,3 @@\n x\n+y\n z\n", map[int]string{1: "b", 11: "y"}, true},
		"new file":      {"@@ -0,0 +1,2 @@\n+a\n+b\n\\ No newline at end of file", map[int]string{1: "a", 2: "b"}, true},
		"no newline ×2": {"@@ -1 +1 @@\n-a\n\\ No newline at end of file\n+b\n\\ No newline at end of file", map[int]string{1: "b"}, true},
		"only deletes":  {"@@ -4,2 +3,0 @@\n-a\n-b", map[int]string{}, true},
		"file header":   {"--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b", map[int]string{1: "b"}, true},
		"CRLF":          {"@@ -1 +1 @@\r\n-a\r\n+b\r", nil, false}, // a header never ends in \r
		"CR content":    {"@@ -1 +1 @@\n-a\r\n+b\rc\r", map[int]string{1: "b\rc\r"}, true},

		// Code that looks like a diff stays code: the counts decide.
		"fake header added":   {"@@ -1 +1,3 @@\n a\n+@@ -1 +900,2 @@\n+++ evil", map[int]string{2: "@@ -1 +900,2 @@", 3: "++ evil"}, true},
		"fake header context": {"@@ -1,2 +1,3 @@\n @@ -1 +900 @@\n+x\n y", map[int]string{2: "x"}, true},
		"header in a hunk":    {"@@ -1,2 +1,2 @@\n a\n@@ -1 +900 @@\n+x", nil, false},

		// Anything that doesn't add up gives nothing.
		"empty":            {"", nil, false},
		"cut short":        {"@@ -1,3 +1,4 @@\n a\n+b", nil, false},
		"extra lines":      {"@@ -1 +1 @@\n-a\n+b\n+c", nil, false},
		"too many adds":    {"@@ -1,2 +1,1 @@\n+a\n+b\n-c", nil, false},
		"overlap":          {"@@ -1 +5 @@\n-a\n+b\n@@ -9 +5 @@\n-c\n+d", nil, false},
		"out of order":     {"@@ -9 +9 @@\n-a\n+b\n@@ -1 +1 @@\n-c\n+d", nil, false},
		"line 0":           {"@@ -0,0 +0,1 @@\n+a", nil, false},
		"huge number":      {"@@ -1 +99999999999999999999 @@\n+a", nil, false},
		"huge line":        {"@@ -1 +99999999 @@\n+a", nil, false},
		"negative":         {"@@ -1 +-5 @@\n+a", nil, false},
		"empty hunk":       {"@@ -1,0 +1,0 @@", nil, false},
		"combined diff":    {"@@@ -1 -1 +1 @@@\n++a", nil, false},
		"text before":      {"hello\n@@ -1 +1 @@\n-a\n+b", nil, false},
		"header not alone": {"@@ -1 +1 @@x\n-a\n+b", nil, false},
	} {
		got, ok := addedLines(c.patch)
		if ok != c.ok || !maps.Equal(got, c.want) {
			t.Errorf("%s: %v %v", name, ok, got)
		}
	}
}

// Real git output, for the shapes git produces.
func TestAddedLinesFromGit(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	var o, n []string
	for i := range 60 {
		o = append(o, fmt.Sprintf("line %d", i+1))
	}
	n = slices.Clone(o)
	n[4], n[40] = "changed 5\r", "@@ -1 +1 @@"
	n = slices.Insert(n, 20, "", "+++ b/x", "-- y")
	n = slices.Delete(n, 30, 33)
	n = append(n, "last, no newline")
	for name, c := range map[string][2]string{
		"edit":     {strings.Join(o, "\n") + "\n", strings.Join(n, "\n")},
		"new":      {"", "a\n\nb\n"},
		"emptied":  {"a\nb\n", ""},
		"no final": {"a", "a\n"},
	} {
		cmd := exec.Command("git", "diff", "--no-index", "--no-color", write("old", c[0]), write("new", c[1]))
		out, _ := cmd.Output() // exits 1 when the files differ
		_, patch, found := strings.Cut(string(out), "\n@@")
		if !found {
			t.Fatalf("%s: %q", name, out)
		}
		got, ok := addedLines("@@" + patch)
		if !ok {
			t.Fatalf("%s: refused %q", name, patch)
		}
		file := strings.Split(c[1], "\n")
		added := 0
		for _, l := range strings.Split(patch, "\n") {
			if strings.HasPrefix(l, "+") {
				added++
			}
		}
		if len(got) != added {
			t.Errorf("%s: %d of %d added lines", name, len(got), added)
		}
		for line, text := range got {
			if file[line-1] != text {
				t.Errorf("%s: line %d is %q, not %q", name, line, file[line-1], text)
			}
		}
	}
}

// FuzzAddedLines: whatever the patch text, a line it returns is one of the
// patch's own '+' lines, each used once and in order.
func FuzzAddedLines(f *testing.F) {
	for _, s := range []string{"@@ -1,3 +1,4 @@ x\n a\n-b\n+B\n+C\n d", "@@ -0,0 +1,2 @@\n+a\n+@@ -1 +9 @@\n\\ No newline at end of file",
		"--- a\n+++ b\n@@ -1 +1 @@\n-a\n+b\n@@ -7 +7,2 @@\n x\n+\n", "@@ -1 +99999999 @@\n+a", "@@ -4,2 +3,0 @@\n-a\n-b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, patch string) {
		got, ok := addedLines(patch)
		if !ok {
			if got != nil {
				t.Fatalf("lines from a refused patch: %v", got)
			}
			return
		}
		lines := strings.Split(patch, "\n")
		at := 0
		for _, n := range slices.Sorted(maps.Keys(got)) {
			if n < 1 || n > maxPatchLineNo {
				t.Fatalf("line %d", n)
			}
			for at < len(lines) && lines[at] != "+"+got[n] {
				at++
			}
			if at++; at > len(lines) {
				t.Fatalf("line %d %q isn't an added line of %q", n, got[n], patch)
			}
		}
	})
}

// FuzzAddedLinesRoundTrip builds the diff of a new file made of hostile lines
// from known edits: the numbers and texts must be exactly the new file's.
func FuzzAddedLinesRoundTrip(f *testing.F) {
	f.Add("a\n@@ -1 +1 @@\n+++ b\n\\ No newline\n--- a\nx", []byte{0, 1, 2, 0, 1, 1}, uint8(1))
	f.Add("\n\n\r\n", []byte{1, 1, 2}, uint8(0))
	f.Fuzz(func(t *testing.T, text string, ops []byte, context uint8) {
		var src []string
		if text != "" {
			src = strings.Split(text, "\n")
		}
		if len(src) > 300 || len(ops) == 0 {
			return
		}
		// Each line is context, added or removed; runs of context longer than
		// 2*ctx split hunks as git does.
		type op struct{ kind, text string }
		var all []op
		want := map[int]string{}
		line := 0
		for i, s := range src {
			k := []string{" ", "+", "-"}[ops[i%len(ops)]%3]
			all = append(all, op{k, s})
			if k != "-" {
				line++
			}
			if k == "+" {
				want[line] = s
			}
		}
		if !slices.ContainsFunc(all, func(o op) bool { return o.kind != " " }) {
			return
		}
		ctx := int(context % 4)
		keep := make([]bool, len(all))
		for i, o := range all {
			if o.kind != " " {
				for j := max(0, i-ctx); j <= min(len(all)-1, i+ctx); j++ {
					keep[j] = true
				}
			}
		}
		var b strings.Builder
		oldN, newN := 1, 1
		for i := 0; i < len(all); {
			if !keep[i] {
				oldN, newN = oldN+1, newN+1
				i++
				continue
			}
			var h strings.Builder
			oc, nc := 0, 0
			for ; i < len(all) && keep[i]; i++ {
				h.WriteString(all[i].kind + all[i].text + "\n")
				if all[i].kind != "+" {
					oc++
				}
				if all[i].kind != "-" {
					nc++
				}
			}
			os, ns := oldN, newN
			if oc == 0 {
				os--
			}
			if nc == 0 {
				ns--
			}
			fmt.Fprintf(&b, "@@ -%d,%d +%d,%d @@ %s\n%s", os, oc, ns, nc, strings.ReplaceAll(src[0], "\n", ""), h.String())
			oldN, newN = oldN+oc, newN+nc
		}
		got, ok := addedLines(b.String())
		if !ok || !maps.Equal(got, want) {
			t.Fatalf("%v got %v want %v for\n%s", ok, got, want, b.String())
		}
	})
}

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aupv9/warden/backend/internal/scan/sandbox"
)

const (
	oidA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	oidB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// What a data set names is used as a URL, a git argument and a path.
func TestSourceCheck(t *testing.T) {
	ok := source{ID: "a__b_CVE-2020-1_1.0", Repo: "https://github.com/a/b.c", Commit: oidA, Files: []string{"src/A.java"}}
	if err := ok.check(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*source){
		"another host":         func(s *source) { s.Repo = "https://github.com.evil.example/a/b" },
		"user in the URL":      func(s *source) { s.Repo = "https://github.com@evil.example/a/b" },
		"plain http":           func(s *source) { s.Repo = "http://github.com/a/b" },
		"a command":            func(s *source) { s.Repo = "ext::sh -c id" },
		"an option as repo":    func(s *source) { s.Repo = "--upload-pack=id" },
		"a local path":         func(s *source) { s.Repo = "/etc" },
		"a query":              func(s *source) { s.Repo = "https://github.com/a/b?x=1" },
		"a second line":        func(s *source) { s.Repo = "https://github.com/a/b\n" },
		"a branch":             func(s *source) { s.Commit = "main" },
		"an option as commit":  func(s *source) { s.Commit = "--upload-pack=id" },
		"a short commit":       func(s *source) { s.Commit = oidA[:12] },
		"a commit and more":    func(s *source) { s.Commit = oidA + "\n" },
		"id with a path":       func(s *source) { s.ID = "../x" },
		"id that is a parent":  func(s *source) { s.ID = ".." },
		"id with an option":    func(s *source) { s.ID = "-x" },
		"no id":                func(s *source) { s.ID = "" },
		"path to the parent":   func(s *source) { s.Files = []string{"a/../../x"} },
		"absolute path":        func(s *source) { s.Files = []string{"/etc/passwd"} },
		"backslashes":          func(s *source) { s.Files = []string{`a\..\x`} },
		"path with a new line": func(s *source) { s.Files = []string{"a\nb"} },
		"the root itself":      func(s *source) { s.Files = []string{"."} },
		"very long path":       func(s *source) { s.Files = []string{strings.Repeat("a", 2000)} },
	} {
		t.Run(name, func(t *testing.T) {
			s := ok
			change(&s)
			if s.check() == nil {
				t.Fatal("accepted")
			}
			if _, err := s.fetch(context.Background(), t.TempDir()); err == nil {
				t.Fatal("fetched")
			}
		})
	}
}

func treeOf(entries ...string) []byte { return []byte(strings.Join(entries, "\x00") + "\x00") }

func TestParseTree(t *testing.T) {
	raw := treeOf(
		"100644 blob "+oidA+"\tsrc/A.java",
		"100755 blob "+oidB+"\trun.sh",
		"120000 blob "+oidA+"\tlink.java",          // a symbolic link
		"160000 commit "+oidA+"\tsub.java",         // a submodule
		"100644 blob "+oidA+"\t../out.java",        // git refuses to make these, a server might not
		"100644 blob "+oidA+"\t/etc/cron.d/x.java", //
		"100644 blob "+oidA+"\ta//b.java",
		"100644 blob "+oidA+"\ta\nb.java",
		"100644 blob zz\tbad.java",
	)
	got, err := source{ID: "x"}.parseTree(raw)
	if want := []blob{{oidA, "src/A.java"}, {oidB, "run.sh"}}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("got %v %v, want %v", got, err, want)
	}
	if got, _ := (source{ID: "x", Ext: ".java"}).parseTree(raw); !slices.Equal(got, []blob{{oidA, "src/A.java"}}) {
		t.Fatalf("by extension: %v", got)
	}
	if got, _ := (source{ID: "x", Files: []string{"run.sh", "link.java", "../out.java"}}).parseTree(raw); !slices.Equal(got, []blob{{oidB, "run.sh"}}) {
		t.Fatalf("by name: %v", got)
	}
	for _, bad := range []string{"no tab", "100644 blob\tx", "a b c d\tx"} {
		if _, err := (source{ID: "x"}).parseTree(treeOf(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	var many bytes.Buffer
	for i := range maxFetchFiles + 1 {
		fmt.Fprintf(&many, "100644 blob %s\tf%d\x00", oidA, i)
	}
	if _, err := (source{ID: "x"}).parseTree(many.Bytes()); err == nil {
		t.Error("no limit on the number of files")
	}
}

func TestLimitedBuffer(t *testing.T) {
	var b limitedBuffer
	if _, err := b.Write(make([]byte, maxTreeBytes)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write([]byte("x")); err == nil {
		t.Fatal("grew past its limit")
	}
}

func batch(oid, body string) string { return fmt.Sprintf("%s blob %d\n%s\n", oid, len(body), body) }

func TestWriteBlobs(t *testing.T) {
	dir := t.TempDir()
	big := strings.Repeat("x", sandbox.OpengrepMaxTargetBytes+1)
	err := writeBlobs(dir, []blob{{oidA, "a/big.java"}, {oidB, "a/b.java"}}, bufio.NewReader(strings.NewReader(batch(oidA, big)+batch(oidB, "class B {}"))))
	if err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "a/b.java")); err != nil || string(b) != "class B {}" {
		t.Fatalf("%q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "a/big.java")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a file over the scanner's limit was written")
	}
	for name, in := range map[string]string{
		"another object":    batch(oidB, "x"),
		"a missing object":  oidA + " missing\n",
		"a tree":            oidA + " tree 1\nx\n",
		"a negative size":   oidA + " blob -1\n\n",
		"a huge size":       oidA + " blob 99999999999999999999\nx\n",
		"less than claimed": oidA + " blob 10\nx\n",
		"nothing":           "",
	} {
		if err := writeBlobs(t.TempDir(), []blob{{oidA, "x.java"}}, bufio.NewReader(strings.NewReader(in))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Even with a path that parseTree would have dropped, or a link put in the way,
// nothing is written outside the directory.
func TestWriteBlobsStaysInside(t *testing.T) {
	base := t.TempDir()
	dir, out := filepath.Join(base, "tree"), filepath.Join(base, "out")
	for _, d := range []string{dir, out} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(out, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"../out/x", "link/x", filepath.Join(out, "x"), "a/../../out/x"} {
		if err := writeBlobs(dir, []blob{{oidA, p}}, bufio.NewReader(strings.NewReader(batch(oidA, "x")))); err == nil {
			t.Errorf("%s: written", p)
		}
	}
	if left, err := os.ReadDir(out); err != nil || len(left) != 0 {
		t.Fatalf("written outside: %v %v", left, err)
	}
}

func TestAddTreeRefusesLinks(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "a.py")); err != nil {
		t.Fatal(err)
	}
	c := &corpus{Files: map[string]string{}}
	if err := c.addTree(dir, ""); err == nil {
		t.Fatal("a link was added")
	}
}

// Whatever a server lists and sends, only the listed plain files appear, below
// the directory and with the bytes that were sent.
func FuzzFetchedTree(f *testing.F) {
	f.Add(treeOf("100644 blob "+oidA+"\ta/b.py"), []byte(batch(oidA, "x")))
	f.Add(treeOf("120000 blob "+oidA+"\tl", "100644 blob "+oidA+"\tl/../../x"), []byte(batch(oidA, "x")+batch(oidA, "y")))
	f.Add(treeOf("100644 blob "+oidA+"\ta", "100644 blob "+oidB+"\ta/b"), []byte(batch(oidA, "x")+batch(oidB, "y")))
	f.Fuzz(func(t *testing.T, tree, objects []byte) {
		if len(tree) > 1<<14 || len(objects) > 1<<14 {
			t.Skip()
		}
		blobs, err := source{ID: "x"}.parseTree(tree)
		if err != nil {
			return
		}
		base := t.TempDir()
		dir := filepath.Join(base, "tree")
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		_ = writeBlobs(dir, blobs, bufio.NewReader(bytes.NewReader(objects)))
		if up, err := os.ReadDir(base); err != nil || len(up) != 1 {
			t.Fatalf("written outside: %v %v", up, err)
		}
		c := &corpus{Files: map[string]string{}}
		if err := c.addTree(dir, ""); err != nil {
			t.Fatalf("something else than plain files: %v", err)
		}
		for rel, p := range c.Files {
			if !slices.ContainsFunc(blobs, func(b blob) bool { return b.path == rel }) {
				t.Fatalf("%q was not listed", rel)
			}
			if b, err := os.ReadFile(p); err != nil || !bytes.Contains(objects, b) {
				t.Fatalf("%q: %v", rel, err)
			}
		}
	})
}

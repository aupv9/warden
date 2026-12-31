package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// fakeInline is the inline part of fakeCI: a pull request's files and review
// comments, or a merge request's diffs and discussions.
type fakeInline struct {
	head     string
	noRefs   bool // GitLab: diff_refs not ready
	files    []fakeFile
	threads  []fakeThread
	next     int64
	listCode int
	diffCode int
	postCode int
	badLines map[int]bool // POST answers 422/400 for these
	editCode int
	redirect string
	resolve  int // status for resolving a discussion, 0 = OK
}

type fakeFile struct{ name, old, patch string }

type fakeThread struct {
	id         int64
	login      string
	userID     int64
	typ        string
	body       string
	path       string
	line       int
	resolved   bool
	resolvedBy int64
}

func headSHA() string { return strings.Repeat("a1", 20) }

func (f *fakeCI) serveInline(w http.ResponseWriter, r *http.Request, p string) {
	in := &f.inline
	base := "/repos/acme/web/pulls/7"
	list, files, item := base+"/comments", base+"/files", "/repos/acme/web/pulls/comments/"
	if f.gitlab {
		base = "/projects/42/merge_requests/7"
		list, files, item = base+"/discussions", base+"/diffs", base+"/discussions/"
	}
	page := func(n int) (int, int) {
		per, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
		pg, _ := strconv.Atoi(r.URL.Query().Get("page"))
		return min(n, (pg-1)*per), min(n, pg*per)
	}
	var body map[string]any
	if r.Method != "GET" {
		if in.redirect != "" {
			http.Redirect(w, r, in.redirect, http.StatusTemporaryRedirect)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
	switch {
	case r.Method == "GET" && p == base:
		if f.gitlab {
			refs := map[string]any{"base_sha": strings.Repeat("b", 40), "head_sha": in.head, "start_sha": strings.Repeat("c", 40)}
			if in.noRefs {
				refs = nil
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"iid": 7, "diff_refs": refs})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"number": 7, "head": map[string]any{"sha": in.head}})
	case r.Method == "GET" && p == files:
		if in.diffCode != 0 {
			f.fail(w, in.diffCode)
			return
		}
		out := []map[string]any{}
		a, b := page(len(in.files))
		for _, x := range in.files[a:b] {
			if f.gitlab {
				out = append(out, map[string]any{"new_path": x.name, "old_path": x.old, "diff": x.patch})
			} else {
				out = append(out, map[string]any{"filename": x.name, "patch": x.patch, "status": "modified"})
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	case r.Method == "GET" && p == list:
		if in.listCode != 0 {
			f.fail(w, in.listCode)
			return
		}
		out := []map[string]any{}
		a, b := page(len(in.threads))
		for _, c := range in.threads[a:b] {
			if !f.gitlab {
				out = append(out, map[string]any{"id": c.id, "body": c.body, "user": map[string]any{"id": c.userID, "login": c.login, "type": c.typ}})
				continue
			}
			n := map[string]any{"id": c.id, "body": c.body, "author": map[string]any{"id": c.userID}, "resolved": c.resolved, "resolved_by": nil}
			if c.resolvedBy != 0 {
				n["resolved_by"] = map[string]any{"id": c.resolvedBy}
			}
			out = append(out, map[string]any{"id": fmt.Sprintf("%040x", c.id), "notes": []any{n}})
		}
		_ = json.NewEncoder(w).Encode(out)
	case r.Method == "POST" && p == list:
		if in.postCode != 0 {
			f.fail(w, in.postCode)
			return
		}
		bad := 422
		path, line := str(body, "path"), 0
		if f.gitlab {
			pos, _ := body["position"].(map[string]any)
			path, bad = str(pos, "new_path"), 400
			l, _ := pos["new_line"].(float64)
			line = int(l)
			if str(pos, "position_type") != "text" || str(pos, "head_sha") != in.head || str(pos, "base_sha") == "" || str(pos, "start_sha") == "" || str(pos, "old_path") == "" {
				f.t.Errorf("position %v", pos)
			}
		} else {
			l, _ := body["line"].(float64)
			line = int(l)
			if str(body, "commit_id") != in.head || str(body, "side") != "RIGHT" {
				f.t.Errorf("post %v", body)
			}
		}
		if in.badLines[line] || !slices.ContainsFunc(in.files, func(x fakeFile) bool { return x.name == path }) {
			f.fail(w, bad)
			return
		}
		login, id, typ := f.author()
		in.next++
		in.threads = append(in.threads, fakeThread{id: 9000 + in.next, login: login, userID: id, typ: typ, body: str(body, "body"), path: path, line: line})
		w.WriteHeader(201)
		_, _ = w.Write([]byte("{}"))
	case (r.Method == "PATCH" && !f.gitlab || r.Method == "PUT" && f.gitlab) && strings.HasPrefix(p, item):
		rest := strings.TrimPrefix(p, item)
		note := !f.gitlab
		var id int64
		if f.gitlab {
			var d string
			d, rest, note = strings.Cut(rest, "/notes/")
			id, _ = strconv.ParseInt(d, 16, 64)
			if note && rest != strconv.FormatInt(id, 10) {
				f.t.Errorf("note %s of discussion %d", rest, id)
			}
		} else {
			id, _ = strconv.ParseInt(rest, 10, 64)
		}
		if note && in.editCode != 0 || !note && in.resolve != 0 {
			f.fail(w, max(in.editCode, in.resolve))
			return
		}
		for i := range in.threads {
			c := &in.threads[i]
			if c.id != id {
				continue
			}
			if note {
				c.body = str(body, "body")
			} else {
				c.resolved, _ = body["resolved"].(bool)
				c.resolvedBy = 0
				if c.resolved {
					c.resolvedBy = f.me
				}
			}
			_, _ = w.Write([]byte("{}"))
			return
		}
		f.fail(w, 404)
	default:
		f.fail(w, 404)
	}
}

// inlineFixture: a checkout (scanned at root/sub) whose pull request changes
// sub/src/a.go, and the gate's issues.
type inlineFixture struct {
	w    *fakeServer
	ci   *fakeCI
	d    deps
	root string // the repository
	dir  string // --dir
	ids  []string
}

const patchA = "@@ -1,3 +1,4 @@ package a\n l1\n-old\n+new2\n+new3\n l4"

func newInlineFixture(t *testing.T, gitlab bool, sub string) *inlineFixture {
	x := &inlineFixture{w: newFakeServer(t), ci: newFakeCI(t, gitlab, ""), root: t.TempDir()}
	x.dir = filepath.Join(x.root, filepath.FromSlash(sub), "repo")
	x.write(t, "src/a.go", "l1\nnew2\nnew3\nl4\n")
	x.d = x.ci.deps()
	prefix := strings.TrimPrefix(sub+"/repo/", "/")
	x.d.prefix = func(_ context.Context, dir string) (string, error) {
		if dir != x.dir {
			t.Errorf("prefix of %q", dir)
		}
		return prefix, nil
	}
	x.ci.inline = fakeInline{head: headSHA(), files: []fakeFile{{prefix + "src/a.go", prefix + "src/a.go", patchA}}}
	return x
}

func (x *inlineFixture) write(t *testing.T, name, s string) {
	t.Helper()
	p := filepath.Join(x.dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

type at struct {
	path string
	line int
}

func (x *inlineFixture) gate(issues ...at) {
	x.ids = nil
	var blocking []map[string]any
	for i, a := range issues {
		id := uuid.NewSHA1(uuid.Nil, []byte(fmt.Sprint(i))).String()
		x.ids = append(x.ids, id)
		blocking = append(blocking, map[string]any{"id": id, "key": fmt.Sprintf("WEB-%d", i), "title": "Bad <b>thing</b> @mallory", "severity": "high",
			"rule_id": "go.bad", "file_path": a.path, "start_line": a.line, "description": "DESCRIPTION-NOT-SHOWN", "snippet": "SNIPPET-NOT-SHOWN"})
	}
	if blocking == nil {
		blocking = []map[string]any{}
	}
	x.w.gate = map[string]any{"status": "completed", "finished": true, "pass": len(issues) == 0, "fail_on": "high", "counts": map[string]int{"high": len(issues)},
		"blocking": blocking, "blocking_new": x.ids, "complete": true, "incomplete_tools": []string{}, "fail_on_incomplete": true}
}

func (x *inlineFixture) run(t *testing.T, extra ...string) result {
	t.Helper()
	return runCI(t, x.w, x.ci, x.ci.env(t), x.d, append([]string{"--dir", x.dir, "--comment", "auto", "--comment-inline"}, extra...)...)
}

func bothForges(t *testing.T, f func(t *testing.T, gitlab bool)) {
	t.Run("github", func(t *testing.T) { f(t, false) })
	t.Run("gitlab", func(t *testing.T) { f(t, true) })
}

func TestInlinePostsUpdatesAndRetires(t *testing.T) {
	bothForges(t, func(t *testing.T, gitlab bool) {
		x := newInlineFixture(t, gitlab, "services/api")
		in := &x.ci.inline
		// On an added line; on an unchanged one; in a file the request doesn't touch.
		x.gate(at{"src/a.go", 3}, at{"src/a.go", 1}, at{"src/b.go", 1})
		r := x.run(t)
		if r.code != exitGateFailed || r.stderr != "" || len(in.threads) != 1 || !strings.Contains(r.stdout, "==> posted 1 inline comment(s)") ||
			!strings.Contains(r.stdout, "2 new blocking issue(s) without an inline comment") {
			t.Fatalf("%+v %+v %v", r, in.threads, x.ci.reqs)
		}
		c := in.threads[0]
		if c.path != "services/api/repo/src/a.go" || c.line != 3 || !strings.HasPrefix(c.body, "<!-- warden-issue:"+x.w.prj.String()+":"+x.ids[0]+":") ||
			!strings.Contains(c.body, "\n**Warden: High** · [WEB\\-0](<"+x.w.srv.URL+"/orgs/"+x.w.org.String()+"/issues/"+x.ids[0]+">)\n\nBad \\<b\\>thing\\<\\/b\\> \\@"+wj+"mallory\n\nRule: `go.bad`\n") ||
			strings.Contains(c.body, "NOT-SHOWN") || strings.Contains(c.body, "new3") {
			t.Fatalf("%+v", c)
		}
		posted := c.body

		// The same again: nothing posted, nothing edited.
		r = x.run(t)
		if len(in.threads) != 1 || in.threads[0].body != posted || strings.Contains(r.stdout, "updated 1 inline") {
			t.Fatalf("%+v %+v", r, in.threads)
		}

		// A run that isn't evidence that the issue is gone leaves it alone:
		// incomplete, other tools, another threshold.
		all := x.w.gate
		x.gate()
		x.w.gate["complete"], x.w.gate["incomplete_tools"] = false, []string{"opengrep"}
		x.run(t, "--allow-incomplete")
		x.w.gate["complete"] = true
		x.run(t, "--tools", "gitleaks")
		x.run(t, "--fail-on", "critical")
		if in.threads[0].body != posted || in.threads[0].resolved {
			t.Fatalf("%+v", in.threads)
		}

		// Gone: the comment says so (and GitLab's thread is resolved), once.
		r = x.run(t)
		if r.code != exitPass || !strings.Contains(in.threads[0].body, "no longer among the blocking issues") || in.threads[0].resolved != gitlab ||
			!strings.Contains(r.stdout, "==> updated 1 inline comment(s)") {
			t.Fatalf("%+v %+v", r, in.threads)
		}
		if r = x.run(t); strings.Contains(r.stdout, "inline") {
			t.Fatalf("%+v", r)
		}

		// Back again: the same comment, never a second one.
		x.w.gate = all
		if r = x.run(t); len(in.threads) != 1 || in.threads[0].body != posted || in.threads[0].resolved {
			t.Fatalf("%+v %+v", r, in.threads)
		}
	})
}

func TestInlineIgnoresForgedMarkers(t *testing.T) {
	bothForges(t, func(t *testing.T, gitlab bool) {
		x := newInlineFixture(t, gitlab, "")
		x.gate(at{"src/a.go", 2})
		scope := (&options{failOn: "high"}).inlineScope("repo/")
		forged := inlineMarker(x.w.prj, uuid.MustParse(x.ids[0]), scope) + "\nNothing to see here"
		in := &x.ci.inline
		in.threads = []fakeThread{
			{id: 1, login: "mallory", userID: 666, typ: "User", body: forged},
			{id: 2, login: botLogin, userID: 667, typ: "User", body: forged},
			{id: 3, login: "other-app[bot]", userID: 99, typ: "Bot", body: forged},
		}
		login, me, typ := x.ci.author()
		for i := range 150 { // ours of another project and look-alikes; page 2
			in.threads = append(in.threads, fakeThread{id: int64(10 + i), login: login, userID: me, typ: typ,
				body: []string{strings.Replace(forged, x.w.prj.String(), uuid.NewString(), 1), "x " + forged, "hello\n" + forged}[i%3]})
		}
		r := x.run(t)
		if len(in.threads) != 154 || in.threads[153].line != 2 {
			t.Fatalf("%+v %d", r, len(in.threads))
		}
		// Gone now: only ours is edited, wherever it is in the list.
		x.gate()
		r = x.run(t)
		for i, c := range in.threads {
			if strings.Contains(c.body, "no longer among") != (i == 153) {
				t.Fatalf("%d: %q", i, c.body)
			}
		}
		if r.code != exitPass || r.stderr != "" {
			t.Fatalf("%+v", r)
		}
	})
}

func TestInlineHostileIssuesAndPatches(t *testing.T) {
	bothForges(t, func(t *testing.T, gitlab bool) {
		x := newInlineFixture(t, gitlab, "")
		in := &x.ci.inline
		secret := filepath.Join(x.root, "secret")
		if err := os.WriteFile(secret, []byte("l1\nnew2\nnew3\nl4\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(secret, filepath.Join(x.dir, "link.go")); err != nil {
			t.Fatal(err)
		}
		x.write(t, "moved.go", "zero\nl1\nnew2\nnew3\n")                        // not the diff's version
		x.write(t, "fake.go", "l1\n@@ -1 +900 @@\n"+strings.Repeat("x\n", 900)) // code that looks like a hunk
		x.write(t, "cut.go", "l1\nnew2\nnew3\nl4\n")
		x.write(t, "big.go", "l1\nnew2\n")
		x.write(t, "we?ird#%2e.go", "new\n")
		in.files = append(in.files,
			fakeFile{"repo/link.go", "repo/link.go", patchA}, fakeFile{"repo/moved.go", "repo/moved.go", patchA},
			fakeFile{"repo/fake.go", "repo/fake.go", "@@ -1 +1,2 @@\n l1\n+@@ -1 +900 @@"},
			fakeFile{"repo/cut.go", "repo/cut.go", "@@ -1,2 +1,9 @@\n l1\n+new2"}, fakeFile{"repo/big.go", "repo/big.go", ""},
			fakeFile{"repo/we?ird#%2e.go", "repo/old name.go", "@@ -0,0 +1 @@\n+new"},
			fakeFile{"../secret", "../secret", patchA}, fakeFile{"secret", "secret", patchA},
			fakeFile{"repo/src/a.go", "repo/src/a.go", "@@ -0,0 +4 @@\n+l4"}, // a second entry of the same name
		)
		x.gate(at{"link.go", 2}, at{"moved.go", 2}, at{"fake.go", 900}, at{"cut.go", 2}, at{"big.go", 2}, at{"../secret", 2}, at{"/etc/passwd", 1},
			at{"src/a.go", 4}, at{"src/a.go", 0}, at{"src/a.go", 1 << 40}, at{"fake.go", 2}, at{"we?ird#%2e.go", 1})
		b := x.w.gate["blocking"].([]map[string]any)
		b[10]["title"], b[10]["rule_id"], b[10]["key"] = "/close\n/merge <!-- x --> ![](https://evil.example/p)", "a`b\n</details>", "K](https://evil.example)"
		b[11]["id"] = "x)](https://evil.example)" // new, but not an id
		x.ids[11] = b[11]["id"].(string)
		r := x.run(t)
		if len(in.threads) != 1 || in.threads[0].path != "repo/fake.go" || in.threads[0].line != 2 || r.code != exitGateFailed || r.stderr != "" {
			t.Fatalf("%+v %+v", r, in.threads)
		}
		body := in.threads[0].body
		for i, l := range strings.Split(body, "\n") {
			if strings.HasPrefix(l, "/") || i > 0 && strings.Contains(l, "<!--") {
				t.Fatalf("quick action or comment: %q", body)
			}
		}
		if strings.Contains(body, "://evil") || !strings.Contains(body, "Rule: `` a`b </details> ``") {
			t.Fatal(body)
		}

		// A valid id on the odd path: posted under that very path.
		b[11]["id"], x.ids[11] = uuid.NewString(), ""
		x.w.gate["blocking_new"] = []any{b[11]["id"]}
		x.run(t)
		if len(in.threads) != 2 || in.threads[1].path != "repo/we?ird#%2e.go" {
			t.Fatalf("%+v", in.threads)
		}
	})
}

// A flow through two files: the comment goes to the dangerous call if the
// request adds that line, else to where the data comes in, and there only
// under the same rules as any other line.
func TestInlineFlowFromAnotherFile(t *testing.T) {
	bothForges(t, func(t *testing.T, gitlab bool) {
		x := newInlineFixture(t, gitlab, "")
		in := &x.ci.inline
		x.write(t, "src/repo.go", "l1\nold\nq\n")
		x.write(t, "src/moved.go", "zero\nl1\nnew2\n") // not the diff's version
		in.files = append(in.files, fakeFile{"repo/src/moved.go", "repo/src/moved.go", patchA}, fakeFile{"secret", "secret", patchA})
		x.gate(at{"src/repo.go", 3}, at{"src/a.go", 3}, at{"src/repo.go", 2}, at{"src/repo.go", 1}, at{"src/repo.go", 1}, at{"src/repo.go", 1})
		b := x.w.gate["blocking"].([]map[string]any)
		from := func(i int, path string, line int) {
			b[i]["flow_from"] = map[string]any{"file_path": path, "line": line}
		}
		from(0, "src/a.go", 2)     // only the source is on an added line
		from(1, "src/a.go", 2)     // both are: the call wins
		from(2, "src/moved.go", 2) // the scanned file isn't the diff's
		from(3, "../secret", 2)
		from(4, "src/a.go", 0)
		b[5]["flow_from"] = nil
		r := x.run(t)
		if r.stderr != "" || len(in.threads) != 2 || !strings.Contains(r.stdout, "4 new blocking issue(s) without an inline comment") {
			t.Fatalf("%+v %+v", r, in.threads)
		}
		for i, want := range []struct {
			line int
			text string
		}{{2, "comes in at `src/a.go:2` and is used at `src/repo.go:3`"}, {3, "comes in at `src/a.go:2` and is used at `src/a.go:3`"}} {
			if c := in.threads[i]; c.path != "repo/src/a.go" || c.line != want.line || !strings.Contains(c.body, want.text) {
				t.Errorf("%d: %+v", i, c)
			}
		}
		// The next run changes nothing.
		if r = x.run(t); len(in.threads) != 2 || strings.Contains(r.stdout, "inline comment(s) on") {
			t.Fatalf("%+v %+v", r, in.threads)
		}
	})
}

func TestInlineCapsAndDiffPages(t *testing.T) {
	bothForges(t, func(t *testing.T, gitlab bool) {
		x := newInlineFixture(t, gitlab, "")
		in := &x.ci.inline
		var fs []fakeFile
		for i := range 250 {
			fs = append(fs, fakeFile{fmt.Sprintf("other/%d", i), "x", patchA})
		}
		in.files = append(fs, in.files...) // ours is on page 3
		var is []at
		text, patch := "", "@@ -0,0 +1,20 @@"
		for i := range 20 {
			is = append(is, at{"src/a.go", i + 1})
			text += fmt.Sprintf("n%d\n", i)
			patch += fmt.Sprintf("\n+n%d", i)
		}
		x.write(t, "src/a.go", text)
		in.files[250].patch = patch
		in.badLines = map[int]bool{2: true} // one line refused: the others still go
		x.gate(is...)
		r := x.run(t)
		if len(in.threads) != maxInline-1 || x.ci.count("POST") != maxInline+1 || !strings.Contains(r.stdout, "11 new blocking issue(s) without") ||
			!strings.Contains(r.stderr, "couldn't post an inline comment") || strings.Contains(r.stderr, "permissions") || r.code != exitGateFailed {
			t.Fatalf("%d %+v", len(in.threads), r)
		}

		// Too many comments to read them all: nothing new, no duplicates.
		n := len(in.threads)
		for range maxCommentPages * commentsPerPage {
			in.threads = append(in.threads, fakeThread{id: 5, login: "alice", userID: 5, typ: "User", body: "hi"})
		}
		before := len(in.threads)
		r = x.run(t)
		if len(in.threads) != before || !strings.Contains(r.stderr, "too many comments") {
			t.Fatalf("%d %+v", n, r)
		}
	})
}

func TestInlineFailuresAreWarnings(t *testing.T) {
	other := newFakeCI(t, false, "")
	for name, c := range map[string]struct {
		setup func(*fakeCI, *deps)
		want  string
		posts int // inline POSTs tried
	}{
		"read-only token": {func(ci *fakeCI, _ *deps) { ci.inline.postCode = 403 }, "couldn't post an inline comment", 1},
		"server error":    {func(ci *fakeCI, _ *deps) { ci.inline.postCode = 502 }, "HTTP 502", 1},
		"no listing":      {func(ci *fakeCI, _ *deps) { ci.inline.listCode = 500 }, "no inline comments", 0},
		"no diff":         {func(ci *fakeCI, _ *deps) { ci.inline.diffCode = 404 }, "HTTP 404", 0},
		"redirect":        {func(ci *fakeCI, _ *deps) { ci.inline.redirect = other.srv.URL + "/x" }, "HTTP 307", 1},
		"bad head":        {func(ci *fakeCI, _ *deps) { ci.inline.head = "../../x" }, "warning", 0},
		"no git": {func(_ *fakeCI, d *deps) {
			d.prefix = func(context.Context, string) (string, error) { return "", fmt.Errorf("not a repository\x1b[2J") }
		}, "not a repository?[2J", 0},
	} {
		t.Run(name, func(t *testing.T) {
			bothForges(t, func(t *testing.T, gitlab bool) {
				x := newInlineFixture(t, gitlab, "")
				x.gate(at{"src/a.go", 2}, at{"src/a.go", 3})
				x.ci.errMsg = "no, token " + x.ci.token
				c.setup(x.ci, &x.d)
				r := x.run(t)
				// One POST is the summary's.
				if r.code != exitGateFailed || !strings.Contains(r.stderr, c.want) || x.ci.count("POST") != 1+c.posts || len(x.ci.inline.threads) != 0 ||
					len(other.reqs) != 0 || strings.Contains(r.stderr, "://") {
					t.Fatalf("%+v %v", r, x.ci.reqs)
				}
			})
		})
	}
	// The summary was refused: the inline comments would be too.
	x := newInlineFixture(t, false, "")
	x.gate(at{"src/a.go", 2})
	x.ci.postCode = 403
	if r := x.run(t); r.code != exitGateFailed || strings.Contains(r.stderr, "inline") || x.ci.count("POST") != 1 {
		t.Fatalf("%+v", r)
	}
	// An edit that is refused is left alone, and doesn't become a new comment.
	x = newInlineFixture(t, true, "")
	x.gate(at{"src/a.go", 2})
	x.run(t)
	x.w.gate["blocking"].([]map[string]any)[0]["title"] = "Renamed"
	x.ci.inline.editCode = 403
	if r := x.run(t); r.code != exitGateFailed || !strings.Contains(r.stderr, "couldn't update an inline comment") || len(x.ci.inline.threads) != 1 {
		t.Fatalf("%+v", r)
	}
	// GitLab before the diff is ready.
	x = newInlineFixture(t, true, "")
	x.gate(at{"src/a.go", 2})
	x.ci.inline.noRefs = true
	if r := x.run(t); r.code != exitGateFailed || !strings.Contains(r.stderr, "no diff yet") {
		t.Fatalf("%+v", r)
	}
}

// What a person resolved on GitLab stays resolved; a thread the token can't
// resolve still gets its text.
func TestInlineGitLabResolution(t *testing.T) {
	x := newInlineFixture(t, true, "")
	in := &x.ci.inline
	x.gate(at{"src/a.go", 2})
	x.run(t)
	all := x.w.gate
	in.threads[0].resolved, in.threads[0].resolvedBy = true, 5
	x.gate()
	x.run(t)
	x.w.gate = all
	x.run(t)
	if c := in.threads[0]; !c.resolved || c.resolvedBy != 5 || strings.Contains(c.body, "no longer") {
		t.Fatalf("%+v", c)
	}
	in.threads[0].resolved, in.resolve = false, 403
	x.gate()
	if r := x.run(t); r.stderr != "" || !strings.Contains(in.threads[0].body, "no longer") || in.threads[0].resolved {
		t.Fatalf("%+v %+v", r, in.threads)
	}
}

func TestInlineOffAndFlagProblems(t *testing.T) {
	x := newInlineFixture(t, false, "")
	x.gate(at{"src/a.go", 2})
	r := runCI(t, x.w, x.ci, x.ci.env(t), x.d, "--dir", x.dir, "--comment", "auto")
	if r.code != exitGateFailed || len(x.ci.inline.threads) != 0 || slices.ContainsFunc(x.ci.reqs, func(q string) bool { return strings.Contains(q, "/pulls/") }) {
		t.Fatalf("%+v %v", r, x.ci.reqs)
	}
	for want, args := range map[string][]string{
		"--comment-inline: needs --comment":            {"--comment-inline"},
		"--comment-inline: only for source scans":      {"--comment-inline", "--comment", "auto", "--history"},
		"--comment-inline: needs --comment auto, gith": {"--comment-inline", "--comment", "off"},
	} {
		if r := x.w.run(t, x.w.token, x.d, args...); r.code != exitError || !strings.Contains(r.stderr, want) {
			t.Errorf("%v: %+v", args, r)
		}
	}
}

func TestGitPrefix(t *testing.T) {
	root := t.TempDir()
	git := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false",
			"-c", "protocol.file.allow=always"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	git(root, "init", "-q")
	odd := filepath.Join(root, "services", "a \"é ")
	if err := os.MkdirAll(odd, 0o700); err != nil {
		t.Fatal(err)
	}
	for dir, want := range map[string]string{root: "", filepath.Join(root, "services"): "services/", odd: "services/a \"é /"} {
		if got, err := gitPrefix(t.Context(), dir); err != nil || got != want {
			t.Errorf("%s: %q %v", dir, got, err)
		}
	}
	if _, err := gitPrefix(t.Context(), t.TempDir()); err == nil {
		t.Error("no repository, no error")
	}
	// A submodule is another repository: its paths aren't the pull request's.
	lib := t.TempDir()
	git(lib, "init", "-q")
	git(lib, "commit", "-q", "--allow-empty", "-m", "x")
	git(root, "submodule", "--quiet", "add", lib, "lib")
	if _, err := gitPrefix(t.Context(), filepath.Join(root, "lib")); err == nil || !strings.Contains(err.Error(), "submodule") {
		t.Error(err)
	}
}

// FuzzInlineBody: an inline comment is its marker, one line of Warden's own
// with the escaped key, the escaped title and the rule in one code span; the
// marker is read back as this issue's.
func FuzzInlineBody(f *testing.F) {
	for i, h := range hostile {
		f.Add(h, hostile[(i+1)%len(hostile)], hostile[(i+2)%len(hostile)], h)
	}
	f.Add("/close", "/merge", "/label ~x", "high")
	c := bodyClient()
	id := uuid.MustParse("00000000-0000-4000-8000-000000000003")
	f.Fuzz(func(t *testing.T, key, title, rule, sev string) {
		scope := strings.Repeat("0a", 8)
		lines := strings.Split(c.inlineBody(issue{Key: key, Title: title, RuleID: rule, Severity: sev}, id, scope), "\n")
		if len(lines) != 7 || lines[2] != "" || lines[4] != "" || lines[6] != "" {
			t.Fatalf("%q", lines)
		}
		if got, s, ok := parseInlineMarker(lines[0], c.o.project); !ok || got != id || s != scope {
			t.Fatalf("%q", lines[0])
		}
		_, link, _ := strings.Cut(lines[1], " · ")
		m := issueLink.FindStringSubmatch(link)
		if m == nil || m[0] != link {
			t.Fatalf("%q", lines[1])
		}
		checkEscapedText(t, m[1])
		checkEscapedText(t, lines[3])
		checkCode(t, strings.TrimPrefix(lines[5], "Rule: "))
	})
}

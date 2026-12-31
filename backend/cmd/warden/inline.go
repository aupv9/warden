package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

// --comment-inline: one review comment per new blocking issue, on the line
// the pull or merge request adds. The rules of the summary (comment.go) hold
// here too: the target comes from the CI's environment, the token goes only to
// the CI's API, comments are found again by a marker and only among the
// token's own, no code, description or secret is ever sent, and any problem is
// a warning.
//
// A comment is posted only where Warden, the forge and the checkout agree: the
// issue's line must be one the diff adds, and the scanned file's text at that
// line must be the diff's. The diff is against the head commit, while CI may
// have checked out a merge with the target branch (GitHub Actions' default)
// or the branch may have moved since, so the number alone can name another
// line. When the data comes in in another file (flow_from) and only that line
// is among the added ones, the comment goes there: it is the changed code that
// made the issue. Issues without such a line stay in the summary.

const (
	// maxInline new comments per run.
	maxInline = 10
	// maxInlineEdits caps the calls that update earlier comments per run.
	maxInlineEdits = 50
	// inlineTimeout: reading the diff and posting gets its own budget.
	inlineTimeout = 2 * time.Minute
	// maxDiffPages of 100 files (GitHub lists 3,000 files at most).
	maxDiffPages = 30
	// maxDiffResponse caps one page of the diff.
	maxDiffResponse = 32 << 20
	// maxSourceFile caps the scanned file read to compare a line.
	maxSourceFile = 16 << 20
	// maxGateBlocking is how many blocking issues the server lists at most.
	maxGateBlocking = 100
)

func (o *options) inlineProblems() []string {
	if !o.commentInline {
		return nil
	}
	var p []string
	if o.comment == "" || o.comment == commentOff {
		p = append(p, "--comment-inline: needs --comment auto, github or gitlab")
	}
	if o.history || o.image != "" || o.imageTar != "" {
		p = append(p, "--comment-inline: only for source scans")
	}
	return p
}

// gitPrefix is dir's path inside its repository, "" or ending in "/". Warden's
// file paths are relative to dir, the forge's to the repository.
func gitPrefix(ctx context.Context, dir string) (string, error) {
	super, err := gitOutput(ctx, dir, "rev-parse", "--show-superproject-working-tree")
	if err != nil {
		return "", err
	}
	if super != "" {
		return "", errors.New("the scanned directory is in a submodule, another repository than the pull request's")
	}
	// Not gitOutput: it trims spaces, which a directory name may end with.
	out, err := exec.CommandContext(ctx, "git", "-C", dir, "rev-parse", "--show-prefix").Output()
	if err != nil {
		return "", errors.New("git rev-parse --show-prefix failed")
	}
	return strings.TrimSuffix(string(out), "\n"), nil
}

// inlineMarker starts an inline comment. scope tells apart runs that look for
// different issues (other tools, gate or directory): only a run of the same
// scope can say that an issue is gone.
func inlineMarker(project, issue uuid.UUID, scope string) string {
	return "<!-- warden-issue:" + project.String() + ":" + issue.String() + ":" + scope + " -->"
}

var inlineMarkerRe = regexp.MustCompile(`^<!-- warden-issue:([0-9a-f-]{36}):([0-9a-f-]{36}):([0-9a-f]{16}) -->$`)

// parseInlineMarker reads the marker off a comment's first line; ok only for
// this project's.
func parseInlineMarker(body string, project uuid.UUID) (issue uuid.UUID, scope string, ok bool) {
	first, _, _ := strings.Cut(body, "\n")
	m := inlineMarkerRe.FindStringSubmatch(strings.TrimSuffix(first, "\r"))
	if m == nil || m[1] != project.String() {
		return uuid.Nil, "", false
	}
	issue, err := uuid.Parse(m[2])
	return issue, m[3], err == nil
}

func (o *options) inlineScope(prefix string) string {
	tools := slices.Clone(o.tools)
	slices.Sort(tools)
	h := sha256.Sum256([]byte(strings.Join([]string{strings.Join(tools, ","), o.failOn, strconv.FormatBool(o.failOnKEV), prefix}, "\x00")))
	return hex.EncodeToString(h[:8])
}

func (c client) issueLink(id uuid.UUID) string {
	return webLink(c.o.server.String(), "/orgs/"+c.o.org.String()+"/issues/"+id.String())
}

// inlineBody renders an issue on its line. Title, key and rule are hostile and
// escaped as in the summary.
func (c client) inlineBody(i issue, id uuid.UUID, scope string) string {
	sev, ok := severityLabels[i.Severity]
	if !ok {
		sev = "Unknown"
	}
	kev := ""
	if i.KEV {
		kev = " · known exploited (CISA KEV)"
	}
	key := mdText(i.Key, maxKey)
	if key == "" {
		key = "Issue"
	}
	// The same text wherever the comment stands (on the source or on the sink):
	// updateInline compares it and doesn't know where that is.
	flow := ""
	if from := i.flowFrom(); from != "-" && i.FilePath != nil && *i.FilePath != "" {
		line := 0
		if i.StartLine != nil {
			line = *i.StartLine
		}
		flow = "\n\nThe data comes in at " + from + " and is used at " + mdPlace(*i.FilePath, line)
	}
	return fmt.Sprintf("%s\n**Warden: %s**%s · [%s](<%s>)\n\n%s%s\n\nRule: %s\n", inlineMarker(c.o.project, id, scope),
		sev, kev, key, c.issueLink(id), mdText(i.Title, maxTitle), flow, mdCode(i.RuleID, maxRule))
}

// inlineGoneBody replaces the comment of an issue that no longer blocks. Only
// the marker's ids are known by then.
func (c client) inlineGoneBody(id uuid.UUID, scope string) string {
	return fmt.Sprintf("%s\n**Warden:** [this issue](<%s>) is no longer among the blocking issues of the latest scan.\n",
		inlineMarker(c.o.project, id, scope), c.issueLink(id))
}

// inlineComment is one of our own earlier inline comments.
type inlineComment struct {
	issue uuid.UUID
	scope string
	body  string
	id    int64
	// GitLab: the discussion, whether it is resolved, and whether by us.
	discussion             string
	resolved, resolvedByMe bool
}

func sameBody(a, b string) bool {
	norm := func(s string) string { return strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n")) }
	return norm(a) == norm(b)
}

// forge is a pull or merge request, as far as inline comments use it.
type forge interface {
	// own lists our inline comments; whole is false if there were too many.
	own(ctx context.Context) (list []inlineComment, whole bool, err error)
	// diff returns, for those of paths the request changes, the lines it adds.
	diff(ctx context.Context, paths map[string]bool) (map[string]map[int]string, error)
	post(ctx context.Context, path string, line int, body string) error
	// edit rewrites a comment; gone also resolves its thread where the API can.
	edit(ctx context.Context, cm inlineComment, body string, gone bool) error
}

// placed is an issue and where it goes.
type placed struct {
	id    uuid.UUID
	issue issue
	at    []place // in the repository, best first: the issue's line, then where its data comes in
}

// commentLines posts and updates the inline comments of one gate.
func (c client) commentLines(ctx context.Context, t ciTarget, g gate) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), inlineTimeout)
	defer cancel()
	warn := func(what string, err error) {
		fmt.Fprintf(c.o.stderr, "warden: warning: %s on %s: %s\n", what, t.where(), commentProblem(t, err))
	}
	dir, err := filepath.Abs(c.o.dir)
	if err != nil {
		warn("no inline comments", err)
		return
	}
	prefix, err := c.d.prefix(ctx, dir)
	if err != nil {
		warn("no inline comments", err)
		return
	}
	var f forge = &githubForge{c: c, t: t}
	if t.platform == commentGitLab {
		f = &gitlabForge{c: c, t: t}
	}
	own, whole, err := f.own(ctx)
	if err != nil {
		warn("no inline comments", err)
		return
	}
	scope := c.o.inlineScope(prefix)
	updated, err := c.updateInline(ctx, f, g, own, scope)
	if err != nil {
		warn("couldn't update an inline comment", err)
	}
	if updated > 0 {
		c.printf("==> updated %d inline comment(s) on %s\n", updated, t.where())
	}
	if !whole {
		warn("no new inline comments", errors.New("too many comments to tell which were posted before"))
		return
	}
	todo, elsewhere := newInline(g, own, prefix)
	if len(todo) == 0 {
		return
	}
	posted, unplaced, err := c.postInline(ctx, f, dir, prefix, todo, scope)
	if err != nil {
		warn("couldn't post an inline comment", err)
	}
	if posted > 0 {
		c.printf("==> posted %d inline comment(s) on %s\n", posted, t.where())
	}
	if n := elsewhere + unplaced; n > 0 {
		c.printf("==> %d new blocking issue(s) without an inline comment (not on a changed line, or over %d): see the summary\n", n, maxInline)
	}
}

// updateInline brings our earlier comments up to date: an issue that still
// blocks shows its current title and severity, one that no longer does says
// so. Absence means something only if the scan finished, looked for the same
// things and the server listed every blocking issue.
func (c client) updateInline(ctx context.Context, f forge, g gate, own []inlineComment, scope string) (int, error) {
	blocking := map[uuid.UUID]issue{}
	for _, i := range g.Blocking {
		if id, err := uuid.Parse(i.ID); err == nil {
			blocking[id] = i
		}
	}
	allListed := g.Finished && !g.incomplete() && len(g.Blocking) < maxGateBlocking && len(blocking) == len(g.Blocking)
	updated, tried := 0, 0
	var firstErr error
	for _, cm := range own {
		var body string
		i, active := blocking[cm.issue]
		gone := false
		switch {
		case active:
			body = c.inlineBody(i, cm.issue, cm.scope)
		case allListed && cm.scope == scope:
			body, gone = c.inlineGoneBody(cm.issue, cm.scope), true
		default:
			continue
		}
		if sameBody(cm.body, body) {
			continue
		}
		if tried++; tried > maxInlineEdits {
			break
		}
		if err := f.edit(ctx, cm, body, gone); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			if !refused(err) {
				break // the API is failing: stop calling it
			}
			continue // gone, locked, or not ours to edit: leave it alone
		}
		updated++
	}
	return updated, firstErr
}

// newInline picks the new blocking issues with a line and no comment of ours
// yet; elsewhere counts those without a line.
func newInline(g gate, own []inlineComment, prefix string) (todo []placed, elsewhere int) {
	done := map[uuid.UUID]bool{}
	for _, cm := range own {
		done[cm.issue] = true
	}
	isNew := map[string]bool{}
	for _, id := range g.BlockingNew {
		isNew[id] = true
	}
	for _, i := range g.Blocking {
		id, err := uuid.Parse(i.ID)
		if err != nil || !isNew[i.ID] || done[id] {
			continue
		}
		done[id] = true
		var at []place
		add := func(path string, line int) {
			if filepath.IsLocal(path) && line > 0 {
				at = append(at, place{prefix + path, line})
			}
		}
		if i.FilePath != nil && i.StartLine != nil {
			add(*i.FilePath, *i.StartLine)
		}
		if i.FlowFrom != nil {
			add(i.FlowFrom.FilePath, i.FlowFrom.Line)
		}
		if len(at) == 0 {
			elsewhere++
			continue
		}
		todo = append(todo, placed{id: id, issue: i, at: at})
	}
	return todo, elsewhere
}

// postInline posts the first maxInline of todo that are on added lines.
// unplaced counts the ones that got no comment.
func (c client) postInline(ctx context.Context, f forge, dir, prefix string, todo []placed, scope string) (posted, unplaced int, err error) {
	paths := map[string]bool{}
	for _, p := range todo {
		for _, a := range p.at {
			paths[a.FilePath] = true
		}
	}
	diff, err := f.diff(ctx, paths)
	if err != nil {
		return 0, len(todo), err
	}
	src, err := os.OpenRoot(dir)
	if err != nil {
		return 0, len(todo), errors.New("can't read the scanned directory")
	}
	defer src.Close()
	files := map[string][]string{}
	// added: the diff adds the line, and the scanned file has the diff's text there.
	added := func(a place) bool {
		text, ok := diff[a.FilePath][a.Line]
		if !ok {
			return false
		}
		lines, read := files[a.FilePath]
		if !read {
			lines = sourceLines(src, strings.TrimPrefix(a.FilePath, prefix))
			files[a.FilePath] = lines
		}
		return a.Line <= len(lines) && strings.TrimSuffix(lines[a.Line-1], "\r") == strings.TrimSuffix(text, "\r")
	}
	tried := 0
	var firstErr error
	for _, p := range todo {
		n := slices.IndexFunc(p.at, added)
		if n < 0 {
			continue
		}
		if tried++; tried > maxInline {
			break
		}
		if err := f.post(ctx, p.at[n].FilePath, p.at[n].Line, c.inlineBody(p.issue, p.id, scope)); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			// 400/422: this line only (e.g. pushed over since). Anything
			// else would fail for the rest too.
			if isStatus(err, http.StatusBadRequest) || isStatus(err, http.StatusUnprocessableEntity) {
				continue
			}
			break
		}
		posted++
	}
	return posted, len(todo) - posted, firstErr
}

// sourceLines reads a scanned file, never outside root (os.Root follows no
// link out of it) and only regular files; nil if it can't.
func sourceLines(root *os.Root, name string) []string {
	name = filepath.FromSlash(name)
	if st, err := root.Lstat(name); err != nil || !st.Mode().IsRegular() || st.Size() > maxSourceFile {
		return nil
	}
	f, err := root.Open(name)
	if err != nil {
		return nil
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxSourceFile))
	if err != nil {
		return nil
	}
	return strings.Split(string(b), "\n")
}

var commitSHA = regexp.MustCompile(`^[0-9a-f]{40}(?:[0-9a-f]{24})?$`)

// githubForge: pull request review comments. There is no REST call to resolve
// a review thread (and the GraphQL one needs contents: write), so an issue
// that is gone only gets a new text.
type githubForge struct {
	c    client
	t    ciTarget
	head string
}

func (f *githubForge) pull() string {
	return "/repos/" + f.t.repo + "/pulls/" + strconv.Itoa(f.t.number)
}

func (f *githubForge) own(ctx context.Context) ([]inlineComment, bool, error) {
	mine, err := f.c.githubMine(ctx, f.t)
	if err != nil {
		return nil, false, err
	}
	var out []inlineComment
	for page := 1; page <= maxCommentPages; page++ {
		var list []struct {
			ID   int64      `json:"id"`
			Body string     `json:"body"`
			User githubUser `json:"user"`
		}
		if err := f.c.ciCallMax(ctx, f.t, "GET", fmt.Sprintf("%s/comments?per_page=%d&page=%d", f.pull(), commentsPerPage, page), nil, &list, maxDiffResponse); err != nil {
			return nil, false, err
		}
		for _, cm := range list {
			if cm.ID <= 0 || !mine(cm.User) {
				continue
			}
			if id, scope, ok := parseInlineMarker(cm.Body, f.c.o.project); ok {
				out = append(out, inlineComment{issue: id, scope: scope, body: cm.Body, id: cm.ID})
			}
		}
		if len(list) < commentsPerPage {
			return out, true, nil
		}
	}
	return out, false, nil
}

func (f *githubForge) diff(ctx context.Context, paths map[string]bool) (map[string]map[int]string, error) {
	var pr struct {
		Head struct {
			SHA string `json:"sha"`
		} `json:"head"`
	}
	if err := f.c.ciCall(ctx, f.t, "GET", f.pull(), nil, &pr); err != nil {
		return nil, err
	}
	if !commitSHA.MatchString(pr.Head.SHA) {
		return nil, errors.New("GET " + f.pull() + ": unexpected response")
	}
	f.head = pr.Head.SHA
	out := map[string]map[int]string{}
	for page := 1; page <= maxDiffPages && len(out) < len(paths); page++ {
		var list []struct {
			Filename string `json:"filename"`
			Patch    string `json:"patch"` // absent for binary and very large files
		}
		if err := f.c.ciCallMax(ctx, f.t, "GET", fmt.Sprintf("%s/files?per_page=%d&page=%d", f.pull(), commentsPerPage, page), nil, &list, maxDiffResponse); err != nil {
			return nil, err
		}
		for _, d := range list {
			addPatch(out, paths, d.Filename, d.Patch)
		}
		if len(list) < commentsPerPage {
			break
		}
	}
	return out, nil
}

// addPatch parses the patch of a file we have an issue in.
func addPatch(out map[string]map[int]string, paths map[string]bool, name, patch string) {
	if _, seen := out[name]; seen || !paths[name] {
		return
	}
	added, _ := addedLines(patch)
	out[name] = added // nil when there is none or it doesn't parse
}

func (f *githubForge) post(ctx context.Context, path string, line int, body string) error {
	return f.c.ciCall(ctx, f.t, "POST", f.pull()+"/comments", map[string]any{
		"body": body, "commit_id": f.head, "path": path, "line": line, "side": "RIGHT"}, nil)
}

func (f *githubForge) edit(ctx context.Context, cm inlineComment, body string, _ bool) error {
	return f.c.ciCall(ctx, f.t, "PATCH", "/repos/"+f.t.repo+"/pulls/comments/"+strconv.FormatInt(cm.id, 10), map[string]string{"body": body}, nil)
}

// gitlabForge: merge request discussions, resolved when the issue is gone.
type gitlabForge struct {
	c       client
	t       ciTarget
	refs    diffRefs
	oldPath map[string]string // new path → old path
}

type diffRefs struct {
	Base  string `json:"base_sha"`
	Head  string `json:"head_sha"`
	Start string `json:"start_sha"`
}

var discussionID = regexp.MustCompile(`^[0-9a-f]{6,64}$`)

func (f *gitlabForge) mr() string {
	return "/projects/" + f.t.repo + "/merge_requests/" + strconv.Itoa(f.t.number)
}

func (f *gitlabForge) own(ctx context.Context) ([]inlineComment, bool, error) {
	me, err := f.c.gitlabMe(ctx, f.t)
	if err != nil {
		return nil, false, err
	}
	type user struct {
		ID int64 `json:"id"`
	}
	var out []inlineComment
	for page := 1; page <= maxCommentPages; page++ {
		var list []struct {
			ID    string `json:"id"`
			Notes []struct {
				ID         int64  `json:"id"`
				Body       string `json:"body"`
				System     bool   `json:"system"`
				Author     user   `json:"author"`
				Resolved   bool   `json:"resolved"`
				ResolvedBy *user  `json:"resolved_by"`
			} `json:"notes"`
		}
		if err := f.c.ciCallMax(ctx, f.t, "GET", fmt.Sprintf("%s/discussions?per_page=%d&page=%d", f.mr(), commentsPerPage, page), nil, &list, maxDiffResponse); err != nil {
			return nil, false, err
		}
		for _, d := range list {
			// Our comments start their discussion; a reply is never one.
			if len(d.Notes) == 0 || !discussionID.MatchString(d.ID) {
				continue
			}
			n := d.Notes[0]
			if n.ID <= 0 || n.System || n.Author.ID != me {
				continue
			}
			if id, scope, ok := parseInlineMarker(n.Body, f.c.o.project); ok {
				out = append(out, inlineComment{issue: id, scope: scope, body: n.Body, id: n.ID, discussion: d.ID,
					resolved: n.Resolved, resolvedByMe: n.ResolvedBy != nil && n.ResolvedBy.ID == me})
			}
		}
		if len(list) < commentsPerPage {
			return out, true, nil
		}
	}
	return out, false, nil
}

func (f *gitlabForge) diff(ctx context.Context, paths map[string]bool) (map[string]map[int]string, error) {
	var mr struct {
		Refs diffRefs `json:"diff_refs"` // null until GitLab has prepared the diff
	}
	if err := f.c.ciCall(ctx, f.t, "GET", f.mr(), nil, &mr); err != nil {
		return nil, err
	}
	f.refs = mr.Refs
	if !commitSHA.MatchString(f.refs.Base) || !commitSHA.MatchString(f.refs.Head) || !commitSHA.MatchString(f.refs.Start) {
		return nil, errors.New("GET " + f.mr() + ": the merge request has no diff yet")
	}
	f.oldPath = map[string]string{}
	out := map[string]map[int]string{}
	for page := 1; page <= maxDiffPages && len(out) < len(paths); page++ {
		var list []struct {
			OldPath string `json:"old_path"`
			NewPath string `json:"new_path"`
			Deleted bool   `json:"deleted_file"`
			Diff    string `json:"diff"` // empty for collapsed and too large files
		}
		if err := f.c.ciCallMax(ctx, f.t, "GET", fmt.Sprintf("%s/diffs?per_page=%d&page=%d", f.mr(), commentsPerPage, page), nil, &list, maxDiffResponse); err != nil {
			return nil, err
		}
		for _, d := range list {
			if d.Deleted {
				continue
			}
			addPatch(out, paths, d.NewPath, d.Diff)
			if _, seen := f.oldPath[d.NewPath]; !seen && paths[d.NewPath] {
				f.oldPath[d.NewPath] = d.OldPath
			}
		}
		if len(list) < commentsPerPage {
			break
		}
	}
	return out, nil
}

func (f *gitlabForge) post(ctx context.Context, path string, line int, body string) error {
	return f.c.ciCall(ctx, f.t, "POST", f.mr()+"/discussions", map[string]any{"body": body, "position": map[string]any{
		"position_type": "text", "base_sha": f.refs.Base, "head_sha": f.refs.Head, "start_sha": f.refs.Start,
		"old_path": f.oldPath[path], "new_path": path, "new_line": line}}, nil)
}

// edit resolves (or reopens) the discussion before it changes the text: the
// text is what the next run compares, so a failure in between is retried. It
// reopens only what this token resolved, never what a person did.
func (f *gitlabForge) edit(ctx context.Context, cm inlineComment, body string, gone bool) error {
	d := f.mr() + "/discussions/" + cm.discussion
	if gone && !cm.resolved || !gone && cm.resolved && cm.resolvedByMe {
		if err := f.c.ciCall(ctx, f.t, "PUT", d, map[string]bool{"resolved": gone}, nil); err != nil && !refused(err) {
			return err
		}
	}
	return f.c.ciCall(ctx, f.t, "PUT", d+"/notes/"+strconv.FormatInt(cm.id, 10), map[string]string{"body": body}, nil)
}

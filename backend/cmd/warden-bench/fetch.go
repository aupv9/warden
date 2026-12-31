package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aupv9/warden/backend/internal/scan/sandbox"
)

// The sources behind the CVE data sets and the real-world labels are other
// people's repositories, at commits that a data set names: hostile input. Only
// regular files are taken out of git, as data, through an os.Root. Nothing is
// checked out, so no link, hook, filter, submodule or attribute has an effect.

var (
	githubURL = regexp.MustCompile(`^https://github\.com/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}$`)
	commitID  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	projectID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,150}$`)
)

const (
	fetchTimeout  = 15 * time.Minute
	maxTreeBytes  = 256 << 20 // the listing of a tree
	maxFetchFiles = 100_000
	maxFetchBytes = 2 << 30
)

var (
	errNoFiles = errors.New("the commit has none of the files")
	// errTooLarge: over the limits above, which are at least those of an upload.
	errTooLarge = errors.New("too large")
)

// source is a repository at a commit, and which of its files to take.
type source struct {
	ID     string // names the directory and the SARIF
	Repo   string
	Commit string
	Files  []string // only these; a file the commit doesn't have is left out
	Ext    string   // else only this extension; "" is every file
}

func (s source) check() error {
	switch {
	case !projectID.MatchString(s.ID):
		return fmt.Errorf("unusable id %q", s.ID)
	case !githubURL.MatchString(s.Repo):
		return fmt.Errorf("%s: not a repository on github.com: %q", s.ID, s.Repo)
	case !commitID.MatchString(s.Commit):
		return fmt.Errorf("%s: not a full commit id: %q", s.ID, s.Commit)
	}
	for _, f := range s.Files {
		if !safePath(f) {
			return fmt.Errorf("%s: unusable path %q", s.ID, f)
		}
	}
	return nil
}

// safePath: a relative, clean slash path that stays below its root.
func safePath(p string) bool {
	return len(p) <= 1024 && p != "." && fs.ValidPath(p) && filepath.IsLocal(filepath.FromSlash(p)) &&
		!strings.ContainsFunc(p, func(r rune) bool { return r < ' ' || r == 0x7f || r == '\\' })
}

type blob struct{ oid, path string }

// parseTree reads `git ls-tree -r -z` and keeps the regular files that s wants
// and that can be written safely.
func (s source) parseTree(raw []byte) ([]blob, error) {
	var out []blob
	for rec := range bytes.SplitSeq(raw, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		meta, p, ok := strings.Cut(string(rec), "\t")
		f := strings.Fields(meta)
		if !ok || len(f) != 3 {
			return nil, fmt.Errorf("%s: unexpected tree entry %.80q", s.ID, rec)
		}
		// Links (120000) and submodules (160000) stay behind, as in an upload.
		if f[1] != "blob" || (f[0] != "100644" && f[0] != "100755") || !commitID.MatchString(f[2]) || !safePath(p) {
			continue
		}
		if s.Files != nil && !slices.Contains(s.Files, p) || s.Files == nil && !strings.HasSuffix(p, s.Ext) {
			continue
		}
		if out = append(out, blob{f[2], p}); len(out) > maxFetchFiles {
			return nil, fmt.Errorf("%s: %w: more than %d files", s.ID, errTooLarge, maxFetchFiles)
		}
	}
	return out, nil
}

func git(ctx context.Context, dir string, stdin io.Reader, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "git", append([]string{
		"-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
		"-c", "fetch.negotiationAlgorithm=noop", "-c", "gc.auto=0", "-c", "maintenance.auto=false",
	}, args...)...)
	// GIT_NO_LAZY_FETCH: the blobs come in one fetch below, never one by one.
	cmd.Dir, cmd.Stdin = dir, stdin
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_NO_LAZY_FETCH=1", "GIT_LFS_SKIP_SMUDGE=1")
	return cmd
}

func gitRun(ctx context.Context, dir string, stdin io.Reader, args ...string) error {
	cmd := git(ctx, dir, stdin, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("git %s: %w: %.300s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// fetch puts the files of s into dir and returns it; a complete earlier copy is
// used again. git names every tree and file by its hash, so what comes from the
// pinned commit is what the commit holds. An earlier copy isn't checked: this
// cache is the machine's own, and CI doesn't keep it between runs.
func (s source) fetch(ctx context.Context, cache string) (string, error) {
	if err := s.check(); err != nil {
		return "", err
	}
	dir := filepath.Join(cache, s.ID+"-"+s.Commit[:12])
	if _, err := os.Stat(dir); err == nil {
		return dir, nil
	}
	if err := os.MkdirAll(cache, 0o755); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	tmp, err := os.MkdirTemp(cache, ".fetch-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	repo, err := s.clone(ctx, tmp, 1)
	if err != nil {
		return "", err
	}
	raw, err := gitOutput(ctx, repo, "ls-tree", "-r", "-z", "--full-tree", s.Commit)
	if err != nil {
		return "", fmt.Errorf("%s: %w", s.ID, err)
	}
	blobs, err := s.parseTree(raw)
	if err != nil {
		return "", err
	}
	if len(blobs) == 0 {
		return "", fmt.Errorf("%s: %w", s.ID, errNoFiles)
	}
	tree := filepath.Join(tmp, "tree")
	if err := takeBlobs(ctx, repo, blobs, tree); err != nil {
		return "", fmt.Errorf("%s: %w", s.ID, err)
	}
	return dir, os.Rename(tree, dir)
}

// clone makes a bare repository in tmp with the commit, that many commits deep,
// and its trees; the files are only fetched by takeBlobs.
func (s source) clone(ctx context.Context, tmp string, depth int) (string, error) {
	repo := filepath.Join(tmp, "git")
	for _, args := range [][]string{
		{"init", "-q", "--bare", repo},
		{"-C", repo, "remote", "add", "origin", s.Repo},
		{"-C", repo, "config", "remote.origin.promisor", "true"},
		{"-C", repo, "config", "remote.origin.partialclonefilter", "blob:none"},
		{"-C", repo, "fetch", "-q", "--depth", strconv.Itoa(depth), "--no-tags", "--filter=blob:none", "origin", s.Commit},
	} {
		if err := gitRun(ctx, tmp, nil, args...); err != nil {
			return "", fmt.Errorf("%s: %w", s.ID, err)
		}
	}
	return repo, nil
}

func gitOutput(ctx context.Context, repo string, args ...string) ([]byte, error) {
	cmd := git(ctx, repo, nil, args...)
	var out limitedBuffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git %s: %w", args[0], err)
	}
	return out.Bytes(), nil
}

// takeBlobs fetches the blobs and writes them below tree, which it makes.
func takeBlobs(ctx context.Context, repo string, blobs []blob, tree string) error {
	var oids strings.Builder
	for _, b := range blobs {
		oids.WriteString(b.oid + "\n")
	}
	if err := gitRun(ctx, repo, strings.NewReader(oids.String()),
		"fetch", "-q", "--no-tags", "--no-write-fetch-head", "--filter=blob:none", "--stdin", "origin"); err != nil {
		return err
	}
	if err := os.Mkdir(tree, 0o755); err != nil {
		return err
	}
	cat := git(ctx, repo, strings.NewReader(oids.String()), "cat-file", "--batch")
	pipe, err := cat.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cat.Start(); err != nil {
		return err
	}
	werr := writeBlobs(tree, blobs, bufio.NewReader(pipe))
	cancelled := werr != nil
	if cancelled {
		_ = cat.Process.Kill()
	}
	if err := cat.Wait(); err != nil && !cancelled {
		werr = err
	}
	return werr
}

// limitedBuffer refuses to grow past maxTreeBytes.
type limitedBuffer struct{ bytes.Buffer }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > maxTreeBytes {
		return 0, errors.New("the listing is too large")
	}
	return b.Buffer.Write(p)
}

// writeBlobs writes `git cat-file --batch` output, which has the blobs in
// order. A file over Opengrep's size limit is left out: it wouldn't be scanned.
func writeBlobs(dir string, blobs []blob, r *bufio.Reader) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	total := int64(0)
	for _, b := range blobs {
		header, err := r.ReadString('\n')
		if err != nil {
			return err
		}
		f := strings.Fields(header)
		if len(f) != 3 || f[0] != b.oid || f[1] != "blob" {
			return fmt.Errorf("%s: unexpected object %.80q", b.path, header)
		}
		size, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil || size < 0 {
			return fmt.Errorf("%s: unexpected size %.80q", b.path, f[2])
		}
		if size > sandbox.OpengrepMaxTargetBytes {
			if _, err := io.CopyN(io.Discard, r, size+1); err != nil {
				return err
			}
			continue
		}
		if total += size; total > maxFetchBytes {
			return fmt.Errorf("%w: more than %d bytes", errTooLarge, int64(maxFetchBytes))
		}
		body := make([]byte, size+1) // with the newline after it
		if _, err := io.ReadFull(r, body); err != nil {
			return err
		}
		if err := root.MkdirAll(path.Dir(b.path), 0o755); err != nil {
			return err
		}
		if err := root.WriteFile(b.path, body[:size], 0o644); err != nil {
			return err
		}
	}
	return nil
}

// addTree adds every file under dir to the corpus, below prefix.
func (c *corpus) addTree(dir, prefix string) error {
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s: not a regular file", p)
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		c.Files[path.Join(prefix, filepath.ToSlash(rel))] = p
		return nil
	})
}

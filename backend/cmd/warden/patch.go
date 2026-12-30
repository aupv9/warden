package main

import (
	"regexp"
	"strconv"
	"strings"
)

// maxPatchLineNo bounds the line numbers a hunk header may name.
const maxPatchLineNo = 10_000_000

// hunkHeader is a unified diff hunk header; the counts default to 1. Git adds
// the enclosing function's text after the second @@.
var hunkHeader = regexp.MustCompile(`^@@ -([0-9]{1,8})(?:,([0-9]{1,8}))? \+([0-9]{1,8})(?:,([0-9]{1,8}))? @@(?: |$)`)

// addedLines returns the lines a file's unified diff adds, by their number in
// the new file. The text is the pull request author's, so it is hostile: a
// line of code can look like a hunk header. The header's counts, never what a
// line looks like, decide where a hunk ends, and a patch that doesn't add up
// (cut short, overlapping or out of order hunks, anything else between them)
// gives nothing (ok false) rather than numbers that may be off.
func addedLines(patch string) (added map[int]string, ok bool) {
	added = map[int]string{}
	lines := strings.Split(strings.TrimSuffix(patch, "\n"), "\n")
	// Some GitLab versions keep the file header.
	if len(lines) >= 2 && strings.HasPrefix(lines[0], "--- ") && strings.HasPrefix(lines[1], "+++ ") {
		lines = lines[2:]
	}
	next := 1 // the first line of the new file not covered by a hunk yet
	for i := 0; i < len(lines); {
		m := hunkHeader.FindStringSubmatch(lines[i])
		if m == nil {
			return nil, false
		}
		i++
		num := func(s string) int {
			if s == "" {
				return 1
			}
			n, _ := strconv.Atoi(s) // at most 8 digits
			return n
		}
		oldLeft, line, newLeft := num(m[2]), num(m[3]), num(m[4])
		if newLeft == 0 {
			line++ // a hunk that only deletes names the line before it
		}
		if oldLeft+newLeft == 0 || line < next || line+newLeft > maxPatchLineNo {
			return nil, false
		}
		for oldLeft > 0 || newLeft > 0 {
			if i >= len(lines) {
				return nil, false
			}
			l := lines[i]
			i++
			switch {
			case strings.HasPrefix(l, "+"):
				added[line] = l[1:]
				line++
				newLeft--
			case strings.HasPrefix(l, "-"):
				oldLeft--
			case l == "" || strings.HasPrefix(l, " "): // "": an empty context line whose space was trimmed
				line++
				oldLeft--
				newLeft--
			case strings.HasPrefix(l, `\`): // "\ No newline at end of file"
			default:
				return nil, false
			}
			if oldLeft < 0 || newLeft < 0 {
				return nil, false
			}
		}
		if i < len(lines) && strings.HasPrefix(lines[i], `\`) {
			i++
		}
		next = line
	}
	return added, true
}

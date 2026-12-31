package sarif

import (
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/aupv9/warden/backend/internal/domain/coverage"
)

// Opengrep reports what it couldn't scan in its SARIF's
// invocations[].toolExecutionNotifications, as text only (1.30.2):
//
//	Timeout when running data.rules.x.slow on /src/app/a.py:\n …
//	Too many matches when running data.rules.x.y on /src/app/b.py:\n …
//	Syntax error at line /src/app/C.java:12:\n …
//	Rule parse error in rule data.rules.x.y:\n …
//
// The rest of the message quotes the scanned code or the rule: it is never
// kept. A file over --max-target-bytes, or one Opengrep's ignore list
// drops, is not reported at all (the orchestrator finds the first itself).

const (
	// maxNotifications bounds how many are read; the rest are counted as
	// tool errors without a file.
	maxNotifications = 200_000
	// maxNotificationText bounds how much of one message is searched for the
	// file name (names can be as long as 4 KiB).
	maxNotificationText = 16 << 10
	// maxNameEnds: a hostile file name may itself hold ":\n", so that many
	// places where it could end are tried.
	maxNameEnds = 16
	// maxNoteRules: more rules than this on one file say no more than that the
	// file wasn't scanned.
	maxNoteRules = 64
)

// FileNote is one file a scanner reported it didn't, or only partly, analyze.
type FileNote struct {
	Path   string // relative to /src
	Reason coverage.Reason
	// Rules that didn't finish on the file, by the id findings carry; none when
	// the report is about the file itself.
	Rules []string
	// Partial: the rules ran on what could be parsed of the file.
	Partial bool
}

// Notifications is what a scanner reported besides its results.
type Notifications struct {
	// Files, once per file and reason, each one a file of the upload.
	Files []FileNote
	// Unanalyzed: how many of Files no rule looked at, because the scan ran out
	// of time or Opengrep crashed on them. The scan is incomplete then.
	Unanalyzed int
	// Unlocated: reports about a file the upload doesn't hold (or about none).
	Unlocated map[coverage.Reason]int
	// RuleErrors: rules the scanner couldn't load.
	RuleErrors int
}

// ErrIncomplete: the SARIF doesn't hold what the scanner found, or doesn't say
// which files it left out, so nothing can be concluded from it.
var ErrIncomplete = fmt.Errorf("%w: the scanner didn't finish", ErrSARIF)

// engineError is Opengrep's report about itself rather than a file: its engine
// was killed (out of memory), say. It still writes a SARIF without results that
// claims executionSuccessful, and exits with 2, as for a file it can't parse.
const engineError = "SemgrepError"

var notificationReasons = map[string]coverage.Reason{
	"Timeout":            coverage.Timeout,
	"Syntax error":       coverage.ParseError,
	"Other syntax error": coverage.ParseError,
	"Lexical error":      coverage.ParseError,
	"AST builder error":  coverage.ParseError,
}

// Of the syntax errors, "Syntax error" is nearly always partial: Opengrep
// scans the file around the text it quotes (some parsers give up on the file
// with the same message, which can't be told apart). After any other, no
// rule saw the file; measured over 25 languages with files broken four ways.
//
// The SARIF is the source to trust here. Opengrep's stderr summary names no
// files, and its "N files only partially analyzed" also counts a rule that
// failed to load as a file, on a tree without a single broken one.
const partialError = "Syntax error"

// parserLimit in an "Other syntax error" means that parsing the file hit
// --timeout, not that it is malformed.
const parserLimit = ":\n Memprof_limits."

var ruleErrorKinds = map[string]bool{
	"Rule parse error": true, "Pattern parse error": true, "Invalid YAML": true, "Incompatible rule": true,
	"InvalidRuleSchemaError": true, "UnknownLanguageError": true,
}

// ParseNotifications reads Opengrep's notifications. exists tells whether a
// path relative to /src is a file of the extracted upload: messages are text
// that hostile file names are pasted into, so only a file that is there is
// believed.
//
// Warden's driver (sandbox/opengrep_driver.py) adds which files got the light
// analysis, or none, as lists of paths in the run's properties.warden. A file
// with the light analysis is reported as limited alone, whatever else Opengrep
// said about it: no rule had its full time there, nor followed data from one
// function into another.
func ParseNotifications(doc map[string]any, exists func(rel string) bool) (Notifications, error) {
	out := Notifications{Unlocated: map[coverage.Reason]int{}}
	limited, err := driverNotes(doc, exists, &out)
	if err != nil {
		return out, err
	}
	type key struct {
		path   string
		reason coverage.Reason
	}
	files := map[key]int{} // index in out.Files
	rules := map[string]bool{}
	n := 0
	for _, r := range arr(doc["runs"]) {
		for _, inv := range arr(obj(r)["invocations"]) {
			for _, nv := range arr(obj(inv)["toolExecutionNotifications"]) {
				if n++; n > maxNotifications {
					out.Unlocated[coverage.ToolError]++
					continue
				}
				note := obj(nv)
				kind := str(at(note, "descriptor", "id"), 64)
				text, _ := at(note, "message", "text").(string)
				if len(text) > maxNotificationText {
					text = text[:maxNotificationText]
				}
				if kind == engineError {
					return out, ErrIncomplete
				}
				if ruleErrorKinds[kind] {
					first, _, _ := strings.Cut(text, "\n")
					if !rules[first] {
						rules[first] = true
						out.RuleErrors++
					}
					continue
				}
				if level, _ := note["level"].(string); level == "note" || level == "none" {
					continue
				}
				reason, ok := notificationReasons[kind]
				if !ok {
					reason = coverage.ToolError
				}
				if reason == coverage.ParseError && strings.Contains(text, parserLimit) {
					reason = coverage.Timeout
				}
				p, rule := notedFile(kind, text, exists)
				if p == "" {
					out.Unlocated[reason]++
					continue
				}
				if limited[p] {
					continue
				}
				i, ok := files[key{p, reason}]
				if !ok {
					i = len(out.Files)
					files[key{p, reason}] = i
					out.Files = append(out.Files, FileNote{Path: p, Reason: reason, Partial: true})
				}
				if kind != partialError {
					out.Files[i].Partial = false
				}
				if f := &out.Files[i]; rule != "" && len(f.Rules) < maxNoteRules && !slices.Contains(f.Rules, rule) {
					f.Rules = append(f.Rules, rule)
				}
			}
		}
	}
	return out, nil
}

// driverNotes reads properties.warden into out and returns the files that got
// the light analysis. A name that is no file of the upload is refused: which
// issues a scan may fix depends on these lists.
func driverNotes(doc map[string]any, exists func(string) bool, out *Notifications) (map[string]bool, error) {
	limited := map[string]bool{}
	for _, r := range arr(doc["runs"]) {
		said := obj(at(r, "properties", "warden"))
		seen := map[string]bool{}
		for _, l := range []struct {
			key    string
			reason coverage.Reason
		}{{"timeout", coverage.Timeout}, {"tool_error", coverage.ToolError}, {"reduced", coverage.Limited}} {
			for _, v := range arr(said[l.key]) {
				p, _ := v.(string)
				if p == "." || !fs.ValidPath(p) || !exists(p) {
					return nil, sarifErr("%s names a file that isn't in the upload", l.key)
				}
				if seen[p] {
					continue
				}
				seen[p] = true
				if l.reason == coverage.Limited {
					limited[p] = true
				} else {
					out.Unanalyzed++
				}
				out.Files = append(out.Files, FileNote{Path: p, Reason: l.reason})
			}
		}
	}
	return limited, nil
}

// notedFile finds the file a message is about, relative to /src ("" if none),
// and the rule that was running on it.
func notedFile(kind, text string, exists func(string) bool) (file, rule string) {
	line := false
	rest, ok := strings.CutPrefix(text, kind+" when running ")
	if ok {
		// A rule id holds no space, so the first " on " ends it.
		if rule, rest, ok = strings.Cut(rest, " on "); !ok {
			return "", ""
		}
		rule = normalizeRuleID("opengrep", truncRunes(rule, 256))
	} else if rest, line = strings.CutPrefix(text, kind+" at line "); !line {
		return "", ""
	}
	for from, i := 0, 0; i < maxNameEnds; i++ {
		j := strings.Index(rest[from:], ":\n")
		if j < 0 {
			return "", ""
		}
		p := rest[:from+j]
		from += j + 1
		if line {
			k := strings.LastIndexByte(p, ':')
			if k < 0 || strings.Trim(p[k+1:], "0123456789") != "" {
				continue
			}
			p = p[:k]
		}
		p, ok := strings.CutPrefix(strings.TrimPrefix(p, "/"), "src/")
		if ok && p != "" && exists(p) {
			return p, rule
		}
	}
	return "", ""
}

// LoadedRules returns every rule id (as findings carry it) that tool lists
// in its SARIF: Opengrep lists the rules it loaded, whether or not they found
// anything or the upload holds a file of their language. A rule that isn't
// here didn't run.
func LoadedRules(doc map[string]any, tool string) map[string]bool {
	out := map[string]bool{}
	for _, r := range arr(doc["runs"]) {
		for _, rv := range arr(at(r, "tool", "driver", "rules")) {
			if id := str(obj(rv)["id"], 256); id != "" {
				out[normalizeRuleID(tool, id)] = true
			}
		}
	}
	return out
}

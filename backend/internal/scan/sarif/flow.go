package sarif

import (
	"encoding/json"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/aupv9/warden/backend/internal/domain/coverage"
)

// Joern's report (scanners/joern, tool "joern"). warden-flow writes it, so
// unlike Opengrep's it can be held to a contract: whatever isn't in it makes the
// whole report invalid. That fails the tool, which people see; leaving out what
// looks odd would make a flow disappear without a word. The report comes from a
// process that read hostile code, so what it says about the upload is checked
// against the upload.

// ToolJoern follows data from file to file. Its findings and Opengrep's of one
// flaw are one issue (internal/scan/flaw).
const ToolJoern = "joern"

// FlowRulePrefix starts the id of every rule of Joern's, "wdn.flow.<language>.<rule>",
// and of no other tool's: an issue can stand for rules of both tools, and the
// id says whose a rule is (RuleTool).
const FlowRulePrefix = "wdn.flow."

var flowRuleID = regexp.MustCompile(`^wdn\.flow\.([a-z]{1,32})\.[a-z0-9][a-z0-9._-]{0,99}$`)

// RuleTool is the tool of a rule of an issue whose own tool is issueTool.
func RuleTool(issueTool, ruleID string) string {
	switch {
	case issueTool != "opengrep" && issueTool != ToolJoern:
		return issueTool
	case strings.HasPrefix(ruleID, FlowRulePrefix):
		return ToolJoern
	}
	return "opengrep"
}

// flowExt are the files warden-flow reads by language, by the end of their
// names, case-sensitive. The worker counts them itself.
var flowExt = map[string]string{"java": ".java", "kotlin": ".kt", "python": ".py"}

// FlowLanguageOf is the language Joern reads the file at rel as, "" for none.
func FlowLanguageOf(rel string) string {
	for lang, ext := range flowExt {
		if strings.HasSuffix(rel, ext) {
			return lang
		}
	}
	return ""
}

// FlowLanguages are the languages Joern reads.
func FlowLanguages() []string { return slices.Sorted(maps.Keys(flowExt)) }

const (
	maxFlowRules     = 10_000
	maxFlowLanguages = 32
)

// FlowLanguage is what Joern says it read of one language.
type FlowLanguage struct {
	Name string
	// Files of the language in the upload; Analyzed: those in the graph.
	Files, Analyzed int
	// Complete: the language's analysis ran to its end.
	Complete bool
}

// FlowReport is what Joern's SARIF says besides its results.
type FlowReport struct {
	Languages []FlowLanguage
	// Files that aren't (fully) in the graph, once per file and reason, each one
	// a file of the upload.
	Files []FileNote
	// Loaded are the rules that ran, Unfinished those of them that didn't look
	// everywhere: not finding their issues again means nothing. A flow can
	// vanish because any file on its way wasn't read, so one unread file makes
	// all rules of its language unfinished.
	Loaded, Unfinished map[string]bool
	// Uncounted: files of the upload the report doesn't account for.
	Uncounted int
	// Incomplete: a language or a rule didn't get to its end.
	Incomplete bool
}

var flowLists = []struct {
	key    string
	reason coverage.Reason
}{
	{"timeout", coverage.Timeout}, {"parse_error", coverage.ParseError}, {"too_large", coverage.TooLarge}, {"tool_error", coverage.ToolError},
}

// flowRun returns the report's only run and its rules by id.
func flowRun(doc map[string]any) (map[string]any, map[string]map[string]any, error) {
	runs := arr(doc["runs"])
	if len(runs) != 1 || obj(runs[0]) == nil {
		return nil, nil, sarifErr("joern: not exactly one run")
	}
	run := obj(runs[0])
	list, ok := at(run, "tool", "driver", "rules").([]any)
	if !ok || len(list) > maxFlowRules {
		return nil, nil, sarifErr("joern: no rules, or more than %d", maxFlowRules)
	}
	rules := make(map[string]map[string]any, len(list))
	for _, v := range list {
		id, _ := obj(v)["id"].(string)
		if !flowRuleID.MatchString(id) || rules[id] != nil {
			return nil, nil, sarifErr("joern: rule %q", truncRunes(id, 80))
		}
		rules[id] = obj(v)
	}
	return run, rules, nil
}

// ParseFlow reads what Joern says about its run. exists tells whether a path
// relative to /src is a file of the upload, and present how many files of each
// language the upload holds (FlowLanguageOf). A language with more files than the
// report accounts for lost some, so it is unfinished whatever the report says.
func ParseFlow(doc map[string]any, exists func(rel string) bool, present map[string]int) (FlowReport, error) {
	out := FlowReport{Loaded: map[string]bool{}, Unfinished: map[string]bool{}}
	run, rules, err := flowRun(doc)
	if err != nil {
		return out, err
	}
	said, ok := at(run, "properties", "warden").(map[string]any)
	if !ok {
		return out, sarifErr("joern: doesn't say what it read")
	}
	known := map[string]bool{"languages": true, "rules_incomplete": true}
	lost := map[string]bool{} // languages without an end to their analysis, or with an unread file
	total := 0
	for _, l := range flowLists {
		known[l.key] = true
		paths, err := stringList(said, l.key)
		if err != nil {
			return out, err
		}
		if total += len(paths); total > maxNotifications {
			return out, sarifErr("joern: names more than %d files", maxNotifications)
		}
		seen := map[string]bool{}
		for _, p := range paths {
			lang := FlowLanguageOf(p)
			if !validRel(p) || lang == "" || !exists(p) {
				return out, sarifErr("joern: %s names a file that isn't code of the upload", l.key)
			}
			if !seen[p] {
				seen[p], lost[lang] = true, true
				out.Files = append(out.Files, FileNote{Path: p, Reason: l.reason})
			}
		}
	}
	for k := range said {
		// A list this version doesn't know may name files that weren't read.
		if !known[k] {
			return out, sarifErr("joern: unknown property %q", truncRunes(k, 80))
		}
	}

	langs, ok := said["languages"].([]any)
	if !ok || len(langs) > maxFlowLanguages {
		return out, sarifErr("joern: no list of languages, or a long one")
	}
	reported := map[string]bool{}
	for _, v := range langs {
		o := obj(v)
		name, _ := o["name"].(string)
		files, analyzed := nonNegInt(o["files"]), nonNegInt(o["analyzed"])
		complete, ok := o["complete"].(bool)
		if flowExt[name] == "" || reported[name] || files == nil || analyzed == nil || *analyzed > *files || !ok {
			return out, sarifErr("joern: language %q", truncRunes(name, 80))
		}
		reported[name] = true
		n := present[name]
		if n < *files {
			return out, sarifErr("joern: %s has %d files, not %d", name, n, *files)
		}
		out.Languages = append(out.Languages, FlowLanguage{Name: name, Files: *files, Analyzed: *analyzed, Complete: complete && n == *files})
		if !complete || n > *files {
			lost[name], out.Incomplete = true, true
			out.Uncounted += n - *files
		}
		// Files that are missing from the graph without a reason.
		if notes := countFlowFiles(out.Files, name); *files-*analyzed > notes {
			lost[name], out.Incomplete = true, true
			out.Uncounted += *files - *analyzed - notes
		}
	}
	for name, n := range present {
		if n > 0 && flowExt[name] != "" && !reported[name] {
			lost[name], out.Incomplete = true, true
			out.Uncounted += n
		}
	}
	slices.SortFunc(out.Languages, func(a, b FlowLanguage) int { return strings.Compare(a.Name, b.Name) })

	unfinished, err := stringList(said, "rules_incomplete")
	if err != nil {
		return out, err
	}
	if len(unfinished) > maxFlowRules {
		return out, sarifErr("joern: more than %d unfinished rules", maxFlowRules)
	}
	out.Incomplete = out.Incomplete || len(unfinished) > 0
	for _, id := range unfinished {
		if !flowRuleID.MatchString(id) {
			return out, sarifErr("joern: unfinished rule %q", truncRunes(id, 80))
		}
		out.Unfinished[id] = true
	}
	for id := range rules {
		lang := flowRuleID.FindStringSubmatch(id)[1]
		out.Loaded[id] = true
		// Nobody can count the files of a language that isn't in the table.
		if lost[lang] || flowExt[lang] == "" {
			out.Unfinished[id] = true
		}
	}
	return out, nil
}

func countFlowFiles(notes []FileNote, lang string) int {
	files := map[string]bool{}
	for _, f := range notes {
		if FlowLanguageOf(f.Path) == lang {
			files[f.Path] = true
		}
	}
	return len(files)
}

// stringList reads o[key], [] when it isn't there. Anything else than a list of
// strings is an error: an entry that is passed over is an unread file nobody
// hears of.
func stringList(o map[string]any, key string) ([]string, error) {
	v, ok := o[key]
	if !ok {
		return nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, sarifErr("joern: %s is not a list", key)
	}
	out := make([]string, len(list))
	for i, e := range list {
		if out[i], ok = e.(string); !ok {
			return nil, sarifErr("joern: %s holds something else than strings", key)
		}
	}
	return out, nil
}

// validRel: p can be a file's path relative to /src.
func validRel(p string) bool {
	return p != "." && len(p) <= maxFlowURI && fs.ValidPath(p) && !strings.ContainsRune(p, '\\')
}

// flowResults returns doc with Joern's results as Parse reads Opengrep's: paths
// under /src, and nothing but rule, level, places and flow. The rule's text
// stands in for the result's message, and only the worker's own reading of the
// source shows code, so a report can't put anything else in front of people.
func flowResults(doc map[string]any, root string) (map[string]any, error) {
	run, rules, err := flowRun(doc)
	if err != nil {
		return nil, err
	}
	files := map[string]bool{}
	exists := func(p string) bool {
		if root == "" { // nothing to compare with
			return true
		}
		ok, seen := files[p]
		if !seen {
			ok = isFile(root, p)
			files[p] = ok
		}
		return ok
	}
	// place is a location with nothing but its path and line.
	place := func(loc map[string]any) (uri string, line int, ok bool) {
		p, _ := at(loc, "physicalLocation", "artifactLocation", "uri").(string)
		n := nonNegInt(at(loc, "physicalLocation", "region", "startLine"))
		if !validRel(p) || n == nil || *n == 0 || !exists(p) {
			return "", 0, false
		}
		// NormPath decodes it again: a % in the name is part of the name.
		uri = "/src/" + strings.ReplaceAll(p, "%", "%25")
		return uri, *n, len(uri) <= maxFlowURI
	}
	location := func(uri string, region map[string]any) map[string]any {
		return map[string]any{"physicalLocation": map[string]any{"artifactLocation": map[string]any{"uri": uri}, "region": region}}
	}
	results, ok := run["results"].([]any)
	if !ok {
		return nil, sarifErr("joern: no results")
	}
	clean := make([]any, len(results))
	for i, v := range results {
		res := obj(v)
		id, _ := res["ruleId"].(string)
		if rules[id] == nil {
			return nil, sarifErr("joern: a result of rule %q, which it doesn't list", truncRunes(id, 80))
		}
		loc := obj(first(res["locations"]))
		uri, line, ok := place(loc)
		if !ok {
			return nil, sarifErr("joern: a result of %s without a place in the upload", id)
		}
		region := flowRegion(obj(at(loc, "physicalLocation", "region")), line)
		if region == nil {
			return nil, sarifErr("joern: a result of %s with a broken region", id)
		}
		// Without its flow a finding still stands; a step elsewhere is no step.
		var steps []any
		for _, s := range arr(at(first(at(first(res["codeFlows"]), "threadFlows")), "locations")) {
			step := map[string]any{}
			if uri, line, ok := place(obj(at(s, "location"))); ok {
				step["location"] = location(uri, map[string]any{"startLine": number32(line)})
			}
			steps = append(steps, step)
		}
		out := map[string]any{"ruleId": id, "locations": []any{location(uri, region)},
			"codeFlows": []any{map[string]any{"threadFlows": []any{map[string]any{"locations": steps}}}}}
		if level, ok := res["level"].(string); ok {
			out["level"] = level
		}
		clean[i] = out
	}
	run = maps.Clone(run)
	run["results"] = clean
	doc = maps.Clone(doc)
	doc["runs"] = []any{run}
	return doc, nil
}

// flowRegion is a result's region with its numbers alone, nil for one that
// makes no sense. Joern doesn't know every call's columns; without them the
// region is whole lines.
func flowRegion(r map[string]any, start int) map[string]any {
	end := start
	if v, ok := r["endLine"]; ok {
		n := nonNegInt(v)
		if n == nil || *n < start {
			return nil
		}
		end = *n
	}
	out := map[string]any{"startLine": number32(start), "endLine": number32(end)}
	_, hasStart := r["startColumn"]
	_, hasEnd := r["endColumn"]
	if !hasStart && !hasEnd {
		return out
	}
	from, to := nonNegInt(r["startColumn"]), nonNegInt(r["endColumn"])
	if from == nil || to == nil || *from == 0 || *to == 0 || end == start && *to < *from {
		return nil
	}
	out["startColumn"], out["endColumn"] = number32(*from), number32(*to)
	return out
}

// number32 is n as Load decodes it.
func number32(n int) json.Number { return json.Number(strconv.Itoa(n)) }

// isFile: rel is a regular file under root, with no link on the way.
func isFile(root, rel string) bool {
	dir, err := os.OpenRoot(root)
	if err != nil {
		return false
	}
	defer dir.Close()
	st, err := dir.Lstat(filepath.FromSlash(rel))
	return err == nil && st.Mode().IsRegular()
}

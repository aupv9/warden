// Package sarif normalizes scanner SARIF into Warden findings. SARIF is
// produced from attacker-controlled code, so every field is treated as hostile:
// wrong types are ignored, sizes are capped, and source reads stay inside the
// extracted upload.
package sarif

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/aupv9/warden/backend/internal/domain/codecontext"
	"github.com/aupv9/warden/backend/internal/domain/fingerprint"
	"github.com/aupv9/warden/backend/internal/domain/severity"
)

const (
	MaxResultsPerTool = 50_000
	MaxSnippet        = 4096
	MaxText           = 8192
	MaxTitle          = 500
	MaxFileBytes      = 256 << 20
	SnippetContext    = 3
	RedactedKeyProp   = "warden.contentKey"
	opengrepRulePref  = "data.rules."
	// opengrepOrgPref: Opengrep names a rule after its config's directory,
	// and the org's rules are mounted at /rules/opengrep.yml
	// (sandbox.WithOrgRules), so "org.<key>" comes out as "rules.org.<key>".
	opengrepOrgPref = "rules."
	// OrgRulePrefix starts the id of every org rule (rules.Prefix; the worker's
	// tests keep them equal). The namespace is the org's alone: a Warden rule
	// that would land in it keeps its unstripped id.
	OrgRulePrefix = "org."
)

// ToolExternal is the tool of every imported finding and issue (scan kind
// import, internal/scan/importer): another tool's results, never a Warden
// scanner's. Its rule ids are whatever the report says ("gitleaks", "org.x"):
// IsOrgRule is false for them, and no Warden scan auto-fixes them.
const ToolExternal = "external"

// orgRuleTools take org rules (sandbox.OrgRulesFile).
var orgRuleTools = []string{"opengrep", "gitleaks"}

// IsOrgRule reports whether tool's ruleID is an org rule's.
func IsOrgRule(tool, ruleID string) bool {
	return strings.HasPrefix(ruleID, OrgRulePrefix) && slices.Contains(orgRuleTools, tool)
}

// normalizeRuleID maps the id a tool reports onto Warden's: Opengrep's
// directory prefixes go ("data.rules." for Warden's rules, "rules." for the
// org's), except that no rule enters another's namespace that way: the org's, or
// Joern's.
func normalizeRuleID(tool, id string) string {
	if tool != "opengrep" {
		return id
	}
	switch {
	case strings.HasPrefix(id, opengrepRulePref):
		// An id that is only the prefix keeps it: an empty rule id would make
		// a finding with neither id nor title (found by FuzzParse).
		if s := strings.TrimPrefix(id, opengrepRulePref); s != "" && !strings.HasPrefix(s, OrgRulePrefix) && !strings.HasPrefix(s, FlowRulePrefix) {
			return s
		}
	case strings.HasPrefix(id, opengrepOrgPref+OrgRulePrefix):
		return strings.TrimPrefix(id, opengrepOrgPref)
	}
	return id
}

// LoadedOrgRules returns the org rule ids (normalized) that tool lists in
// its SARIF rule metadata: the rules it loaded. Opengrep skips an org rule it
// can't parse with only a notification, and still runs the others, so a rule
// missing here didn't run, findings or not.
func LoadedOrgRules(doc map[string]any, tool string) map[string]bool {
	out := map[string]bool{}
	for _, r := range arr(doc["runs"]) {
		for _, rv := range arr(at(r, "tool", "driver", "rules")) {
			id, _ := obj(rv)["id"].(string)
			if id = normalizeRuleID(tool, id); IsOrgRule(tool, id) && len(id) <= 256 {
				out[id] = true
			}
		}
	}
	return out
}

// Tools whose URIs are relative to the scan target rather than under /src.
var targetRelativeTools = []string{"trivy"}

var (
	cweRe        = regexp.MustCompile(`\bCWE-0*([1-9]\d{0,6})\b`)
	cveRe        = regexp.MustCompile(`\b(?:CVE-\d{4}-\d{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})\b`)
	trivyFieldRe = regexp.MustCompile(`(?m)^(Package|Installed Version|Fixed Version|Severity):\s*(.*)$`)
)

var ErrSARIF = errors.New("SARIF")

func sarifErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrSARIF, fmt.Sprintf(format, args...))
}

type Finding struct {
	Tool           string            `json:"tool"`
	RuleID         string            `json:"rule_id"`
	Title          string            `json:"title"`
	Severity       severity.Severity `json:"severity"`
	FilePath       string            `json:"file_path"`
	ContentKey     string            `json:"content_key"`
	StartLine      *int              `json:"start_line,omitempty"`
	EndLine        *int              `json:"end_line,omitempty"`
	Description    string            `json:"description,omitempty"`
	Remediation    string            `json:"remediation,omitempty"`
	Snippet        string            `json:"snippet,omitempty"`
	CWE            []string          `json:"cwe,omitempty"`
	CVE            []string          `json:"cve,omitempty"`
	PackageName    string            `json:"package_name,omitempty"`
	PackageVersion string            `json:"package_version,omitempty"`
	FixedVersion   string            `json:"fixed_version,omitempty"`
	// LicenseCategory is the Trivy category of a license-policy finding
	// (results.LicenseFindings); never set from SARIF.
	LicenseCategory string `json:"license_category,omitempty"`
	// Commit is set on Gitleaks findings of history scans (Options.History).
	Commit *Commit `json:"commit,omitempty"`
	// ImageLayer is set on Gitleaks findings of image scans
	// (Options.ImageLayers).
	ImageLayer *ImageLayer `json:"image_layer,omitempty"`
	// ImportTarget is the target of an imported finding (Tool ToolExternal):
	// its key's path is "<target>::<path>", so imports of another tool or
	// category never share an issue. Set by internal/scan/importer only.
	ImportTarget string `json:"-"`
	// Confidence is the rule's: high, medium, low, or "" when it states none.
	// Opengrep and Joern only. An org rule's is what its author wrote in the metadata:
	// it can be filtered on, but never changes the severity the org gave the
	// rule (OrgRules).
	Confidence string `json:"confidence,omitempty"`
	// DataFlow is a taint finding's path from source to sink, at most
	// MaxFlowSteps (Opengrep with --dataflow-traces, Joern). Locations only, never
	// code, so an org rule's findings have it too.
	DataFlow []FlowStep `json:"data_flow,omitempty"`
	// Dependency is direct or indirect ("" when unknown), DependencyPath the
	// packages that bring PackageName in, from the project's own dependency to
	// it, at most MaxDependencyPath; Reachability is imported or not_imported
	// ("" when unknown). Trivy vulnerabilities only.
	Dependency     string   `json:"dependency,omitempty"`
	DependencyPath []string `json:"dependency_path,omitempty"`
	Reachability   string   `json:"reachability,omitempty"`
	// CodeContext is app, test, vendored or generated (domain/codecontext): a
	// label, never a reason to rate or drop a finding. "" when Parse can't
	// tell what it means for the finding (Trivy); results fills it in.
	CodeContext string `json:"code_context,omitempty"`
	// Place is what the rule matched, to the column; nil unless the result says
	// so exactly (Opengrep does). Joern doesn't know every column: then it is the
	// whole lines, EndCol wholeLine. internal/scan/flaw compares places.
	Place *Place `json:"-"`
	// AlsoRules are the other rules whose findings of the same flaw were merged
	// into this one (flaw.Merge).
	AlsoRules []string `json:"also_rules,omitempty"`
	// RuleDescription is the rule's own text from the SARIF rule metadata
	// (full description, else a non-generic short one), never the result's
	// message, which Opengrep fills with matched code ($X). Rule tests show it.
	RuleDescription string         `json:"-"`
	Raw             map[string]any `json:"-"`
}

// Place is a range of a file, as SARIF gives it: 1-based, the end column
// exclusive.
type Place struct {
	Line, Col, EndLine, EndCol int
}

// wholeLine is the end column of a place whose columns aren't known.
const wholeLine = math.MaxInt32

// WholeLines: the place's columns aren't known.
func (p Place) WholeLines() bool { return p.EndCol == wholeLine }

// FlowStep is one step of a finding's data flow. Kind is source, step or sink.
type FlowStep struct {
	Kind     string `json:"kind"`
	FilePath string `json:"file_path"`
	Line     int    `json:"line"`
}

const (
	MaxFlowSteps      = 50
	maxFlowURI        = 2048 // like a finding's, but a longer one is refused, not cut
	MaxDependencyPath = 32   // issue.dependency_path's CHECK
)

// Commit is the commit a secret was found in. After CollapseHistory it is the
// oldest commit that added the secret, and Count how many commits did.
type Commit struct {
	SHA   string     `json:"sha"`
	Date  *time.Time `json:"date,omitempty"`
	Count int        `json:"count"`
}

var (
	commitSHA = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
	// minCommitDate: git's dates start at the epoch (older ones are forged
	// or broken); Postgres would take them, but they mean nothing.
	minCommitDate = time.Unix(0, 0)
)

// parseCommit reads the commit Gitleaks reports in git mode. warden-redact
// left only commitSha and date; the sha must be well formed (Gitleaks always
// writes one, so anything else is refused), a date that isn't RFC 3339 within
// 1970..9999 is dropped.
func parseCommit(result map[string]any) (*Commit, error) {
	pf := obj(result["partialFingerprints"])
	sha, _ := pf["commitSha"].(string)
	if !commitSHA.MatchString(sha) {
		return nil, sarifErr("gitleaks history result without a valid commit sha")
	}
	c := &Commit{SHA: sha, Count: 1}
	if s, ok := pf["date"].(string); ok && len(s) <= 64 {
		if t, err := time.Parse(time.RFC3339, s); err == nil && !t.Before(minCommitDate) {
			t = t.UTC()
			c.Date = &t
		}
	}
	return c, nil
}

// CollapseHistory turns a history scan's findings into one per Key (rule and
// secret: the key's path is fingerprint.HistoryPath), however many commits
// and files added the secret. The one kept is the oldest commit's (by date,
// then sha, path and line, so the choice is stable), with Commit.Count the
// number of distinct commits. Unlike repeated findings in one file, these are
// not told apart by order: a secret added again is the same secret. Findings
// without a commit pass through.
func CollapseHistory(fs []Finding) []Finding {
	type group struct {
		oldest  Finding
		shas    map[string]bool
		context string
	}
	groups := map[fingerprint.Key]*group{}
	var order []fingerprint.Key
	var out []Finding
	for _, f := range fs {
		if f.Commit == nil {
			out = append(out, f)
			continue
		}
		k := f.Key()
		g, ok := groups[k]
		if !ok {
			g = &group{oldest: f, shas: map[string]bool{}, context: f.CodeContext}
			groups[k] = g
			order = append(order, k)
		} else if older(f, g.oldest) {
			g.oldest = f
		}
		g.shas[f.Commit.SHA] = true
		g.context = sharedContext(g.context, f.CodeContext)
	}
	for _, k := range order {
		g := groups[k]
		f := g.oldest
		c := *f.Commit
		c.Count = len(g.shas)
		f.Commit, f.CodeContext = &c, g.context
		out = append(out, f)
	}
	return out
}

// sharedContext is the context of a secret found in files of contexts a and b:
// one that is in the application's code too isn't a test's secret.
func sharedContext(a, b string) string {
	if a == b {
		return a
	}
	return codecontext.App
}

// older orders history findings by commit date (unknown dates last), sha,
// file and line.
func older(a, b Finding) bool {
	da, db := a.Commit.Date, b.Commit.Date
	switch {
	case da != nil && db == nil:
		return true
	case da == nil && db != nil:
		return false
	case da != nil && !da.Equal(*db):
		return da.Before(*db)
	}
	if a.Commit.SHA != b.Commit.SHA {
		return a.Commit.SHA < b.Commit.SHA
	}
	if a.FilePath != b.FilePath {
		return a.FilePath < b.FilePath
	}
	return a.Line() < b.Line()
}

// ImageLayer is the layer of an image a secret was found in. After
// CollapseImageLayers it is the lowest layer that holds the secret, and Count
// how many layers do.
type ImageLayer struct {
	Digest string `json:"digest"`
	Index  int    `json:"index"`
	Count  int    `json:"count"`
}

// LayerIndexProp is the result property in which warden-layers
// (internal/scan/layerscan) gives a Gitleaks result's layer index: a
// number, which warden-redact leaves alone.
const LayerIndexProp = "warden.layerIndex"

// ImageSecretPath stands for the file in the key of a secret found in an
// image's layers ("<target>::(layers)"): like fingerprint.HistoryPath, the
// file (or the layer) it is in doesn't make it another secret to rotate, so
// a rebuilt image that still holds it keeps its issue.
const ImageSecretPath = "(layers)"

// CollapseImageLayers turns an image scan's Gitleaks findings into one per
// Key (rule and secret, in that image), however many layers and files hold
// the secret: a file a later layer deletes or overwrites is still in the
// image. The one kept is the lowest layer's (then path and line), with
// ImageLayer.Count the number of distinct layers. Findings without a layer
// pass through.
func CollapseImageLayers(fs []Finding) []Finding {
	type group struct {
		lowest  Finding
		layers  map[int]bool
		context string
	}
	groups := map[fingerprint.Key]*group{}
	var order []fingerprint.Key
	var out []Finding
	for _, f := range fs {
		if f.ImageLayer == nil {
			out = append(out, f)
			continue
		}
		k := f.Key()
		g, ok := groups[k]
		if !ok {
			g = &group{lowest: f, layers: map[int]bool{}, context: f.CodeContext}
			groups[k] = g
			order = append(order, k)
		} else if lower(f, g.lowest) {
			g.lowest = f
		}
		g.layers[f.ImageLayer.Index] = true
		g.context = sharedContext(g.context, f.CodeContext)
	}
	for _, k := range order {
		g := groups[k]
		f := g.lowest
		l := *f.ImageLayer
		l.Count = len(g.layers)
		f.ImageLayer, f.CodeContext = &l, g.context
		out = append(out, f)
	}
	return out
}

func lower(a, b Finding) bool {
	if a.ImageLayer.Index != b.ImageLayer.Index {
		return a.ImageLayer.Index < b.ImageLayer.Index
	}
	if a.FilePath != b.FilePath {
		return a.FilePath < b.FilePath
	}
	return a.Line() < b.Line()
}

// Line returns the start line, or 0 when unknown (used for fingerprint ordering).
func (f Finding) Line() int {
	if f.StartLine == nil {
		return 0
	}
	return *f.StartLine
}

// Key is the finding's identity. A secret in git history is keyed by rule and
// secret only (fingerprint.HistoryPath): the file it was added in doesn't
// make it another secret to rotate. Nor does the file or layer of a secret
// in an image: it is keyed by the image's target, rule and secret
// (ImageSecretPath), never by a layer digest a rebuild changes. An imported
// finding's path is "<target>::<path>" (ImportTarget).
func (f Finding) Key() fingerprint.Key {
	path := f.FilePath
	switch {
	case f.Tool == ToolExternal:
		path = f.ImportTarget + "::" + f.FilePath
	case f.Commit != nil:
		path = fingerprint.HistoryPath
	case f.ImageLayer != nil:
		target, _, _ := strings.Cut(f.FilePath, "::")
		path = target + "::" + ImageSecretPath
	}
	return fingerprint.Key{Tool: f.Tool, RuleID: f.RuleID, FilePath: path, ContentKey: f.ContentKey}
}

// Decode parses JSON keeping numbers exact (json.Number), as Load and the redactor need.
func Decode(r io.Reader) (any, error) {
	dec := json.NewDecoder(r)
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after JSON document")
	}
	return v, nil
}

// Load reads a SARIF file of at most MaxFileBytes and checks it has runs[].
func Load(path string) (map[string]any, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Size() > MaxFileBytes {
		return nil, sarifErr("SARIF %s too large", filepath.Base(path))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	v, err := Decode(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, sarifErr("invalid SARIF JSON: %v", err)
	}
	doc, ok := v.(map[string]any)
	if !ok {
		return nil, sarifErr("SARIF has no runs[]")
	}
	if _, ok := doc["runs"].([]any); !ok {
		return nil, sarifErr("SARIF has no runs[]")
	}
	return doc, nil
}

// Typed accessors: anything of the wrong type reads as the zero value.

func obj(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func arr(v any) []any {
	a, _ := v.([]any)
	return a
}

func at(v any, keys ...string) any {
	for _, k := range keys {
		v = obj(v)[k]
	}
	return v
}

// str returns a non-empty string truncated to limit runes, or "".
func str(v any, limit int) string {
	s, _ := v.(string)
	return truncRunes(s, limit)
}

func truncRunes(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	i := 0
	for pos := range s {
		if i == limit {
			return s[:pos]
		}
		i++
	}
	return s
}

func nonNegInt(v any) *int {
	n, ok := v.(json.Number)
	if !ok {
		return nil
	}
	i, err := strconv.ParseInt(string(n), 10, 64)
	if err != nil || i < 0 || i > math.MaxInt32 {
		return nil
	}
	x := int(i)
	return &x
}

func number(v any) *float64 {
	var s string
	switch t := v.(type) {
	case json.Number:
		s = string(t)
	case string:
		s = strings.TrimSpace(t)
	default:
		return nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return nil
	}
	return &f
}

func text(v any) string {
	if s := str(at(v, "markdown"), MaxText); s != "" {
		return s
	}
	return str(at(v, "text"), MaxText)
}

type Options struct {
	RootDir      string // single top-level dir of the upload, stripped from paths
	SourceRoot   string // extracted upload, used to read the flagged lines
	CheckovTable map[string]severity.Severity
	// ImageTarget is set for image scans (the image repository): Trivy paths
	// become "<target>::<path in the image>", and OSLabel names the OS packages.
	ImageTarget string
	OSLabel     string
	// ImageLayers are the digests of an image's layers by index, which
	// warden-layers reported (sandbox.ArtifactLayers), for Gitleaks in an
	// image scan (ImageTarget set): every result must name one of these
	// layers (LayerIndexProp), and its path becomes "<target>::/<path in
	// the image>".
	ImageLayers []string
	// History is set for history scans: Gitleaks ran in git mode, so paths
	// are relative to the repository (no /src mount, no zip root dir to strip)
	// and every result names its commit.
	History bool
	// OrgRules are the org rules the tool ran, by id ("org.<key>"), with the
	// severity each rule's findings get whatever level the SARIF claims. A
	// result of any other org rule id is refused: the scan didn't run it.
	OrgRules map[string]severity.Severity
}

// ImageArtifact is where an image scan's tarball is mounted (sandbox.ImageTools);
// Trivy reports OS package findings against it.
const ImageArtifact = "src/image.tar"

// ImagePath is the file path of a Trivy finding in an image scan: the image
// target, then the OS ("alpine") for OS packages or the path in the image
// (usr/local/bin/app) for language packages. The OS version is left out so
// that a base image update keeps the issues of the packages it didn't fix.
func ImagePath(target, osLabel, p string) string {
	if p == ImageArtifact || p == "" {
		p = osLabel
		if p == "" {
			p = "os"
		}
	}
	return target + "::" + p
}

// match is what a rule matched, to the column.
type match struct {
	rule, uri string
	Place
}

// matchOf returns ok false unless the result says exactly what it matched.
// Opengrep reports a sink once per source that reaches it, with everything but
// the data flow the same: that is one flaw with one fix, so one issue (the
// first flow is kept). Two matches on one line differ in their columns.
//
// lines: a region without columns (Joern's) is whole lines.
func matchOf(result map[string]any, lines bool) (match, bool) {
	loc := at(first(result["locations"]), "physicalLocation")
	rule, ok1 := result["ruleId"].(string)
	uri, ok2 := at(loc, "artifactLocation", "uri").(string)
	if !ok1 || !ok2 {
		return match{}, false
	}
	m := match{rule: rule, uri: uri}
	if region := obj(at(loc, "region")); lines && region["startColumn"] == nil && region["endColumn"] == nil {
		start, end := nonNegInt(region["startLine"]), nonNegInt(region["endLine"])
		if start == nil || end == nil {
			return match{}, false
		}
		m.Place = Place{Line: *start, Col: 1, EndLine: *end, EndCol: wholeLine}
		return m, true
	}
	for key, to := range map[string]*int{"startLine": &m.Line, "startColumn": &m.Col, "endLine": &m.EndLine, "endColumn": &m.EndCol} {
		n := nonNegInt(at(loc, "region", key))
		if n == nil {
			return match{}, false
		}
		*to = *n
	}
	return m, true
}

func first(v any) any {
	if a := arr(v); len(a) > 0 {
		return a[0]
	}
	return nil
}

func Parse(doc map[string]any, tool string, opts Options) ([]Finding, error) {
	if tool == ToolJoern {
		var err error
		if doc, err = flowResults(doc, opts.SourceRoot); err != nil {
			return nil, err
		}
	}
	var findings []Finding
	seen := map[match]bool{}
	contexts := contextReader{root: opts.SourceRoot, image: opts.ImageTarget != "", content: map[string]bool{}}
	if opts.History || opts.ImageTarget != "" {
		contexts.root = "" // the upload is one file, not the tree the paths are in
	}
	for _, r := range arr(doc["runs"]) {
		run := obj(r)
		if run == nil {
			continue
		}
		rules := map[string]map[string]any{}
		for _, rv := range arr(at(run, "tool", "driver", "rules")) {
			if rule := obj(rv); rule != nil {
				if id, ok := rule["id"].(string); ok {
					rules[id] = rule
				}
			}
		}
		for _, res := range arr(run["results"]) {
			if len(findings) >= MaxResultsPerTool {
				return nil, sarifErr("%s produced more than %d results", tool, MaxResultsPerTool)
			}
			result := obj(res)
			if result == nil {
				continue
			}
			var place *Place
			if tool == "opengrep" || tool == ToolJoern {
				if k, ok := matchOf(result, tool == ToolJoern); ok {
					if seen[k] {
						continue
					}
					seen[k] = true
					if k.Line > 0 && k.Col > 0 && (k.EndLine > k.Line || k.EndLine == k.Line && k.EndCol >= k.Col) {
						place = &k.Place
					}
				}
			}
			f, err := parseResult(result, rules, tool, opts)
			if err != nil {
				return nil, err
			}
			if f != nil {
				f.Place = place
				if tool != "trivy" {
					f.CodeContext = contexts.of(f.FilePath, str(at(first(result["locations"]), "physicalLocation", "artifactLocation", "uri"), 2048))
				}
				findings = append(findings, *f)
			}
		}
	}
	return findings, nil
}

// contextReader decides findings' CodeContext, reading each file once.
type contextReader struct {
	root    string // the extracted upload; "" to go by paths alone
	image   bool   // finding paths are in an image
	content map[string]bool
}

// of returns the context of the finding path, whose file has this SARIF URI.
func (c contextReader) of(findingPath, uri string) string {
	if c.image {
		_, findingPath, _ = strings.Cut(findingPath, "::") // "<target>::/<path in the image>"
	}
	ctx := codecontext.Path(findingPath)
	if ctx != codecontext.App || c.root == "" || uri == "" {
		return ctx
	}
	rel := fingerprint.NormPath(uri, "", true)
	generated, read := c.content[rel]
	if !read {
		generated = codecontext.IsGenerated(rel, readHead(c.root, rel, codecontext.HeadBytes))
		c.content[rel] = generated
	}
	if generated {
		return codecontext.Generated
	}
	return ctx
}

// readHead returns at most n bytes of the regular file at root/rel, nil when
// there is none. rel is hostile: a link anywhere on the way is refused, and
// os.Root keeps the rest inside root.
func readHead(root, rel string, n int64) []byte {
	if rel == "" || !filepath.IsLocal(filepath.FromSlash(rel)) {
		return nil
	}
	dir, err := os.OpenRoot(root)
	if err != nil {
		return nil
	}
	defer dir.Close()
	parts := strings.Split(rel, "/")
	for i := range parts {
		st, err := dir.Lstat(filepath.Join(parts[:i+1]...))
		if err != nil || i < len(parts)-1 && !st.IsDir() || i == len(parts)-1 && !st.Mode().IsRegular() {
			return nil
		}
	}
	f, err := dir.Open(filepath.FromSlash(rel))
	if err != nil {
		return nil
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, n))
	if err != nil {
		return nil
	}
	return b
}

func parseResult(result map[string]any, rules map[string]map[string]any, tool string, opts Options) (*Finding, error) {
	ruleID := str(result["ruleId"], 256)
	if ruleID == "" {
		return nil, nil
	}
	rule := rules[ruleID]
	ruleID = normalizeRuleID(tool, ruleID)
	var orgSeverity severity.Severity
	if IsOrgRule(tool, ruleID) {
		sev, ok := opts.OrgRules[ruleID]
		if !ok || severity.Rank(sev) == len(severity.All) {
			return nil, sarifErr("%s reported org rule %q, which this scan didn't run", tool, truncRunes(ruleID, 80))
		}
		orgSeverity = sev
	}
	props := obj(rule["properties"])
	var tags []string
	for _, t := range arr(props["tags"]) {
		if s, ok := t.(string); ok {
			tags = append(tags, s)
		}
	}
	// Trivy's SARIF also lists every package license (tag "license"). License
	// issues come from its JSON report under the org's policy (trivyjson,
	// licensepolicy), so here Trivy yields vulnerabilities only, as before.
	if tool == "trivy" && slices.Contains(tags, "license") {
		return nil, nil
	}

	var loc map[string]any
	if locs := arr(result["locations"]); len(locs) > 0 {
		loc = obj(at(locs[0], "physicalLocation"))
	}
	uri := str(at(loc, "artifactLocation", "uri"), 2048)
	region := obj(loc["region"])
	start, end := nonNegInt(region["startLine"]), nonNegInt(region["endLine"])
	if end == nil || *end == 0 {
		end = start
	}
	filePath := fingerprint.NormPath(uri, opts.RootDir, !slices.Contains(targetRelativeTools, tool))
	if tool == "trivy" && opts.ImageTarget != "" {
		filePath = ImagePath(opts.ImageTarget, opts.OSLabel, filePath)
	}
	snippet := str(at(region, "snippet", "text"), MaxSnippet)
	if snippet == "requires login" {
		snippet = ""
	}

	message := text(result["message"])
	short := text(rule["shortDescription"])
	if strings.HasPrefix(short, "Opengrep Finding") || strings.HasPrefix(short, "Semgrep Finding") {
		short = ""
	}
	title := short
	if title == "" {
		title, _, _ = strings.Cut(message, "\n")
	}
	if title == "" {
		title = ruleID
	}
	description := text(rule["fullDescription"])
	ruleText := description
	if ruleText == "" {
		ruleText = short
	}
	if description == "" {
		description = message
	}
	if IsOrgRule(tool, ruleID) {
		// An org rule's text is its author's, and Opengrep interpolates the
		// matched code into the result message; nothing outside Gitleaks's
		// sandbox redacts it. Title and description come from the rule alone.
		title, description = ruleID, ruleText
		if first, _, _ := strings.Cut(strings.TrimSpace(ruleText), "\n"); first != "" {
			title = first
		}
		snippet = ""
	}

	f := &Finding{
		Tool:        tool,
		RuleID:      ruleID,
		Title:       truncRunes(title, MaxTitle),
		Severity:    severity.Medium,
		FilePath:    filePath,
		StartLine:   start,
		EndLine:     end,
		Description: description,
		Remediation: text(rule["help"]),
		Snippet:     snippet,
		CWE:         cwes(tags),
		Raw:         result,

		RuleDescription: ruleText,
	}

	switch tool {
	case "gitleaks":
		key, ok := at(result, "properties", RedactedKeyProp).(string)
		if !ok {
			return nil, sarifErr("gitleaks result missing redaction content key")
		}
		f.ContentKey = key
		f.Severity = severity.Gitleaks(ruleID)
		switch {
		case opts.History:
			// A repository may well have a top-level src/: keep it.
			f.FilePath = fingerprint.NormPath(uri, "", false)
			var err error
			if f.Commit, err = parseCommit(result); err != nil {
				return nil, err
			}
		case opts.ImageTarget != "":
			i := nonNegInt(at(result, "properties", LayerIndexProp))
			p := fingerprint.NormPath(uri, "", false)
			if i == nil || *i >= len(opts.ImageLayers) || p == "" {
				return nil, sarifErr("gitleaks image result without a valid layer and path")
			}
			f.FilePath = opts.ImageTarget + "::/" + p
			f.ImageLayer = &ImageLayer{Digest: opts.ImageLayers[*i], Index: *i, Count: 1}
		}
	case "trivy":
		fields := map[string]string{}
		for _, m := range trivyFieldRe.FindAllStringSubmatch(message, -1) {
			fields[m[1]] = m[2]
		}
		f.PackageName = truncRunes(fields["Package"], 256)
		f.PackageVersion = truncRunes(fields["Installed Version"], 128)
		f.FixedVersion = truncRunes(fields["Fixed Version"], 256)
		f.CVE = sortedUnique(cveRe.FindAllString(ruleID, -1))
		label := fields["Severity"]
		if label == "" {
			for _, t := range tags {
				if slices.Contains([]string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}, strings.ToUpper(t)) {
					label = t
					break
				}
			}
		}
		f.Severity = severity.Trivy(label)
		f.ContentKey = fingerprint.SCAContentKey(ruleID, f.PackageName, f.PackageVersion)
		f.StartLine, f.EndLine = nil, nil
	default:
		flagged := f.Snippet
		if opts.SourceRoot != "" && start != nil && *start > 0 {
			inSrc := fingerprint.NormPath(uri, "", true)
			if lines := readLines(opts.SourceRoot, inSrc, *start, *end, 0); lines != "" {
				flagged = lines
			}
			// No source snippet for an org rule's finding: a rule written to
			// match credentials would store them in the issue unredacted.
			// The content key below is a hash of the flagged lines.
			if f.Snippet == "" && !IsOrgRule(tool, ruleID) {
				f.Snippet = readLines(opts.SourceRoot, inSrc, *start, *end, SnippetContext)
			}
		}
		f.ContentKey = fingerprint.CodeContentKey(fingerprint.SplitLines(flagged))
		if tool == "opengrep" || tool == ToolJoern {
			level := result["level"]
			if s, _ := level.(string); s == "" {
				level = at(rule, "defaultConfiguration", "level")
			}
			f.Confidence = confidence(tags)
			f.Severity = severity.Opengrep(str(level, 16), number(props["security-severity"]), f.Confidence)
			f.DataFlow = dataFlow(result, opts.RootDir)
		} else {
			f.Severity = severity.Checkov(ruleID, opts.CheckovTable)
		}
	}
	if orgSeverity != "" {
		f.Severity = orgSeverity
	}
	return f, nil
}

// cwes reads the CWEs of a rule's tags, as "CWE-<n>" without leading zeros:
// that is how they are looked up (domain/compliance).
func cwes(tags []string) []string {
	var out []string
	for _, t := range tags {
		for _, m := range cweRe.FindAllStringSubmatch(t, -1) {
			out = append(out, "CWE-"+m[1])
		}
	}
	return sortedUnique(out)
}

// confidence reads the tag Opengrep makes of a rule's metadata.confidence
// ("HIGH CONFIDENCE", in the rule's own case). Tags that contradict each other
// state nothing: a low one would lower the severity.
func confidence(tags []string) string {
	out := ""
	for _, t := range tags {
		if len(t) > 32 {
			continue
		}
		v, ok := strings.CutSuffix(strings.ToLower(strings.TrimSpace(t)), " confidence")
		if !ok || !slices.Contains([]string{"high", "medium", "low"}, v) {
			continue
		}
		if out != "" && out != v {
			return ""
		}
		out = v
	}
	return out
}

// dataFlow reads a taint finding's trace: the first code flow's first thread
// flow, which is all Opengrep writes. Its first location is the source, its
// last the sink. Only the file and the line of each are read: messages and
// snippets hold matched code, which nothing outside Gitleaks's sandbox redacts.
//
// Steps on the line of the one before say nothing new and are left out, as are
// steps without a usable location. A trace that lacks its source or its sink
// is no trace (nil). One longer than MaxFlowSteps loses its middle: where the
// data comes in and where it does harm matter most.
func dataFlow(result map[string]any, rootDir string) []FlowStep {
	flows := arr(result["codeFlows"])
	if len(flows) == 0 {
		return nil
	}
	threads := arr(at(flows[0], "threadFlows"))
	if len(threads) == 0 {
		return nil
	}
	locs := arr(at(threads[0], "locations"))
	if len(locs) < 2 {
		return nil
	}
	source, ok1 := flowStep(locs[0], rootDir)
	sink, ok2 := flowStep(locs[len(locs)-1], rootDir)
	if !ok1 || !ok2 {
		return nil
	}
	source.Kind, sink.Kind = "source", "sink"
	sameLine := func(a, b FlowStep) bool { return a.FilePath == b.FilePath && a.Line == b.Line }

	const half = MaxFlowSteps / 2
	steps := []FlowStep{source}
	var tail []FlowStep // the last half-1 steps that don't fit the first half
	last := source
	for _, l := range locs[1 : len(locs)-1] {
		s, ok := flowStep(l, rootDir)
		if !ok || sameLine(s, last) {
			continue
		}
		s.Kind = "step"
		last = s
		if len(steps) < half {
			steps = append(steps, s)
			continue
		}
		if len(tail) == half-1 {
			tail = slices.Delete(tail, 0, 1)
		}
		tail = append(tail, s)
	}
	steps = append(steps, tail...)
	if len(steps) > 1 && sameLine(steps[len(steps)-1], sink) {
		steps = steps[:len(steps)-1]
	}
	return append(steps, sink)
}

// flowStep reads one location of a trace. The path goes through the same
// normalization as a finding's; one that isn't a file of the upload (outside
// the mount, or climbing out of it), or that can't be stored, is refused.
func flowStep(v any, rootDir string) (FlowStep, bool) {
	loc := at(v, "location", "physicalLocation")
	uri, _ := at(loc, "artifactLocation", "uri").(string)
	line := nonNegInt(at(loc, "region", "startLine"))
	if uri == "" || len(uri) > maxFlowURI || line == nil || *line == 0 {
		return FlowStep{}, false
	}
	if strings.HasPrefix(uri, "/") || strings.HasPrefix(uri, "file:") {
		if !strings.HasPrefix(fingerprint.NormPath(uri, "", false), "src/") {
			return FlowStep{}, false
		}
	}
	path := fingerprint.NormPath(uri, rootDir, true)
	if path == "" || !utf8.ValidString(path) || strings.ContainsFunc(path, unicode.IsControl) ||
		slices.Contains(strings.Split(path, "/"), "..") {
		return FlowStep{}, false
	}
	return FlowStep{FilePath: path, Line: *line}, true
}

func sortedUnique(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	slices.Sort(s)
	return slices.Compact(s)
}

// readLines returns lines start-ctx..end+ctx of root/rel, or "" if the file is
// missing or resolves outside root (e.g. via "../" or a symlink in the URI).
func readLines(root, rel string, start, end, ctx int) string {
	if root == "" || rel == "" {
		return ""
	}
	base, err := filepath.EvalSymlinks(root)
	if err != nil {
		return ""
	}
	base, _ = filepath.Abs(base)
	target, err := filepath.EvalSymlinks(filepath.Join(base, filepath.FromSlash(rel)))
	if err != nil || !strings.HasPrefix(target, base+string(filepath.Separator)) {
		return ""
	}
	st, err := os.Stat(target)
	if err != nil || !st.Mode().IsRegular() {
		return ""
	}
	fh, err := os.Open(target)
	if err != nil {
		return ""
	}
	defer fh.Close()

	lo, hi := max(1, start-ctx), end+ctx
	// Universal newlines (\n, \r\n, \r) like Python's text mode. Only bytes of
	// wanted lines are kept, and at most enough for MaxSnippet runes.
	const keepMax = MaxSnippet * utf8.UTFMax
	var lines []string
	var cur bytes.Buffer
	kept, pending := 0, false
	line := 1
	br := bufio.NewReader(fh)
	for line <= hi {
		b, err := br.ReadByte()
		if err != nil {
			break
		}
		if b != '\r' && b != '\n' {
			pending = true
			if line >= lo && kept < keepMax {
				cur.WriteByte(b)
				kept++
			}
			continue
		}
		if b == '\r' {
			if nb, err := br.ReadByte(); err == nil && nb != '\n' {
				_ = br.UnreadByte()
			}
		}
		if line >= lo {
			lines = append(lines, cur.String())
		}
		cur.Reset()
		pending = false
		line++
	}
	if pending && line >= lo && line <= hi {
		lines = append(lines, cur.String())
	}
	return truncRunes(replaceInvalidUTF8([]byte(strings.Join(lines, "\n"))), MaxSnippet)
}

// replaceInvalidUTF8 maps each invalid byte to U+FFFD, like Python's errors="replace".
func replaceInvalidUTF8(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	var sb strings.Builder
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		sb.WriteRune(r) // RuneError for an invalid byte
		b = b[size:]
	}
	return sb.String()
}

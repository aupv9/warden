package main

import (
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/domain/coverage"
)

// FuzzCommentBody renders a whole comment from hostile gate fields: the
// body stays under its cap and valid UTF-8, every table row keeps its cells,
// text is escaped (no live @mention, reference, HTML or link) and code spans
// stay closed. checkBody holds the per-line rules.
func FuzzCommentBody(f *testing.F) {
	for i, h := range hostile {
		f.Add(h, hostile[(i+1)%len(hostile)], hostile[(i+2)%len(hostile)], hostile[(i+3)%len(hostile)], h, uint8(i), i%2 == 0)
	}
	c := bodyClient()
	// Fixed ids, so a failing input reproduces exactly.
	c.o.org = uuid.MustParse("00000000-0000-4000-8000-000000000001")
	c.o.project = uuid.MustParse("00000000-0000-4000-8000-000000000002")
	f.Fuzz(func(t *testing.T, title, rule, path, pkgVersion, status string, n uint8, kev bool) {
		if len(title)+len(rule)+len(path)+len(pkgVersion)+len(status) > 16<<10 {
			return
		}
		line := 12
		g := gate{Status: status, Finished: n%7 != 0, FailOn: []string{"critical", "high", "medium", "low", "info", status}[n%6],
			FailOnKEV: kev, KEV: int(n), Counts: map[string]int{"critical": int(n), "high": 1}}
		if n%3 == 0 { // incomplete, with code no rule covers
			g.Complete = new(bool)
			g.IncompleteTools, g.runs = []string{rule, pkgVersion, "trivy"}, []toolRun{{Tool: rule, Status: status}}
			g.noRules = []coverage.Language{{Name: title, Files: 1}, {Name: path, Files: int(n)}}
		}
		if n%2 == 0 {
			g.IgnoreContext = []string{"test"}
			g.Ignored = []ignoredContext{{Context: "test", Counts: map[string]int{"critical": int(n), rule: 1}, KEV: 1}, {Context: title}}
		}
		for i := range int(n % 40) {
			is := issue{ID: uuid.NewSHA1(uuid.Nil, []byte{byte(i)}).String(), Key: title, Title: title + rule, Severity: rule,
				RuleID: rule, KEV: i%3 == 0, CodeContext: []string{"app", "test", path}[i%3]}
			if i%3 == 1 { // imported: the tool name is hostile too
				is.ExternalTool = &pkgVersion
			}
			if i%5 == 0 {
				is.ID = path // not a UUID: never a link
			}
			if i%2 == 0 {
				is.FilePath, is.StartLine = &path, &line
				if i%4 == 0 {
					is.FlowFrom = &place{pkgVersion, int(n) - 1}
				}
			} else {
				is.PackageName, is.PackageVersion = &path, &pkgVersion
			}
			g.Blocking = append(g.Blocking, is)
			if i%4 == 0 {
				g.BlockingNew = append(g.BlockingNew, is.ID)
			}
		}
		// The inline comment's text keeps its lines, whatever the fields hold.
		for _, is := range g.Blocking {
			l := strings.Split(c.inlineBody(is, uuid.Nil, "0011223344556677"), "\n")
			if n := len(l); n != 7 && n != 9 || !strings.HasPrefix(l[1], "**Warden: ") || !strings.HasPrefix(l[n-2], "Rule: ") {
				t.Fatalf("lines of the inline comment: %q", l)
			}
			checkEscapedText(t, l[3])
			checkCode(t, strings.TrimPrefix(l[len(l)-2], "Rule: "))
			if len(l) == 9 {
				from, ok1 := strings.CutPrefix(l[5], "The data comes in at ")
				from, ok2 := strings.CutSuffix(from, " and is used at "+mdPlace(*is.FilePath, *is.StartLine))
				if !ok1 || !ok2 {
					t.Fatalf("locations of the inline comment: %q", l[5])
				}
				checkCode(t, from)
			}
		}
		body := c.commentBody(g, uuid.NewSHA1(uuid.Nil, []byte(status)).String())
		checkBody(t, c, body)
		// Text rendered as Markdown never reaches the comment as a raw link
		// (in code spans, which the rule and location are, nothing is linked).
		for _, s := range []string{title, status} {
			if strings.Contains(s, "://") && len(s) > 12 && strings.Contains(body, s) {
				t.Fatalf("raw input %q in the body", s)
			}
		}
	})
}

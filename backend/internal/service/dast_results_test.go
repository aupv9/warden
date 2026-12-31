package service

import (
	"slices"
	"strings"
	"testing"

	"github.com/aupv9/warden/backend/internal/dast"
)

func TestRouteLiterals(t *testing.T) {
	for path, want := range map[string]string{
		"/":                          "",
		"":                           "",
		"/api":                       "",
		"/{id}":                      "",
		"/v1/{id}/x":                 "",
		"/users":                     "/users",
		"/api/v1/users/{id}/orders":  "/api/v1/users /orders",
		"/users/{id}/users/{id2}":    "/users",
		"//users///list/":            "/users/list",
		"/files/{name}.txt/download": "/files /download",
		"/a/b":                       "/a/b",
	} {
		if got := strings.Join(routeLiterals(path), " "); got != want {
			t.Errorf("%q: %q, want %q", path, got, want)
		}
	}
}

// Whatever path the scanned application made up, what is compared with code is
// plain, specific and bounded.
func FuzzRouteLiterals(f *testing.F) {
	f.Add("/api/v1/users/{id}/orders")
	f.Add("/%/_/{a}/\\x00/" + strings.Repeat("b/{c}/", 50))
	f.Fuzz(func(t *testing.T, path string) {
		got := routeLiterals(path)
		if len(got) > maxRoutes {
			t.Fatal(len(got))
		}
		squeezed := path
		for strings.Contains(squeezed, "//") {
			squeezed = strings.ReplaceAll(squeezed, "//", "/")
		}
		for i, g := range got {
			if slices.Contains(got[:i], g) || strings.ContainsAny(g, "{}") || !strings.HasPrefix(g, "/") ||
				len(g) < minRouteLen && strings.Count(g, "/") < minRouteSegments || !strings.Contains("/"+squeezed, g) {
				t.Fatalf("%q from %q", g, path)
			}
		}
	})
}

func TestDASTGateProblem(t *testing.T) {
	cut := dast.CutTime
	scan := func(status string, s *dast.Summary) Scan {
		return Scan{Kind: KindDast, Status: status, Dast: &ScanDast{Summary: s}}
	}
	for name, c := range map[string]struct {
		sc   Scan
		want string
	}{
		"other scan":  {Scan{Kind: "source", Status: "completed"}, ""},
		"clean":       {scan("completed", &dast.Summary{Endpoints: 5, MinEndpoints: 5}), ""},
		"cut":         {scan("partial", &dast.Summary{Truncated: &cut}), "truncated"},
		"signed out":  {scan("completed", &dast.Summary{Auth: dast.AuthLost}), "auth"},
		"too little":  {scan("completed", &dast.Summary{Endpoints: 4, MinEndpoints: 5}), "coverage"},
		"nothing":     {scan("completed", &dast.Summary{Requests: 9}), "coverage"},
		"unsure":      {scan("completed", &dast.Summary{Scenarios: []dast.ScenarioOutcome{{Result: dast.Inconclusive}}}), "inconclusive"},
		"tool failed": {scan("partial", &dast.Summary{Endpoints: 5, MinEndpoints: 5}), "tools"},
		"both":        {scan("partial", &dast.Summary{Auth: dast.AuthLost}), "auth"},
		"no summary":  {scan("completed", nil), "truncated"},
		"no dast":     {Scan{Kind: KindDast, Status: "partial"}, "truncated"},
		"running":     {scan("running", nil), ""},
		"failed":      {scan("failed", nil), ""},
		"not read":    {scan("completed", DecodeScanSummary([]byte(`{"requests":{}}`))), "truncated"},
		"read":        {scan("completed", DecodeScanSummary([]byte(`{"requests":1,"endpoints":1}`))), ""},
		"unknown cut": {scan("completed", DecodeScanSummary([]byte(`{"truncated":"new_reason"}`))), "truncated"},
	} {
		if got := dastGateProblem(c.sc); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

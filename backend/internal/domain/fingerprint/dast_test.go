package fingerprint

import "testing"

func TestDAST(t *testing.T) {
	base := DAST("zap", "40018", "(dast) shop", "GET", "/items/{id}", "q")
	if base != DAST("zap", "40018", "(dast) shop", "GET", "/items/{id}", "q") {
		t.Fatal("not stable")
	}
	seen := map[string]bool{base: true}
	for _, o := range [][6]string{
		{"nuclei", "40018", "(dast) shop", "GET", "/items/{id}", "q"},
		{"zap", "40012", "(dast) shop", "GET", "/items/{id}", "q"},
		{"zap", "40018", "(dast) shop2", "GET", "/items/{id}", "q"},
		{"zap", "40018", "(dast) shop", "POST", "/items/{id}", "q"},
		{"zap", "40018", "(dast) shop", "GET", "/items", "q"},
		{"zap", "40018", "(dast) shop", "GET", "/items/{id}", ""},
		// The target chooses paths and parameter names: a separator in one
		// must not make it another finding.
		{"zap", "40018", "(dast) shop", "GET", "/items/{id}|q", ""},
		{"zap", "40018", "(dast) shop", "GET", "/items/{id}", "|q"},
	} {
		fp := DAST(o[0], o[1], o[2], o[3], o[4], o[5])
		if seen[fp] {
			t.Errorf("%v collides", o)
		}
		seen[fp] = true
	}
	if base == Fingerprint("zap", "40018", "(dast) shop::GET /items/{id}", "", 0) {
		t.Error("the parameter takes no part")
	}
}

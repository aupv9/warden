// Package scenario parses, checks and runs business scenarios: rules of the
// business, written as data, that no scanner could guess.
package scenario

import "github.com/aupv9/warden/backend/internal/domain/severity"

// MaxBody bounds a scenario as submitted and as rendered.
const MaxBody = 64 << 10

// Problem is one reason a scenario is refused.
type Problem struct {
	Line, Column int // 1-based, 0 when unknown
	Message      string
}

// Info is what the API and the database need to know of a parsed scenario.
type Info struct {
	Key      string
	Title    string
	Severity severity.Severity
	CWE      []string
	Actors   []string // sorted, without dast.Anonymous
	Methods  []string // sorted
	Paths    []string // of its requests, with {captures}
	Asserts  []string
	// Canonical is the scenario rendered again from what was parsed; it is
	// what is stored and run, and parses to the same scenario.
	Canonical []byte
}

// Parse reads a scenario; problems is empty exactly when it is valid.
func Parse(body []byte) (Info, []Problem) {
	return Info{}, []Problem{{Message: errStub.Error()}}
}

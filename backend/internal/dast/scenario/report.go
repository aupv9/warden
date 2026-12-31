package scenario

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/aupv9/warden/backend/internal/dast"
)

// What the runner reads (/src/run.json) and writes (/out/scenario.json).

type runInput struct {
	Origin     dast.Origin `json:"origin"`
	ProxyAddr  string      `json:"proxy_addr"`
	ProxyToken string      `json:"proxy_token"`
	CAPEM      string      `json:"ca_pem"`
	Seconds    int         `json:"seconds"` // for everything, cleaning up included
	// More parallel requests than the target may get at once can't race.
	MaxConnections int           `json:"max_connections"`
	MaxRPS         int           `json:"max_rps"`
	Scenarios      []runScenario `json:"scenarios"`
}

type runScenario struct {
	Key     string `json:"key"`
	Version int    `json:"version"`
	Body    string `json:"body"`
}

type report struct {
	Scenarios []scenarioReport `json:"scenarios"`
}

// scenarioReport is the last round that ran: the one that broke the rule, if
// one did. What was asked for isn't repeated: the reader knows the scenario.
type scenarioReport struct {
	Key     string `json:"key"`
	Version int    `json:"version"`
	// Reason is why the result, or part of it, is inconclusive.
	Reason   string         `json:"reason"`
	Steps    []stepReport   `json:"steps"`   // of setup and steps, as far as they got
	Asserts  []assertReport `json:"asserts"` // every one, in the scenario's order
	Leftover []stepReport   `json:"leftover"`
}

type stepReport struct {
	ID     string `json:"id"`
	Status int    `json:"status"` // the last answer's, 0 without one
	Actual string `json:"actual"`
	OK     bool   `json:"ok"`
}

type assertReport struct {
	ID     string              `json:"id"`
	Result dast.ScenarioResult `json:"result"`
	Actual string              `json:"actual"`
}

// What was expected, for people. It names captures and never shows them.

func list(is []int) string {
	ss := make([]string, len(is))
	for i, n := range is {
		ss[i] = strconv.Itoa(n)
	}
	if n := len(ss); n > 1 {
		return strings.Join(ss[:n-1], ", ") + " or " + ss[n-1]
	}
	return strings.Join(ss, "")
}

var opWords = map[string]string{
	opEquals: "equals", opNotEquals: "doesn't equal", opLess: "is less than", opGreater: "is greater than",
	opAtMost: "is at most", opAtLeast: "is at least",
}

func (v value) source() string {
	switch v.kind {
	case 's':
		if n := v.text.whole(); n != "" {
			return "{" + n + "}"
		}
		return strconv.Quote(shorten(v.text.source(), 80))
	case 0:
		return "null"
	}
	return v.raw
}

func (c check) String() string {
	switch c.Op {
	case opExists:
		return shorten(c.Path, 80) + " exists"
	case opAbsent:
		return shorten(c.Path, 80) + " is absent"
	}
	return fmt.Sprintf("%s %s %s", shorten(c.Path, 80), opWords[c.Op], c.Want.source())
}

func (s step) expects(setup bool) string {
	var out []string
	switch {
	case s.Require != nil && len(s.Require.Status) > 0:
		out = append(out, "status "+list(s.Require.Status))
	case setup:
		out = append(out, "a 2xx status")
	}
	if s.Require != nil {
		for _, c := range s.Require.JSON {
			out = append(out, c.String())
		}
	}
	if len(out) == 0 {
		return "an answer"
	}
	return strings.Join(out, "; ")
}

func (a assertion) expects() string {
	switch {
	case a.JSON != nil:
		return a.JSON.String()
	case a.Excludes != "":
		return "the body doesn't contain {" + a.Excludes + "}"
	case a.Count != nil:
		return fmt.Sprintf("%s %d of the requests answered with status %s",
			strings.ReplaceAll(a.Count.Op, "_", " "), a.Count.N, list(a.Count.Status))
	case a.Compare != nil:
		return fmt.Sprintf("%s %s %s", a.Compare.Left.source(), opWords[a.Compare.Op], a.Compare.Right.source())
	}
	return "status " + list(a.Status)
}

// result sums a scenario's assertions up.
func result(as []dast.ScenarioResult) dast.ScenarioResult {
	switch {
	case slices.Contains(as, dast.Violated):
		return dast.Violated
	case len(as) == 0 || slices.Contains(as, dast.Inconclusive):
		return dast.Inconclusive
	}
	return dast.Passed
}

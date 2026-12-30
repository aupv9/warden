package rulepack

import (
	"slices"
	"strconv"
	"strings"

	"github.com/aupv9/warden/backend/internal/domain/severity"
)

// injectionCWEs: attacker-controlled input reaching an interpreter, a path, a
// parser or a server-side request. 73 (external control of a file name: Rails'
// send_file) is 22 by another name; 706 is upstream's label for require() of a
// request value, which loads code.
var injectionCWEs = []string{"22", "73", "77", "78", "79", "89", "90", "91", "94", "95", "502", "611", "643", "706", "917", "918", "943", "1336"}

// mislabeledInjections are injection rules whose upstream CWE is wrong: this one
// builds SQL from a Flask request and says CWE-704 (type conversion), which
// can't go in the list above (its nan-injection rules aren't severe).
var mislabeledInjections = []string{"python.flask.security.injection.tainted-sql-string"}

// noneAlgorithmRules find the same authentication bypass, a JWT accepted without
// a signature, as upstream's rules for Java and JavaScript, which score High.
// Upstream rates these two lower without a reason (Go's as LOW impact).
var noneAlgorithmRules = []string{
	"go.jwt-go.security.jwt-go-none-algorithm",
	"python.jwt.security.jwt-python-none-alg",
}

// highFloor is the bottom of the High band (severity.Opengrep).
const highFloor = 7.0

// ruleScore is the security-severity that a rule's impact, likelihood and
// confidence make, or "" when it doesn't state all three: Opengrep's level
// counts then.
func ruleScore(r *rule) string {
	s, ok := severity.RuleScore(r.metaOne("impact"), r.metaOne("likelihood"), r.metaOne("confidence"))
	if !ok {
		return ""
	}
	return formatScore(s)
}

// upstreamScore is ruleScore with a floor for injection. Upstream states a low
// or medium likelihood for many injection rules (csharp-sqli: HIGH impact, LOW
// likelihood), which alone would make them Medium and let them pass the default
// gate. But a taint rule has seen the untrusted value reach the sink, so when
// upstream itself calls the finding an ERROR and doesn't doubt the rule, it
// stays High. The floor gives back only what the rule's ERROR level gives
// without a score: it is the lowest High, never lifts a LOW-confidence rule,
// and a security-severity in the rule wins over it (see render). A rule of LOW
// impact is left alone too: upstream's avoid-sqlalchemy-text takes any built
// string as its source, so it has seen no untrusted value at all.
func upstreamScore(id string, r *rule) string {
	s, ok := severity.RuleScore(r.metaOne("impact"), r.metaOne("likelihood"), r.metaOne("confidence"))
	if !ok {
		return ""
	}
	injection := slices.Contains(mislabeledInjections, id) ||
		slices.ContainsFunc(r.cwes(), func(c string) bool { return slices.Contains(injectionCWEs, c) })
	injection = injection && r.taint && r.severity == "ERROR" && !strings.EqualFold(r.metaOne("impact"), "low")
	c := r.confidence()
	if (injection || slices.Contains(noneAlgorithmRules, id)) && (c == "high" || c == "medium") {
		s = max(s, highFloor)
	}
	return formatScore(s)
}

func formatScore(s float64) string { return strconv.FormatFloat(s, 'f', 1, 64) }

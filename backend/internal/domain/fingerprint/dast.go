package fingerprint

import "strings"

// DAST is the identity of a dynamic finding: the tool's rule, the target
// ("(dast) <key>"), the endpoint (method and path template) and the parameter
// or assertion. Payloads, query values and response text take no part, so two
// scans of one build agree. It is hashed like every other fingerprint, with
// "<target>::<METHOD> <path>" where a file path would be; "(dast)" keeps it
// apart from those. A "|" in a path or parameter, which the target chooses, is
// escaped: otherwise it could move the separator and make two findings one.
func DAST(tool, ruleID, target, method, path, param string) string {
	esc := func(s string) string { return strings.ReplaceAll(s, "|", "%7C") }
	return Fingerprint(tool, ruleID, target+"::"+method+" "+esc(path), esc(param), 0)
}

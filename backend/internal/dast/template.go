package dast

import (
	"regexp"
	"strings"
)

const maxTemplate = 1024

var (
	idSegment = regexp.MustCompile(`^(?:[0-9]+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{16,}|[0-9A-HJKMNP-TV-Z]{26})$`)
	param     = regexp.MustCompile(`^\{[A-Za-z0-9_.-]{1,64}\}$`)
)

// Template turns a request path into the endpoint it belongs to, so /users/1
// and /users/2 are one endpoint and one issue: the described API's template
// that matches with the most literal segments, or else id-like segments
// (numbers, UUIDs, long hex, ULIDs) as "{id}". The egress proxy, the report
// parsers and the scenario runner all name endpoints with it; they must agree
// or a fixed issue would never be proved fixed. The result is a valid
// issue.http_path: non-empty, at most 1024 bytes, no control characters.
func Template(p string, described []string) string {
	p, _, _ = strings.Cut(p, "?")
	segs := strings.Split(strings.Trim(p, "/"), "/")
	best, bestLiteral := "", -1
	for _, t := range described {
		ts := strings.Split(strings.Trim(t, "/"), "/")
		if len(ts) != len(segs) {
			continue
		}
		literal := 0
		for i, s := range ts {
			if param.MatchString(s) && segs[i] != "" {
				continue
			}
			if s != segs[i] {
				literal = -1
				break
			}
			literal++
		}
		if literal > bestLiteral || literal == bestLiteral && literal >= 0 && t < best {
			best, bestLiteral = t, literal
		}
	}
	if bestLiteral >= 0 {
		return clean(best)
	}
	for i, s := range segs {
		if idSegment.MatchString(s) {
			segs[i] = "{id}"
		}
	}
	return clean("/" + strings.Join(segs, "/"))
}

func clean(p string) string {
	p = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(p, ""))
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if len(p) > maxTemplate {
		p = strings.ToValidUTF8(p[:maxTemplate], "")
	}
	return p
}

package main

import (
	"strings"
	"testing"
)

func TestChoose(t *testing.T) {
	const ok = `id: some-id
info:
  name: X
  severity: high
  metadata:
    max-request: 1
  tags: config,exposure
http:
  - method: GET
    path:
      - "{{BaseURL}}/.git/config"
`
	raw := func(req string) string {
		return ok[:strings.Index(ok, "  - method")] + "  - raw:\n      - |\n        " + strings.ReplaceAll(req, "\n", "\n        ") + "\n"
	}
	for _, c := range []struct {
		name, dir, src string
		keep, passive  bool
	}{
		{"file", "exposures", ok, true, true},
		{"exploit", "vulnerabilities", ok, true, false},
		{"cve", "cves", ok, false, false},
		{"exploited cve", "cves", strings.Replace(ok, "exposure", "vkev", 1), true, false},
		{"post", "exposures", strings.Replace(ok, "GET", "POST", 1), true, false},
		{"delete", "exposures", strings.Replace(ok, "GET", "DELETE", 1), false, false},
		{"templated method", "exposures", strings.Replace(ok, "GET", `"{{m}}"`, 1), false, false},
		{"raw get", "exposures", raw("GET /a HTTP/1.1\nHost: {{Hostname}}"), true, true},
		{"raw post", "exposures", raw("POST /a HTTP/1.1\nHost: {{Hostname}}\n\na=b"), true, false},
		{"other site", "exposures", raw("GET http://169.254.169.254/ HTTP/1.1"), false, false},
		{"other site by path", "exposures", strings.Replace(ok, "{{BaseURL}}", "https://x.invalid", 1), false, false},
		{"other host", "exposures", raw("@Host: x.invalid\nGET / HTTP/1.1"), false, false},
		{"callback", "vulnerabilities", raw("GET /?u={{interactsh-url}} HTTP/1.1"), false, false},
		{"delay", "vulnerabilities", raw("GET /?u=SLEEP(5) HTTP/1.1"), false, false},
		{"new account", "vulnerabilities", raw("POST /addUser HTTP/1.1\n\nname=x"), false, false},
		{"write", "vulnerabilities", raw("GET /?x=file_put_contents('a') HTTP/1.1"), false, false},
		{"tag", "exposures", strings.Replace(ok, "exposure", "intrusive", 1), false, false},
		{"tag list", "exposures", strings.Replace(ok, "config,exposure", "[config, dos]", 1), false, false},
		{"info", "exposures", strings.Replace(ok, "high", "info", 1), false, false},
		{"id", "exposures", strings.Replace(ok, "some-id", "other", 1), false, false},
		{"code", "exposures", ok + "code:\n  - engine: [sh]\n", false, false},
		{"self-contained", "exposures", ok + "self-contained: true\n", false, false},
		{"unsafe", "exposures", ok + "    unsafe: true\n", false, false},
		{"word list", "exposures", ok + "    payloads:\n      p: helpers/x.txt\n", false, false},
		{"payloads", "exposures", ok + "    payloads:\n      p: [a, b]\n", true, true},
		{"endless", "exposures", strings.Replace(ok, "request: 1", "request: 1305", 1), false, false},
		{"broken", "exposures", "id: [", false, false},
	} {
		why, passive := choose(c.dir, "some-id.yaml", []byte(c.src))
		if (why == "") != c.keep || why == "" && passive != c.passive {
			t.Errorf("%s: %q, passive %v", c.name, why, passive)
		}
	}
}

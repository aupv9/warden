package rulepack

import (
	"regexp"
	"slices"
	"strings"
)

// Which of upstream's rules Warden ships. The lists are for the commit pinned
// in scanners/images.lock.json; a build reports the entries that no longer
// match anything, so a bump of the pin shows what to review here.

// upstreamDirs are the top-level directories taken from upstream. A directory
// in neither map is reported, not taken: a new one needs a look first, and
// "org" or "wdn" would land in a namespace that isn't upstream's.
var upstreamDirs = []string{
	"apex", "bash", "c", "clojure", "csharp", "dockerfile", "generic", "go", "html", "java",
	"javascript", "json", "kotlin", "ocaml", "php", "problem-based-packs", "python", "ruby",
	"rust", "scala", "solidity", "swift", "typescript", "yaml",
}

var skippedDirs = map[string]string{
	// 260 security rules for what Checkov's Terraform checks cover (it has
	// over 1,000), with severities curated in domain/severity.
	"terraform": "Checkov scans Terraform",
	"ai":        "no security rules: they detect the use of an AI library",
	"elixir":    "no security rules",
	"libsonnet": "helpers", "scripts": "helpers", "stats": "helpers", "trusted_python": "helpers",
}

// Why a rule isn't taken.
const (
	notSecurity  = "not a security rule"
	secretRule   = "finds secrets (Gitleaks' job)"
	checkovRule  = "Checkov has the same check"
	noisyRule    = "noise, or another rule finds the same"
	unusableRule = "unusable"
	repeatedRule = "id taken by another rule"
)

// Rules that match a credential's literal value. The finding's snippet would
// store it, and Opengrep's own message quotes it: only Gitleaks' output is
// redacted before it leaves the sandbox. Most say so in their metadata
// (secretCWEs, technology "secrets"); these don't.
var (
	secretCWEs  = []string{"259", "321", "798"}
	secretDirs  = []string{"generic/secrets/"}
	hardcodedRe = regexp.MustCompile(`(?i)hard-?coded?.*(auth|cred|jwt|key|passphrase|passport|passw|secret|token)|(auth|cred|jwt|key|passw|secret|token).*hard-?coded?`)
	secretRules = []string{
		"dockerfile.security.secret-in-build-arg",
		"ruby.rails.security.brakeman.check-rails-secret-yaml",
		"ruby.rails.security.brakeman.check-rails-session-secret-handling",
		"ruby.rails.security.brakeman.check-secrets",
	}
)

// checkovRules: Checkov reports the same problem in the same file. Checked
// with the pinned Checkov on a file with each problem; the value is its check.
// Rules it has no check for (APIService and kubeconfig TLS, compose files,
// most of GitHub Actions) stay.
var checkovRules = map[string]string{
	"dockerfile.security.last-user-is-root":                                             "CKV_DOCKER_8",
	"dockerfile.security.missing-user":                                                  "CKV_DOCKER_3",
	"dockerfile.security.missing-user-entrypoint":                                       "CKV_DOCKER_3",
	"dockerfile.security.no-sudo-in-dockerfile":                                         "CKV2_DOCKER_1",
	"json.aws.security.public-s3-bucket":                                                "CKV_AWS_53..56",
	"json.aws.security.wildcard-assume-role":                                            "CKV_AWS_60",
	"yaml.kubernetes.security.allow-privilege-escalation":                               "CKV_K8S_20",
	"yaml.kubernetes.security.allow-privilege-escalation-no-securitycontext":            "CKV_K8S_20",
	"yaml.kubernetes.security.allow-privilege-escalation-true":                          "CKV_K8S_20",
	"yaml.kubernetes.security.exposing-docker-socket-hostpath":                          "CKV_K8S_27",
	"yaml.kubernetes.security.hostipc-pod":                                              "CKV_K8S_18",
	"yaml.kubernetes.security.hostnetwork-pod":                                          "CKV_K8S_19",
	"yaml.kubernetes.security.hostpid-pod":                                              "CKV_K8S_17",
	"yaml.kubernetes.security.legacy-api-clusterrole-excessive-permissions":             "CKV_K8S_49",
	"yaml.kubernetes.security.privileged-container":                                     "CKV_K8S_16",
	"yaml.kubernetes.security.run-as-non-root":                                          "CKV_K8S_23",
	"yaml.kubernetes.security.run-as-non-root-container-level":                          "CKV_K8S_23",
	"yaml.kubernetes.security.run-as-non-root-container-level-missing-security-context": "CKV_K8S_23",
	"yaml.kubernetes.security.run-as-non-root-security-context-pod-level":               "CKV_K8S_23",
	"yaml.kubernetes.security.run-as-non-root-unsafe-value":                             "CKV_K8S_23",
	"yaml.kubernetes.security.seccomp-confinement-disabled":                             "CKV_K8S_31",
	"yaml.kubernetes.security.writable-filesystem-container":                            "CKV_K8S_22",
	"yaml.openapi.security.use-of-basic-authentication":                                 "CKV_OPENAPI_3",
}

// noisyRules are the only rules left out for what they find. Audit rules are
// noise only if they fail builds: scored LOW confidence they stay below High,
// and all of the pack's 1,000 rules together found 196 things in 2,301 files of
// 11 open-source applications in 9 languages (4 High, 26 Medium, 166 Low).
var noisyRules = map[string]string{
	// 43 of those 196, in 4 files: every "^" range in every package.json. The
	// lockfile pins the versions, and Trivy reads that.
	"json.npm.security.package-dependencies-check": "any version range in a package.json",
	// "new Socket(...)" with a telnet:// or ftp:// host; java.lang's
	// unencrypted-socket flags every "new Socket(...)".
	"problem-based-packs.insecure-transport.java-stdlib.socket-request": "java.lang.security.audit.crypto.unencrypted-socket",
}

// renamedRules gives upstream rules that share an id with others their own, by
// file. Opengrep doesn't run rules of one id side by side: with csharp's four
// ssrf rules in place, in four files or in one, only one HTTP client's calls
// were found. A rule not listed here whose id is taken is left out and reported.
var renamedRules = map[string]map[string]string{
	"csharp/lang/security/ssrf/http-client.yaml": {"ssrf": "ssrf-http-client"},
	"csharp/lang/security/ssrf/rest-client.yaml": {"ssrf": "ssrf-rest-client"},
	"csharp/lang/security/ssrf/web-client.yaml":  {"ssrf": "ssrf-web-client"},
	"csharp/lang/security/ssrf/web-request.yaml": {"ssrf": "ssrf-web-request"},
}

// skipUpstream returns why a rule of upstream's file isn't taken, or "".
func skipUpstream(file, fullID string, r *rule) string {
	switch {
	case !strings.Contains(file, "/security/") && r.metaOne("category") != "security":
		return notSecurity
	case isSecretRule(file, fullID, r):
		return secretRule
	case checkovRules[fullID] != "":
		return checkovRule
	case noisyRules[fullID] != "":
		return noisyRule
	}
	return ""
}

func isSecretRule(file, fullID string, r *rule) bool {
	return statesSecret(r) || slices.Contains(secretRules, fullID) || hardcodedRe.MatchString(r.id) ||
		slices.ContainsFunc(secretDirs, func(d string) bool { return strings.HasPrefix(file, d) })
}

// statesSecret: the rule's metadata says that it finds credentials in code.
func statesSecret(r *rule) bool {
	return slices.Contains(r.meta["technology"], "secrets") ||
		slices.ContainsFunc(r.cwes(), func(c string) bool { return slices.Contains(secretCWEs, c) })
}

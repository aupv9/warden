// Package tlscheck turns what the egress proxy saw of a target's TLS into
// findings. Scanners can't: they only ever see the proxy's certificate.
package tlscheck

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/engine"
	"github.com/aupv9/warden/backend/internal/dast/report"
	"github.com/aupv9/warden/backend/internal/domain/severity"
)

// Rule ids: a part of an issue's identity, so they never change.
const (
	Expired       = "tls.expired"
	Expiring      = "tls.expiring"
	NameMismatch  = "tls.name_mismatch"
	Untrusted     = "tls.untrusted"
	WeakKey       = "tls.weak_key"
	WeakSignature = "tls.weak_signature"
	OldVersion    = "tls.old_version"
)

// expiringIn: automatic renewal happens a month before the end, so two weeks
// before it something is broken.
const expiringIn = 14 * 24 * time.Hour

type rule struct {
	title, description, remediation, cwe string
	severity                             severity.Severity
}

var rules = map[string]rule{
	Expired: {"TLS certificate has expired", "Browsers and API clients refuse the connection, or people get used to ignoring the warning.",
		"Renew the certificate and automate its renewal.", "CWE-298", severity.High},
	Expiring: {"TLS certificate expires in less than 14 days", "Unless it is renewed, clients will soon refuse the connection.",
		"Renew the certificate and find out why automatic renewal hasn't.", "CWE-298", severity.Low},
	NameMismatch: {"TLS certificate is for another host name", "Clients can't tell this server from one that intercepts the connection.",
		"Use a certificate whose subject alternative names include the target's host name.", "CWE-297", severity.High},
	Untrusted: {"TLS certificate isn't trusted", "The certificate is self-signed, from an authority Warden doesn't know, or is served without its intermediate certificates. Clients that connect anyway accept anybody's certificate.",
		"Use a certificate from a trusted authority and serve the whole chain.", "CWE-295", severity.High},
	WeakKey: {"TLS certificate has a weak key", "RSA keys under 2048 bits and elliptic curve keys under 224 bits are within reach of an attacker with resources, who could then impersonate the server.",
		"Issue a new certificate with an RSA key of at least 2048 bits, or an ECDSA P-256 or Ed25519 key.", "CWE-326", severity.Medium},
	WeakSignature: {"TLS certificate has a weak signature", "The certificate is signed with MD5 or SHA-1, for which collisions can be made, so another certificate with the same signature is possible.",
		"Issue a new certificate signed with SHA-256 or better.", "CWE-328", severity.Medium},
	OldVersion: {"Server accepts TLS 1.0 or 1.1", "Both versions are deprecated (RFC 8996): they rely on SHA-1 and have known attacks.",
		"Accept only TLS 1.2 and 1.3.", "CWE-326", severity.Medium},
}

// Check returns findings for tool dast.ToolTLS, method GET and path "/". A nil
// info (plain http, or no connection) ran no rule.
func Check(origin dast.Origin, info *dast.TLSInfo, now time.Time) engine.Output {
	out := engine.Output{Rules: map[string]bool{}}
	if info == nil {
		return out
	}
	// The proxy reports the first thing wrong with a certificate, so a second
	// one can hide behind it. A rule whose answer isn't known didn't run.
	check := func(id string, known, bad bool, match string) {
		if !known {
			return
		}
		out.Rules[id] = true
		if !bad {
			return
		}
		r := rules[id]
		out.Findings = append(out.Findings, dast.Finding{
			Tool: dast.ToolTLS, RuleID: id, Title: r.title, Description: r.description, Remediation: r.remediation,
			Severity: r.severity, Confidence: dast.High, CWE: []string{r.cwe},
			Method: "GET", Path: "/", SiteWide: true, URLCount: 1,
			Evidence: &dast.Evidence{
				URL: origin.String() + "/", RequestHeaders: map[string]string{}, ResponseHeaders: map[string]string{},
				Match: match, Steps: []dast.StepEvidence{},
			},
		})
	}
	verify := info.VerifyError
	dated := !info.NotAfter.IsZero()
	expired := verify == "expired" || dated && !now.Before(info.NotAfter)
	until := "valid until " + info.NotAfter.UTC().Format(time.DateOnly)
	if !dated {
		until = "expired"
	}
	check(Expired, dated || verify != "", expired, until)
	check(Expiring, dated, !expired && info.NotAfter.Sub(now) < expiringIn, until)

	// Names are chosen by the server, or by whoever is in its place.
	line := func(s string) string { return report.Line(s, 300) }
	check(NameMismatch, verify == "" || verify == "name_mismatch", verify == "name_mismatch", "subject "+line(info.Subject))
	check(Untrusted, verify == "" || verify == "untrusted", verify == "untrusted", "issuer "+line(info.Issuer))

	weak, ok := map[string]int{"RSA": 2048, "ECDSA": 224, "Ed25519": 0}[info.KeyType]
	check(WeakKey, ok && info.KeyBits > 0, info.KeyBits < weak, fmt.Sprintf("%s, %d bits", info.KeyType, info.KeyBits))

	sig := strings.ToUpper(info.Signature)
	selfSigned := info.Subject != "" && info.Subject == info.Issuer // nobody relies on that signature
	check(WeakSignature, sig != "" && !strings.HasPrefix(sig, "UNKNOWN"),
		!selfSigned && slices.ContainsFunc(strings.Split(sig, "-"), func(p string) bool { return p == "MD2" || p == "MD5" || p == "SHA1" }),
		line(info.Signature))

	// A probe that was cut off says nothing.
	check(OldVersion, info.OldChecked || len(info.OldVersions) > 0, len(info.OldVersions) > 0, line("accepts "+strings.Join(info.OldVersions, ", ")))
	return out
}

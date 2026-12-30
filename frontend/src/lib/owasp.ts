// v0.8 wave 2: the OWASP Top 10 (2021). The server maps an issue's CWEs to these ids when it is
// read; the names here are only labels for the filter and the issue page.

export const OWASP_2021: { id: string; name: string }[] = [
  { id: "A01:2021", name: "Broken Access Control" },
  { id: "A02:2021", name: "Cryptographic Failures" },
  { id: "A03:2021", name: "Injection" },
  { id: "A04:2021", name: "Insecure Design" },
  { id: "A05:2021", name: "Security Misconfiguration" },
  { id: "A06:2021", name: "Vulnerable and Outdated Components" },
  { id: "A07:2021", name: "Identification and Authentication Failures" },
  { id: "A08:2021", name: "Software and Data Integrity Failures" },
  { id: "A09:2021", name: "Security Logging and Monitoring Failures" },
  { id: "A10:2021", name: "Server-Side Request Forgery (SSRF)" },
];

export function isOwaspId(v: string | null | undefined): v is string {
  return OWASP_2021.some((c) => c.id === v);
}

/** "A03:2021 Injection"; an id this list doesn't have is shown as it is (as text). */
export function owaspLabel(id: string): string {
  const c = OWASP_2021.find((x) => x.id === id);
  return c ? `${c.id} ${c.name}` : id;
}

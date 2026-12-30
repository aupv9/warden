// Dev-only: the v0.8 wave 2 parts of the mock API (compliance, upgrades), computed from the mock
// issues the way the server does it from the database. The CWE lists are cut down to the CWEs the
// fixtures use; the server has the full mappings. Like the server, a finding also counts under the
// CWE its scanner implies (secrets, vulnerable packages, misconfigurations).
import { SEVERITIES } from "../types";
import type { Compliance, ComplianceStandard, Issue, SeverityCounts, Upgrade } from "../types";
import { OWASP_2021 } from "../../lib/owasp";

const OWASP_CWES: Record<string, string[]> = {
  "A01:2021": ["CWE-22", "CWE-352"],
  "A02:2021": ["CWE-347"],
  "A03:2021": ["CWE-79", "CWE-89", "CWE-95"],
  "A04:2021": ["CWE-312"],
  "A05:2021": ["CWE-16"],
  "A06:2021": ["CWE-1035"],
  "A07:2021": ["CWE-798"],
  "A08:2021": ["CWE-502"],
  "A10:2021": ["CWE-918"],
};

const CWE_TOP: [string, string][] = [
  ["CWE-79", "Cross-site Scripting"],
  ["CWE-89", "SQL Injection"],
  ["CWE-352", "Cross-Site Request Forgery (CSRF)"],
  ["CWE-22", "Path Traversal"],
  ["CWE-78", "OS Command Injection"],
  ["CWE-502", "Deserialization of Untrusted Data"],
  ["CWE-918", "Server-Side Request Forgery (SSRF)"],
  ["CWE-798", "Use of Hard-coded Credentials"],
];

const PCI: [string, string, string[]][] = [
  ["6.2.4-injection", "Injection attacks", ["CWE-79", "CWE-89", "CWE-95"]],
  ["6.2.4-crypto", "Attacks on cryptography usage", ["CWE-347"]],
  ["6.2.4-access-control", "Attacks on access control", ["CWE-22", "CWE-352", "CWE-798"]],
  ["6.2.4-high-risk", "Attacks via any high-risk vulnerabilities", []],
];
/** Counts Critical and High issues whatever their CWE. */
const PCI_HIGH_RISK = "6.2.4-high-risk";

export const COMPLIANCE_STANDARDS = ["owasp-2021", "cwe-top25", "pci-dss-4"];

type Mapped = Pick<Issue, "cwe" | "tool" | "rule_id">;
function effectiveCwes(i: Mapped): string[] {
  const implied = i.tool === "gitleaks" ? "CWE-798" : i.tool === "checkov" ? "CWE-16" : i.tool === "trivy" && !i.rule_id.startsWith("license:") ? "CWE-1035" : null;
  return implied ? [...i.cwe, implied] : i.cwe;
}

export function owaspOf(i: Mapped): string[] {
  const cwes = effectiveCwes(i);
  return OWASP_2021.map((c) => c.id).filter((id) => OWASP_CWES[id]?.some((c) => cwes.includes(c)));
}

export function severityCounts(list: Issue[]): SeverityCounts {
  const c: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const i of list) c[i.severity] += 1;
  return c;
}

/** `active` is what the caller may see, in the project asked for. */
export function complianceOf(standard: ComplianceStandard, active: Issue[]): Compliance {
  const rows: [string, string, string[]][] =
    standard === "owasp-2021"
      ? OWASP_2021.map((c) => [c.id, c.name, OWASP_CWES[c.id] ?? []])
      : standard === "cwe-top25"
        ? CWE_TOP.map(([id, name]) => [id, name, [id]])
        : PCI;
  const meta = { "owasp-2021": ["OWASP Top 10", "2021"], "cwe-top25": ["CWE Top 25", "2024"], "pci-dss-4": ["PCI DSS", "4.0.1"] }[standard] as [string, string];
  const inRow = (i: Issue, [id, , cwes]: [string, string, string[]]) =>
    effectiveCwes(i).some((c) => cwes.includes(c)) || (id === PCI_HIGH_RISK && (i.severity === "critical" || i.severity === "high"));
  return {
    standard,
    name: meta[0],
    version: meta[1],
    categories: rows.map((r) => ({ id: r[0], name: r[1], open: severityCounts(active.filter((i) => inRow(i, r))) })),
    unmapped: severityCounts(active.filter((i) => !rows.some((r) => inRow(i, r)))),
  };
}

/** One row per (target, file, package, version) with an active vulnerability. `vulns` holds a
 *  project's active Trivy vulnerabilities. */
export function upgradesOf(vulns: Issue[]): Upgrade[] {
  const groups = new Map<string, Issue[]>();
  for (const i of vulns) {
    if (!i.package_name) continue;
    const key = JSON.stringify([i.target, i.file_path, i.package_name, i.package_version]);
    groups.set(key, [...(groups.get(key) ?? []), i]);
  }
  const newest = (vs: string[]) => [...vs].sort((a, b) => a.localeCompare(b, "en", { numeric: true })).pop() ?? null;
  const rows = [...groups.values()].map((list): Upgrade => {
    const first = list[0]!;
    const fixed = list.map((i) => i.fixed_version);
    return {
      package_name: first.package_name!,
      package_version: first.package_version ?? "",
      file_path: first.file_path ?? "",
      target: first.target,
      dependency: first.dependency,
      reachability: first.reachability,
      dependency_path: first.dependency_path,
      // The version that fixes every issue that has a fix (the server also compares versions properly).
      recommended_version: newest(fixed.filter((v) => v !== null)),
      kev: list.some((i) => i.kev),
      open: severityCounts(list),
      issue_ids: list.map((i) => i.id).slice(0, 50),
    };
  });
  const rank = (u: Upgrade) => SEVERITIES.findIndex((s) => u.open[s] > 0);
  return rows.sort((a, b) => rank(a) - rank(b) || Number(b.kev) - Number(a.kev) || a.package_name.localeCompare(b.package_name)).slice(0, 200);
}

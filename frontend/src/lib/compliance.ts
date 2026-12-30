import type { ComplianceStandard, SeverityCounts } from "../api/types";
import { SEVERITIES } from "../api/types";
import { DEFAULT_FILTERS, issueListHref } from "./issueFilters";
import { isOwaspId } from "./owasp";

// v0.8 wave 2: open issues per category of a standard. The page counts what Warden found; it is
// never a statement that anything complies.

export const STANDARDS: { id: ComplianceStandard; label: string }[] = [
  { id: "owasp-2021", label: "OWASP Top 10" },
  { id: "cwe-top25", label: "CWE Top 25" },
  { id: "pci-dss-4", label: "PCI DSS 4" },
];

export function parseStandard(v: string | null): ComplianceStandard {
  return STANDARDS.find((s) => s.id === v)?.id ?? "owasp-2021";
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export function parseProjectParam(v: string | null): string {
  return v && UUID_RE.test(v) ? v : "";
}

export function total(c: SeverityCounts): number {
  return SEVERITIES.reduce((n, s) => n + c[s], 0);
}

/** The issue list filtered to a category, or null when the list has no filter for the standard. */
export function categoryHref(orgId: string, standard: ComplianceStandard, id: string, project: string): string | null {
  if (standard !== "owasp-2021" || !isOwaspId(id)) return null;
  return issueListHref(orgId, { ...DEFAULT_FILTERS, owasp: id, project });
}

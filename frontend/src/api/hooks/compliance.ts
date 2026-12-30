import { useQuery } from "@tanstack/react-query";
import { api } from "../client";
import { qk } from "../keys";
import type { Compliance, ComplianceStandard, ItemList, Upgrade } from "../types";

// v0.8 wave 2: active issues per category of a standard, and the version each vulnerable package
// should move to.

const orgBase = (orgId: string) => `/orgs/${encodeURIComponent(orgId)}`;

/** GET /orgs/{org}/compliance: the projects the caller can see, or one of them. */
export function useCompliance(orgId: string, standard: ComplianceStandard, projectId: string | undefined) {
  const query = { standard, project_id: projectId || undefined };
  return useQuery({
    queryKey: qk.compliance(orgId, query),
    queryFn: ({ signal }) => api<Compliance>(`${orgBase(orgId)}/compliance`, { query, signal }),
  });
}

/** GET /orgs/{org}/projects/{p}/upgrades: at most 200, most severe first. */
export function useUpgrades(orgId: string, projectId: string) {
  return useQuery({
    queryKey: qk.upgrades(orgId, projectId),
    queryFn: ({ signal }) => api<ItemList<Upgrade>>(`${orgBase(orgId)}/projects/${encodeURIComponent(projectId)}/upgrades`, { signal }),
    select: (d) => d.items,
  });
}

import type { CodeContext, Confidence, DependencyKind, FlowStep, IssueSummary, Reachability } from "../api/types";

// v0.8 wave 2: what an issue says about itself beyond severity: how sure its rule is, and for a
// vulnerable package whether the project asks for it and whether its code imports it. Like KEV and
// EPSS these only rank: the UI never uses them to change, hide or close an issue.

export const CONFIDENCES: Confidence[] = ["high", "medium", "low"];
export const CONFIDENCE_LABELS: Record<Confidence, string> = { high: "High", medium: "Medium", low: "Low" };
export const DEPENDENCIES: DependencyKind[] = ["direct", "indirect"];
export const DEPENDENCY_LABELS: Record<DependencyKind, string> = { direct: "Direct", indirect: "Indirect" };
export const REACHABILITIES: Reachability[] = ["imported", "not_imported"];
// "Imported" alone means another tool's result everywhere else in the UI, so this says where.
export const REACHABILITY_LABELS: Record<Reachability, string> = { imported: "Imported in code", not_imported: "Not imported in code" };

export const CODE_CONTEXTS: CodeContext[] = ["app", "test", "vendored", "generated"];
export const CODE_CONTEXT_LABELS: Record<CodeContext, string> = { app: "Application code", test: "Test code", vendored: "Vendored code", generated: "Generated code" };
export const CODE_CONTEXT_MEANING: Record<CodeContext, string> = {
  app: "The project's own code, or code Warden couldn't place anywhere else.",
  test: "The path looks like tests, fixtures or examples.",
  vendored: "The path looks like a copy of someone else's code. Fix it by updating the copy.",
  generated: "The file is minified or says that a tool wrote it. Fix what it is generated from.",
};
export const CODE_CONTEXT_RANKS =
  "Warden goes by the path and the start of the file, so it can be wrong. This only helps decide what to fix first. It never changes the severity, the status or the SLA, and never hides or closes an issue.";

/** The word for a row: nothing for application code, or for a value this version doesn't know. */
export function contextLabel(c: string): string | null {
  return c !== "app" && Object.hasOwn(CODE_CONTEXT_LABELS, c) ? CODE_CONTEXT_LABELS[c as CodeContext] : null;
}

export const REACHABILITY_RANKS = "This only helps decide what to fix first. It never changes the severity, the status or the SLA, and never hides or closes an issue.";
export const REACHABILITY_MEANING: Record<Reachability, string> = {
  imported: "Warden found an import of this package in the project's own code. That doesn't prove the vulnerable part of it runs.",
  not_imported:
    "Warden found no import of this package in the project's own code. It is not a proof that you are safe: another dependency, a plugin, a build step or a dynamic import can still load it.",
};
export const REACHABILITY_UNKNOWN = "Warden can't tell for this package: its ecosystem or the kind of scan isn't covered.";

export const CONFIDENCE_MEANING: Record<Confidence, string> = {
  high: "The rule rarely reports something that isn't there.",
  medium: "The rule is sometimes wrong. Check the code before you plan work.",
  low: "The rule often reports code that turns out to be fine. Check it first; the severity assumes it is real.",
};

/** The row's one compact tag for a dependency: "Direct · in code", "Indirect · not imported".
 *  null when nothing is known. */
export function dependencyTag(i: Pick<IssueSummary, "dependency" | "reachability">): { short: string; long: string } | null {
  const short = [
    i.dependency && DEPENDENCY_LABELS[i.dependency],
    i.reachability && (i.reachability === "imported" ? "in code" : "not imported"),
  ].filter(Boolean) as string[];
  if (short.length === 0) return null;
  const long = [i.dependency && `${DEPENDENCY_LABELS[i.dependency]} dependency`, i.reachability && REACHABILITY_LABELS[i.reachability].toLowerCase()].filter(Boolean) as string[];
  const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
  return { short: cap(short.join(" · ")), long: cap(long.join(", ")) };
}

export const FLOW_LABELS: Record<FlowStep["kind"], string> = { source: "Source", step: "Step", sink: "Sink" };

/** Long paths open folded: the first and last steps say where the data comes from and where it
 *  ends. Returns how many steps in the middle to hide. */
export const FLOW_HEAD = 4;
export const FLOW_TAIL = 3;
export const FLOW_MAX = 10;
export function foldedSteps(total: number): number {
  return total > FLOW_MAX ? total - FLOW_HEAD - FLOW_TAIL : 0;
}

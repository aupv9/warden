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

/** Consecutive steps in one file, [start, end). `back`: the path was in this file before. */
export interface FlowRun {
  path: string;
  start: number;
  end: number;
  back: boolean;
}

/** The path cut where it moves to another file: which files it goes through, in order. */
export function flowRuns(flow: readonly FlowStep[]): FlowRun[] {
  const runs: FlowRun[] = [];
  const seen = new Set<string>();
  flow.forEach((f, i) => {
    const last = runs.at(-1);
    if (last?.path === f.file_path) last.end = i + 1;
    else runs.push({ path: f.file_path, start: i, end: i + 1, back: seen.has(f.file_path) });
    seen.add(f.file_path);
  });
  return runs;
}

/** Steps [from, to) that a long path hides until asked. `files` > 0: whole files, that many. */
export interface FlowGap {
  from: number;
  to: number;
  files: number;
}

/** A path of up to this many steps shows them all. */
export const FLOW_MAX = 10;
/** More changes of file than this fold too: the first and last files say where the data comes from
 *  and where it ends. */
export const FLOW_RUNS_MAX = 6;
const RUNS_HEAD = 3;
const RUNS_TAIL = 2;

/** What a long path hides at first. In a file that shows, never the step where the path enters or
 *  leaves it; so every change of file is either visible or named by the gap that hides it. */
export function flowGaps(flow: readonly FlowStep[]): FlowGap[] {
  if (flow.length <= FLOW_MAX) return [];
  const runs = flowRuns(flow);
  const folded = runs.length > FLOW_RUNS_MAX ? runs.slice(RUNS_HEAD, -RUNS_TAIL) : [];
  const shown = runs.filter((r) => !folded.includes(r));
  // One file: only its steps tell the story, so more of them stay.
  const [head, tail] = shown.length === 1 ? [4, 3] : shown.length === 2 ? [2, 2] : [1, 1];
  const gaps: FlowGap[] = shown
    .map((r) => ({ from: r.start + head, to: r.end - tail, files: 0 }))
    .filter((g) => g.to - g.from > 1); // a button for one step saves nothing
  if (folded.length > 0) {
    gaps.push({ from: folded[0]!.start, to: folded.at(-1)!.end, files: new Set(folded.map((r) => r.path)).size });
  }
  return gaps.sort((a, b) => a.from - b.from);
}

import type { CoverageLanguage, CoverageReason, CoverageSkip, Scan, ScanCoverage, Tool, ToolStatus } from "../api/types";
import { scanToolLabel } from "./imports";
import { plural } from "./text";

// v0.8 wave 2: what a scan looked at and what it left out (scan.coverage), so that "no findings"
// can be told apart from "not scanned". Two different things are said:
//  - incomplete: a selected scanner didn't finish. Its results are missing, the CI gate fails.
//  - gaps: every scanner finished, but some code got less than it looks like (a language without
//    rules, files a scanner couldn't read). The gate doesn't look at these.
// Neither is ever shown in green.

interface ReasonText {
  title: string;
  /** What it means, in plain words. */
  detail: string;
  /** What `count` counts. */
  noun: [one: string, many: string];
  /** Code that should have been analyzed and wasn't; the others are left out on purpose. */
  gap: boolean;
}

export const REASONS: Record<CoverageReason, ReasonText> = {
  parse_error: {
    title: "Only partly analyzed",
    detail: "The scanner couldn't read some of the syntax, so parts of these files were skipped.",
    noun: ["file", "files"],
    gap: true,
  },
  timeout: {
    title: "Ran out of time",
    detail: "A rule hit its time limit on these files, so its results for them are missing.",
    noun: ["file", "files"],
    gap: true,
  },
  limited: {
    title: "Shorter analysis",
    detail: "Minified, bundled, very large or very slow files. The scanner spent less time on them, so some results for them may be missing.",
    noun: ["file", "files"],
    gap: true,
  },
  too_large: {
    title: "Too large for the scanner",
    detail: "Over the scanner's file size limit, so not analyzed.",
    noun: ["file", "files"],
    gap: true,
  },
  tool_error: {
    title: "Scanner errors",
    detail: "The scanner reported an error on these files.",
    noun: ["file", "files"],
    gap: true,
  },
  unresolved_dependencies: {
    title: "No lockfile",
    detail: "Without a lockfile only the dependencies the manifest names are checked, not the ones they bring in. Commit the lockfile to include them.",
    noun: ["manifest", "manifests"],
    gap: true,
  },
  duplicate: {
    title: "Same name twice",
    detail: "The archive had a second entry with the same name. Only one of them was scanned.",
    noun: ["entry", "entries"],
    gap: true,
  },
  excluded_dir: {
    title: "Dependency and build folders",
    detail: "Folders such as node_modules, vendor, dist or .git are left out before the scan. Dependencies are checked from lockfiles instead.",
    noun: ["file", "files"],
    gap: false,
  },
  nested_archive: {
    title: "Archives inside the upload",
    detail: "Kept, but Warden doesn't open them, so what they contain wasn't scanned.",
    noun: ["archive", "archives"],
    gap: false,
  },
  large_binary: {
    title: "Large binary files",
    detail: "Left out before the scan: there is no source code in them to analyze.",
    noun: ["file", "files"],
    gap: false,
  },
  not_regular: {
    title: "Links and special files",
    detail: "Symlinks and devices are never followed or unpacked.",
    noun: ["entry", "entries"],
    gap: false,
  },
};

const ORDER = Object.keys(REASONS) as CoverageReason[];

/** A reason this version doesn't know (a newer server) still shows, and counts as a gap. */
export function reasonText(reason: string): ReasonText {
  return Object.hasOwn(REASONS, reason)
    ? REASONS[reason as CoverageReason]
    : { title: "Left out for another reason", detail: "This version of the page doesn't know why.", noun: ["file", "files"], gap: true };
}

export interface SkipGroup {
  reason: string;
  text: ReasonText;
  /** Per scanner ("" = the upload check). Counts of two scanners may be the same files, so they
   *  are never added up. */
  tools: CoverageSkip[];
}

export function groupSkips(skipped: readonly CoverageSkip[]): SkipGroup[] {
  const by = new Map<string, SkipGroup>();
  for (const s of skipped) {
    if (s.count <= 0) continue;
    const g = by.get(s.reason) ?? { reason: s.reason, text: reasonText(s.reason), tools: [] };
    g.tools.push(s);
    by.set(s.reason, g);
  }
  const rank = (r: string) => {
    const i = ORDER.indexOf(r as CoverageReason);
    return i < 0 ? -1 : i;
  };
  return [...by.values()].sort((a, b) => rank(a.reason) - rank(b.reason));
}

export function skipCountText(s: CoverageSkip, text: ReasonText): string {
  return plural(s.count, text.noun[0], text.noun[1]);
}

/** Languages without rules first, then by files. */
export function sortLanguages(languages: readonly CoverageLanguage[]): CoverageLanguage[] {
  return [...languages].sort((a, b) => Number(a.rules > 0) - Number(b.rules > 0) || b.files - a.files || a.name.localeCompare(b.name));
}

export function isFinished(s: Pick<Scan, "status">): boolean {
  return s.status === "completed" || s.status === "partial";
}

/** The selected scanners whose run didn't succeed, for a finished scan. A list without
 *  `tool_runs` can't say (the status can: `partial`). */
export function incompleteTools(s: Pick<Scan, "status" | "tools" | "tool_runs">): { tool: Tool; status: ToolStatus | null }[] {
  if (!isFinished(s) || !s.tool_runs) return [];
  const runs = s.tool_runs;
  return s.tools
    .map((tool) => ({ tool, status: runs.find((r) => r.tool === tool)?.status ?? null }))
    .filter((r) => r.status !== "succeeded");
}

const TOOL_STATUS_WORDS: Partial<Record<ToolStatus, string>> = { timeout: "timed out", failed: "failed", skipped: "was skipped" };

/** "Trivy timed out", "Checkov didn't run" */
export function incompleteText(s: Pick<Scan, "import">, r: { tool: Tool; status: ToolStatus | null }): string {
  return `${scanToolLabel(s, r.tool)} ${(r.status && TOOL_STATUS_WORDS[r.status]) ?? "didn't run"}`;
}

/** Whether this scan's code went through Opengrep, i.e. whether "0 rules" means anything. */
export function ranSast(s: Pick<Scan, "kind" | "tools">): boolean {
  return s.kind === "source" && s.tools.includes("opengrep");
}

/** The languages Joern reads, by Opengrep's names for them. */
const FLOW_LANGUAGES = ["Java", "Kotlin", "Python"];

/** Whether Joern was selected: then the page says how far it followed the data. */
export function ranFlow(s: Pick<Scan, "kind" | "tools">): boolean {
  return s.kind === "source" && s.tools.includes("joern");
}

/** How many of a language's files Joern followed data through. The server has no number for a
 *  language Joern didn't finish, though it may have found flaws there: never say "none". */
export function flowFilesText(l: CoverageLanguage): string {
  const n = l.flow_files ?? 0;
  if (n > 0) return n.toLocaleString("en-US");
  return FLOW_LANGUAGES.some((x) => x.toLowerCase() === l.name.toLowerCase()) ? "not fully" : "not read";
}

/** Joern didn't read some files to the end. That matters beyond them: a path that passes through
 *  one is lost wherever it starts or ends. */
export function flowGapNote(c: ScanCoverage): boolean {
  return groupSkips(c.skipped).some((g) => g.text.gap && g.tools.some((t) => t.tool === "joern"));
}

/** Every gap in words. Empty when none was recorded (or no coverage: see the caller). */
export function coverageGaps(s: Pick<Scan, "kind" | "tools">, c: ScanCoverage): string[] {
  const gaps: string[] = [];
  if (c.files === 0 && s.kind === "source") gaps.push("no files were scanned");
  if (ranSast(s)) {
    const none = c.languages.filter((l) => l.rules === 0).length;
    if (none > 0) gaps.push(`${plural(none, "language")} without SAST rules`);
  }
  if (c.rule_errors > 0) gaps.push(`${plural(c.rule_errors, "rule")} didn't load`);
  for (const g of groupSkips(c.skipped)) if (g.text.gap) gaps.push(g.text.title.toLowerCase());
  return gaps;
}

export type ScanHealth = "incomplete" | "gaps" | "ok" | "unknown";

/** How a finished scan may be shown. Only "ok" (and, for scans that recorded no coverage,
 *  "unknown") may use the green mark. null: not finished. */
export function scanHealth(s: Scan): ScanHealth | null {
  if (!isFinished(s)) return null;
  if (s.status === "partial" || incompleteTools(s).length > 0) return "incomplete";
  if (!s.coverage) return "unknown";
  return coverageGaps(s, s.coverage).length > 0 ? "gaps" : "ok";
}

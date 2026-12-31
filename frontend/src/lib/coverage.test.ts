import { describe, expect, it } from "vitest";
import type { Scan, ScanCoverage } from "../api/types";
import { coverageGaps, flowFilesText, flowGapNote, groupSkips, incompleteText, incompleteTools, reasonText, scanHealth, sortLanguages } from "./coverage";

const clean: ScanCoverage = { files: 10, skipped: [], languages: [{ name: "Go", files: 10, rules: 5 }], rule_errors: 0 };
const run = (tool: "gitleaks" | "opengrep" | "trivy", status: "succeeded" | "failed" | "timeout" | "skipped") => ({ tool, tool_version: "1", status, findings_count: 0, duration_ms: 1, error: null });
const scan = (o: Partial<Scan>): Scan =>
  ({ status: "completed", kind: "source", tools: ["gitleaks", "opengrep"], tool_runs: [run("gitleaks", "succeeded"), run("opengrep", "succeeded")], coverage: clean, import: null, ...o }) as Scan;

describe("scanHealth: only a complete scan without gaps is ok", () => {
  it.each([
    ["everything ran", {}, "ok"],
    ["no coverage recorded", { coverage: null }, "unknown"],
    ["partial", { status: "partial" }, "incomplete"],
    ["completed, but a scanner was skipped", { tool_runs: [run("gitleaks", "succeeded"), run("opengrep", "skipped")] }, "incomplete"],
    ["completed, but a selected scanner has no run", { tool_runs: [run("gitleaks", "succeeded")] }, "incomplete"],
    ["incomplete wins over missing coverage", { status: "partial", coverage: null }, "incomplete"],
    ["a language without rules", { coverage: { ...clean, languages: [{ name: "Dart", files: 1, rules: 0 }] } }, "gaps"],
    ["a rule that didn't load", { coverage: { ...clean, rule_errors: 1 } }, "gaps"],
    ["no files", { coverage: { ...clean, files: 0, languages: [] } }, "gaps"],
    ["a file the scanner couldn't read", { coverage: { ...clean, skipped: [{ tool: "opengrep", reason: "parse_error", count: 1, examples: [] }] } }, "gaps"],
    ["minified files with a shorter analysis", { coverage: { ...clean, skipped: [{ tool: "opengrep", reason: "limited", count: 1, examples: [] }] } }, "gaps"],
    ["a reason a newer server added", { coverage: { ...clean, skipped: [{ tool: "opengrep", reason: "quota", count: 1, examples: [] }] } }, "gaps"],
    ["only dependency folders left out", { coverage: { ...clean, skipped: [{ tool: "", reason: "excluded_dir", count: 9, examples: [] }] } }, "ok"],
  ] as [string, Partial<Scan>, string][])("%s", (_name, o, want) => {
    expect(scanHealth(scan(o))).toBe(want);
  });

  it("says nothing before a scan has finished", () => {
    for (const status of ["pending_upload", "queued", "running", "failed", "cancelled"] as const) expect(scanHealth(scan({ status }))).toBeNull();
  });
});

describe("coverage in words", () => {
  it("0 rules isn't a gap for a language when Opengrep didn't run", () => {
    const c = { ...clean, languages: [{ name: "Go", files: 3, rules: 0 }] };
    expect(coverageGaps({ kind: "source", tools: ["gitleaks"] }, c)).toEqual([]);
    expect(coverageGaps({ kind: "source", tools: ["opengrep"] }, c)).toEqual(["1 language without SAST rules"]);
  });

  it("says how far Joern got, and that a file it didn't read matters beyond itself", () => {
    expect(flowFilesText({ name: "Java", files: 1200, rules: 9, flow_files: 1200 })).toBe("1,200");
    expect(flowFilesText({ name: "Kotlin", files: 3, rules: 9 })).toBe("not fully");
    expect(flowFilesText({ name: "Python", files: 3, rules: 9, flow_files: 0 })).toBe("not fully");
    expect(flowFilesText({ name: "Go", files: 3, rules: 9, flow_files: 0 })).toBe("not read");
    const skip = (tool: string, reason: string, count = 1) => ({ ...clean, skipped: [{ tool, reason: reason as never, count, examples: [] }] });
    expect(flowGapNote(skip("joern", "timeout"))).toBe(true);
    for (const c of [clean, skip("opengrep", "timeout"), skip("joern", "timeout", 0), skip("joern", "excluded_dir")]) expect(flowGapNote(c)).toBe(false);
  });

  it("names the scanners that didn't finish", () => {
    const s = scan({ status: "partial", tools: ["gitleaks", "opengrep", "trivy"], tool_runs: [run("gitleaks", "failed"), run("opengrep", "timeout")] });
    expect(incompleteTools(s).map((r) => incompleteText(s, r))).toEqual(["Gitleaks failed", "Opengrep timed out", "Trivy didn't run"]);
    expect(incompleteTools(scan({ tool_runs: undefined }))).toEqual([]);
  });

  it("groups by reason, keeps scanners apart and drops empty counts", () => {
    const g = groupSkips([
      { tool: "", reason: "excluded_dir", count: 4, examples: [] },
      { tool: "opengrep", reason: "parse_error", count: 2, examples: [] },
      { tool: "checkov", reason: "parse_error", count: 1, examples: [] },
      { tool: "trivy", reason: "timeout", count: 0, examples: [] },
    ]);
    expect(g.map((x) => [x.reason, x.tools.length])).toEqual([
      ["parse_error", 2],
      ["excluded_dir", 1],
    ]);
    // Object.prototype members aren't reasons.
    expect(reasonText("constructor").gap).toBe(true);
    expect(reasonText("constructor").title).toBe("Left out for another reason");
  });

  it("puts languages without rules first", () => {
    const l = (name: string, files: number, rules: number) => ({ name, files, rules });
    expect(sortLanguages([l("Go", 9, 1), l("Lua", 1, 0), l("TS", 99, 3), l("Dart", 5, 0)]).map((x) => x.name)).toEqual(["Dart", "Lua", "TS", "Go"]);
  });
});

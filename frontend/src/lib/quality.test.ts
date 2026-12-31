import { describe, expect, it } from "vitest";
import { categoryHref, parseProjectParam, parseStandard } from "./compliance";
import { DEFAULT_FILTERS, applyView, describeFilters, parseIssueFilters, qualityQuery, toggleConfidence } from "./issueFilters";
import { isOwaspId, owaspLabel } from "./owasp";
import { contextLabel, dependencyTag, flowGaps, flowRuns } from "./quality";
import { visibleText } from "./text";

describe("v0.8 wave 2 issue filters", () => {
  it("drops values from the URL that aren't in the contract", () => {
    const f = parseIssueFilters(new URLSearchParams("confidence=high&confidence=certain&owasp=A03:2017&dependency=both&reachability=yes"));
    expect(f).toEqual({ ...DEFAULT_FILTERS, confidence: ["high"] });
    expect(parseIssueFilters(new URLSearchParams("owasp=constructor")).owasp).toBe("");
  });

  it("are kept by a saved view and go to its counts, so both agree", () => {
    const f = { ...DEFAULT_FILTERS, confidence: ["low" as const], owasp: "A03:2021", dependency: "direct" as const, reachability: "imported" as const, tool: "trivy" as const };
    const v = applyView(f, "past_sla");
    expect(v).toEqual({ ...f, tool: "", pastSla: true });
    expect(qualityQuery(v)).toEqual({ confidence: ["low"], owasp: "A03:2021", dependency: "direct", reachability: "imported" });
    expect(qualityQuery(DEFAULT_FILTERS)).toEqual({ confidence: undefined, owasp: undefined, dependency: undefined, reachability: undefined });
  });

  it("toggles confidence in a fixed order and says the filters in words", () => {
    const f = toggleConfidence(toggleConfidence(DEFAULT_FILTERS, "low"), "high");
    expect(f.confidence).toEqual(["high", "low"]);
    expect(toggleConfidence(f, "high").confidence).toEqual(["low"]);
    const words = describeFilters({ ...f, owasp: "A03:2021", dependency: "indirect", reachability: "not_imported" }, {}).join(", ");
    for (const w of ["High confidence", "A03:2021 Injection", "Indirect dependencies", "Not imported in code"]) expect(words).toContain(w);
  });
});

describe("compliance links", () => {
  const org = "org-1";
  it("only OWASP categories the issue list knows become links", () => {
    expect(categoryHref(org, "owasp-2021", "A03:2021", "")).toBe("/orgs/org-1/issues?owasp=A03%3A2021");
    expect(categoryHref(org, "owasp-2021", "A99:2021", "")).toBeNull();
    expect(categoryHref(org, "cwe-top25", "CWE-79", "")).toBeNull();
    expect(categoryHref(org, "pci-dss-4", "A03:2021", "")).toBeNull();
  });
  it("falls back on unknown URL values", () => {
    expect(parseStandard("iso-27001")).toBe("owasp-2021");
    expect(parseStandard("cwe-top25")).toBe("cwe-top25");
    expect(parseProjectParam("../x")).toBe("");
  });
  it("owaspLabel leaves an unknown id as it is", () => {
    expect(isOwaspId("A01:2021")).toBe(true);
    expect(owaspLabel("A99:2021")).toBe("A99:2021");
  });
});

describe("quality helpers", () => {
  it("dependencyTag says only what is known", () => {
    expect(dependencyTag({ dependency: null, reachability: null })).toBeNull();
    expect(dependencyTag({ dependency: "direct", reachability: null })).toEqual({ short: "Direct", long: "Direct dependency" });
    expect(dependencyTag({ dependency: "indirect", reachability: "not_imported" })).toEqual({
      short: "Indirect · not imported",
      long: "Indirect dependency, not imported in code",
    });
  });
  // "a a b" is a path of three steps: two in file a, then one in b.
  const path = (s: string) => s.split(" ").map((file_path, i, all) => ({ kind: i === 0 ? ("source" as const) : i === all.length - 1 ? ("sink" as const) : ("step" as const), file_path, line: i + 1 }));
  const times = (f: string, n: number) => Array.from({ length: n }, () => f).join(" ");

  it("a data flow is cut where it moves to another file, also when it comes back", () => {
    expect(flowRuns([])).toEqual([]);
    expect(flowRuns(path("a a b a"))).toEqual([
      { path: "a", start: 0, end: 2, back: false },
      { path: "b", start: 2, end: 3, back: false },
      { path: "a", start: 3, end: 4, back: true },
    ]);
  });
  it("folds only long paths, and never by one step", () => {
    expect(flowGaps([])).toEqual([]);
    expect(flowGaps(path(times("a", 10)))).toEqual([]);
    expect(flowGaps(path(times("a", 14)))).toEqual([{ from: 4, to: 11, files: 0 }]);
    expect(flowGaps(path(`${times("a", 3)} ${times("b", 3)} ${times("c", 3)} ${times("d", 3)}`))).toEqual([]);
  });
  it("50 steps: where the path enters and leaves a file always shows, or the gap counts the file", () => {
    // Four files, 50 steps: the middle of each folds.
    expect(flowGaps(path(`${times("a", 2)} ${times("b", 20)} ${times("a", 20)} ${times("c", 8)}`))).toEqual([
      { from: 3, to: 21, files: 0 },
      { from: 23, to: 41, files: 0 },
      { from: 43, to: 49, files: 0 },
    ]);
    // Back and forth between two files: whole files fold, each counted once.
    expect(flowGaps(path(times("a b", 25)))).toEqual([{ from: 3, to: 48, files: 2 }]);
    for (const p of [times("a", 50), times("a b", 25), `${times("a", 25)} ${times("b", 25)}`, times("a a a a a b b b b c c", 4)]) {
      const flow = path(p);
      const gaps = flowGaps(flow);
      const hidden = gaps.reduce((n, g) => n + g.to - g.from, 0);
      expect(flow.length - hidden + gaps.length).toBeLessThanOrEqual(18);
      expect(gaps.every((g, i) => g.from > 0 && g.to < flow.length && g.to - g.from > 1 && (i === 0 || g.from >= gaps[i - 1]!.to))).toBe(true);
      for (const g of gaps.filter((x) => x.files === 0)) expect(new Set(flow.slice(g.from - 1, g.to + 1).map((f) => f.file_path)).size).toBe(1);
    }
  });
  it("visibleText shows direction overrides, zero-width and control characters", () => {
    expect(visibleText("a\u202Eb\u200Bc\u0007d\u2066e\u2028f")).toBe("a\uFFFDb\uFFFDc\uFFFDd\uFFFDe\uFFFDf");
    expect(visibleText("src/été/日本.ts")).toBe("src/été/日本.ts");
  });
});

describe("code context", () => {
  it("says nothing about application code or a value it doesn't know", () => {
    expect(contextLabel("test")).toBe("Test code");
    for (const c of ["app", "docs", "constructor", ""]) expect(contextLabel(c)).toBeNull();
  });
});

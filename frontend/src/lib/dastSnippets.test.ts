import { describe, expect, it } from "vitest";
import { githubDastSnippet, gitlabDastSnippet } from "./dastSnippets";

const P = { url: "https://warden.example", orgId: "o-1", projectId: "p-1", target: "web", profile: "passive" as const };

describe("CI snippets for dynamic scans", () => {
  it("name the target and never hold a token", () => {
    for (const s of [githubDastSnippet(P), gitlabDastSnippet(P)]) {
      expect(s).toContain("--target web --profile passive");
      expect(s).toContain("--fail-on high --timeout 90m");
      expect(s).toContain("scope dast:run");
      expect(s).not.toMatch(/wdn_|--token|--comment auto/);
    }
    expect(githubDastSnippet(P)).toContain('exec "$RUNNER_TEMP/warden" dast');
    expect(githubDastSnippet(P)).toContain("gh attestation verify");
    expect(gitlabDastSnippet(P)).toContain("sha256sum -c -");
  });

  it("wait longer than the target allows a scan to run, one scan at a time", () => {
    const s = githubDastSnippet({ ...P, maxMinutes: 120, comment: true, failOn: "critical" });
    expect(s).toContain("--fail-on critical --timeout 150m");
    expect(s).toContain("timeout-minutes: 160");
    expect(s).toContain("group: warden-dast-web");
    expect(s).toContain("--comment auto");
    expect(s).toContain("pull-requests: write");
    expect(gitlabDastSnippet({ ...P, comment: true })).toContain("resource_group: warden-dast-web");
  });
});

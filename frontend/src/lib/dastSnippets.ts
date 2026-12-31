// CI snippets for dynamic scans: `warden dast` (backend/cmd/warden/dast.go) after a deployment.
// The target, its scope, credentials and approval stay in Warden; the job only names the target.
import { CLI_VERSION, githubInstallCli, gitlabInstall } from "./ciSnippets";

export interface DastSnippetParams {
  url: string;
  orgId: string;
  projectId: string;
  /** The target's key. */
  target: string;
  profile: "passive" | "api" | "full" | "scenario";
  failOn?: "critical" | "high" | "medium" | "low";
  comment?: boolean;
  /** The target's max_minutes: the job may run that long, plus queueing. */
  maxMinutes?: number;
}

function dastArgs(p: DastSnippetParams): string[] {
  return [
    `--url ${p.url}`,
    `--org ${p.orgId}`,
    `--project ${p.projectId}`,
    `--target ${p.target} --profile ${p.profile}`,
    `--fail-on ${p.failOn ?? "high"} --timeout ${minutes(p)}m`,
    ...(p.comment ? ["--comment auto"] : []),
  ];
}

const minutes = (p: DastSnippetParams) => (p.maxMinutes ?? 60) + 30;

export function githubDastSnippet(p: DastSnippetParams): string {
  return [
    "# A job for the workflow that deploys the target.",
    "  dast:",
    "    needs: [deploy] # your job that deploys the target",
    "    runs-on: ubuntu-24.04",
    `    timeout-minutes: ${minutes(p) + 10}`,
    "    concurrency: # one scan of a target at a time",
    `      group: warden-dast-${p.target}`,
    "    permissions:",
    p.comment ? "      pull-requests: write # --comment: one summary comment on the pull request" : "      contents: read",
    "    env:",
    `      WARDEN_VERSION: ${CLI_VERSION} # the release that matches your Warden server`,
    "    steps:",
    ...githubInstallCli(),
    "      - name: Dynamic scan and gate",
    "        env:",
    "          # Repository secret: an API token with the scope dast:run.",
    "          WARDEN_TOKEN: ${{ secrets.WARDEN_DAST_TOKEN }}",
    ...(p.comment ? ["          # The job's own token, used only to write the comment; Warden never sees it.", "          GITHUB_TOKEN: ${{ github.token }}"] : []),
    "        # exec: cancelling the job then reaches the CLI, which cancels the scan.",
    "        run: >-",
    '          exec "$RUNNER_TEMP/warden" dast',
    ...dastArgs(p).map((a) => `          ${a}`),
  ].join("\n");
}

export function gitlabDastSnippet(p: DastSnippetParams): string {
  return [
    "warden-dast:",
    "  stage: test # a stage after the one that deploys the target",
    "  image: alpine:3.22 # pin by digest",
    "  # WARDEN_TOKEN: an API token with the scope dast:run, Masked and Protected.",
    ...(p.comment ? ["  # WARDEN_GITLAB_TOKEN: a project access token with the api scope, Masked. Used only for --comment."] : []),
    `  resource_group: warden-dast-${p.target} # one scan of a target at a time`,
    `  timeout: ${minutes(p) + 10} minutes`,
    "  variables:",
    `    WARDEN_VERSION: ${CLI_VERSION} # the release that matches your Warden server`,
    "    GIT_STRATEGY: none # needs no source",
    "  script:",
    ...gitlabInstall(),
    `    - ./warden dast ${dastArgs(p).join(" ")}`,
    "  rules:",
    "    # Protected variables only reach protected branches and tags.",
    '    - if: $CI_COMMIT_REF_PROTECTED == "true"',
    ...(p.comment ? ['    - if: $CI_PIPELINE_SOURCE == "merge_request_event"'] : []),
  ].join("\n");
}

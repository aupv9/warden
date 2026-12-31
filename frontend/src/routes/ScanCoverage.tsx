import { useId, useState } from "react";
import type { Scan, ScanCoverage } from "../api/types";
import { DotMark } from "../components/Badges";
import { AlertIcon } from "../components/Icons";
import { PathText } from "../components/PathText";
import { TOOL_LABELS } from "../lib/format";
import { coverageGaps, flowFilesText, flowGapNote, groupSkips, incompleteText, incompleteTools, isFinished, ranFlow, ranSast, skipCountText, sortLanguages } from "../lib/coverage";
import type { SkipGroup } from "../lib/coverage";
import { plural } from "../lib/text";

const LANGUAGES_SHOWN = 8;

/** v0.8 wave 2: the scan panel's Coverage section: what the scan looked at, what it left out and
 *  why, and which scanners didn't finish. Paths and names come from the upload: text only. */
export function CoverageSection({ scan: s }: { scan: Scan }) {
  const id = useId();
  // Warden didn't scan anything for an import: its own block says what the report held.
  if (!isFinished(s) || (s.kind === "import" && !s.coverage)) return null;
  const missing = incompleteTools(s);
  const incomplete = missing.length > 0 || s.status === "partial";
  const gaps = s.coverage ? coverageGaps(s, s.coverage) : [];
  return (
    <section className="coverage" aria-labelledby={id}>
      <div className="coverage-head">
        <h3 id={id}>Coverage</h3>
        {incomplete ? (
          <DotMark tone="warn">Incomplete</DotMark>
        ) : !s.coverage ? (
          <DotMark tone="neutral">Not recorded</DotMark>
        ) : gaps.length > 0 ? (
          <DotMark tone="warn">{plural(gaps.length, "gap")}</DotMark>
        ) : (
          <DotMark tone="success">No gaps found</DotMark>
        )}
      </div>
      {incomplete && (
        <div className="banner banner-warning" role="note">
          <AlertIcon />
          <div className="stack" style={{ gap: 4 }}>
            <strong>
              {missing.length > 0 ? `This scan is incomplete: ${missing.map((m) => incompleteText(s, m)).join(", ")}.` : "This scan is incomplete: a scanner didn't finish."}
            </strong>
            <span>
              What {missing.length > 1 ? "they" : "it"} would have found is missing, so few or no findings here don't mean the code is clean. The CI gate fails on
              an incomplete scan unless the job runs with <code>--allow-incomplete</code>.
            </span>
          </div>
        </div>
      )}
      {s.coverage ? (
        <CoverageBody scan={s} coverage={s.coverage} />
      ) : (
        <p className="muted small">
          This scan recorded no coverage, so Warden can't say what it left out.
          {s.kind === "source" && " Scans from before v0.8 never did; run a new scan to see it."}
        </p>
      )}
    </section>
  );
}

function CoverageBody({ scan: s, coverage: c }: { scan: Scan; coverage: ScanCoverage }) {
  const groups = groupSkips(c.skipped);
  const gaps = groups.filter((g) => g.text.gap);
  const notes = groups.filter((g) => !g.text.gap);
  const sast = ranSast(s);
  const flow = ranFlow(s);
  return (
    <>
      <p className={c.files === 0 ? "warn-text" : undefined}>
        <strong className="num">{c.files.toLocaleString("en-US")}</strong> {c.files === 1 ? "file scanned" : "files scanned"}
      </p>
      {s.kind === "source" && !sast && (
        <p className="warn-text small">
          {flow
            ? "Opengrep wasn't selected for this scan. Joern looks for fewer flaws, and only in Java, Kotlin and Python: any other code got no static analysis (SAST)."
            : "Opengrep wasn't selected for this scan, so none of the code got static analysis (SAST)."}
        </p>
      )}
      {c.languages.length > 0 && <Languages coverage={c} sast={sast} flow={flow} />}
      {c.rule_errors > 0 && (
        <p className="warn-text small">
          <strong>{plural(c.rule_errors, "rule")} didn't load.</strong> What {c.rule_errors === 1 ? "it looks" : "they look"} for wasn't checked. Tell your operator:
          the scan rules on this server need attention.
        </p>
      )}
      {gaps.length > 0 && <Skips title="Not fully scanned" groups={gaps} />}
      {flowGapNote(c) && (
        <p className="muted small">
          Joern follows data from file to file, so a path that passes through a file it couldn't fully read can be missed, wherever that path ends. Its open
          issues in that file's language stay open until a scan reads every file.
        </p>
      )}
      {notes.length > 0 && <Skips title="Left out on purpose" groups={notes} />}
      {groups.length === 0 && <p className="muted small">No files were left out.</p>}
    </>
  );
}

function Languages({ coverage: c, sast, flow }: { coverage: ScanCoverage; sast: boolean; flow: boolean }) {
  const [all, setAll] = useState(false);
  const languages = sortLanguages(c.languages);
  const without = sast ? languages.filter((l) => l.rules === 0) : [];
  // Never fold a language without rules away.
  const limit = Math.max(LANGUAGES_SHOWN, without.length);
  const shown = all ? languages : languages.slice(0, limit);
  return (
    <div className="stack" style={{ gap: 6 }}>
      <table className="coverage-langs">
        <caption className="visually-hidden">Languages in the scanned files</caption>
        <thead>
          <tr>
            <th scope="col">Language</th>
            <th scope="col" className="num">
              Files
            </th>
            <th scope="col" className="num">
              SAST rules
            </th>
            {flow && (
              <th scope="col" className="num">
                Followed by Joern
              </th>
            )}
          </tr>
        </thead>
        <tbody>
          {shown.map((l) => (
            <tr key={l.name}>
              <th scope="row">
                <PathText sans>{l.name}</PathText>
              </th>
              <td className="num">{l.files.toLocaleString("en-US")}</td>
              <td className="num">
                {!sast ? <span className="faint">not run</span> : l.rules === 0 ? <strong className="warn-text">None</strong> : l.rules.toLocaleString("en-US")}
              </td>
              {flow && <td className={l.flow_files ? "num" : "num faint"}>{flowFilesText(l)}</td>}
            </tr>
          ))}
        </tbody>
      </table>
      {languages.length > limit && (
        <button type="button" className="btn-link coverage-more" aria-expanded={all} onClick={() => setAll(!all)}>
          {all ? "Show fewer languages" : `Show all ${languages.length} languages`}
        </button>
      )}
      {without.length > 0 && (
        <p className="coverage-warn small">
          <AlertIcon size={14} />
          <span>
            <strong>
              No SAST rules for{" "}
              {without.slice(0, 5).map((l, i) => (
                <span key={l.name}>
                  {i > 0 && ", "}
                  <PathText sans>{l.name}</PathText>
                </span>
              ))}
              {without.length > 5 && ` and ${without.length - 5} more`}.
            </strong>{" "}
            Secrets and dependencies in {without.length === 1 ? "this language" : "these languages"} are still checked by the other scanners, but the code itself wasn't
            analyzed: no findings doesn't mean it is safe.
          </span>
        </p>
      )}
    </div>
  );
}

function Skips({ title, groups }: { title: string; groups: SkipGroup[] }) {
  return (
    <div className="stack" style={{ gap: 6 }}>
      <h4 className="coverage-sub">{title}</h4>
      <ul className="coverage-skips">
        {groups.map((g) => (
          <li key={g.reason}>
            <span className="coverage-skip-title">
              <strong>{g.text.title}</strong>
              <span className="muted">
                {" · "}
                {g.tools.map((t) => `${skipCountText(t, g.text)}${t.tool ? ` (${toolName(t.tool)})` : ""}`).join(", ")}
              </span>
            </span>
            <span className="muted small">{g.text.detail}</span>
            <Examples group={g} />
          </li>
        ))}
      </ul>
    </div>
  );
}

function toolName(tool: string): string {
  return Object.hasOwn(TOOL_LABELS, tool) ? TOOL_LABELS[tool as keyof typeof TOOL_LABELS] : tool;
}

function Examples({ group: g }: { group: SkipGroup }) {
  const paths = [...new Set(g.tools.flatMap((t) => t.examples))];
  if (paths.length === 0) return null;
  const more = g.tools.length === 1 ? g.tools[0]!.count - paths.length : 0;
  return (
    <details className="coverage-examples">
      <summary>
        {more > 0 ? "Examples" : "Show paths"}
        <span className="visually-hidden">: {g.text.title}</span>
      </summary>
      <ul>
        {paths.map((p) => (
          <li key={p}>
            <PathText>{p}</PathText>
          </li>
        ))}
        {more > 0 && <li className="faint">and {more.toLocaleString("en-US")} more</li>}
      </ul>
    </details>
  );
}

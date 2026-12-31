import type { ReactNode } from "react";
import { TOOLS } from "../api/types";
import type { ScannerTool } from "../api/types";
import { JOERN_NOTE, JOERN_ON_NOTE, TOOL_KIND, TOOL_LABELS } from "../lib/format";

/** The scanner checkboxes of a new scan, a new project and a project's settings. `kinds` replaces
 *  what a scanner looks for (image scans). `error` stands under the boxes. */
export function ToolChecks({
  tools,
  setTools,
  legend,
  disabled,
  choices = TOOLS,
  kinds,
  error,
}: {
  tools: ScannerTool[];
  setTools: (t: ScannerTool[]) => void;
  legend: ReactNode;
  disabled?: boolean;
  choices?: ScannerTool[];
  kinds?: Partial<Record<ScannerTool, string>>;
  error?: string | null;
}) {
  return (
    <fieldset disabled={disabled}>
      <legend>{legend}</legend>
      <div className="checks-grid">
        {choices.map((t) => (
          <label key={t} className="checkbox-card">
            <input
              type="checkbox"
              checked={tools.includes(t)}
              onChange={(e) => setTools(e.target.checked ? choices.filter((x) => x === t || tools.includes(x)) : tools.filter((x) => x !== t))}
            />
            <span>
              <strong>{TOOL_LABELS[t]}</strong> <span className="muted">{kinds?.[t] ?? TOOL_KIND[t]}</span>
            </span>
          </label>
        ))}
      </div>
      {choices.includes("joern") && (
        <p className="muted small tool-note">
          {JOERN_NOTE}
          {tools.includes("joern") && ` ${JOERN_ON_NOTE}`}
        </p>
      )}
      {error && (
        <p className="field" style={{ marginTop: 8 }}>
          <span className="error">{error}</span>
        </p>
      )}
    </fieldset>
  );
}

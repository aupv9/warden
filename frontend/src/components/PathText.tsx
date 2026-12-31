import { visibleText } from "../lib/text";

/** A path, package or language name from scanned code: monospaced text that wraps anywhere, kept
 *  apart from the text around it (bdi), with hidden characters made visible. Never a link.
 *  `name`: the file's name stands out from its folders. */
export function PathText({ children, line, sans, name }: { children: string; line?: number | null; sans?: boolean; name?: boolean }) {
  const s = visibleText(children);
  const cut = name ? s.lastIndexOf("/") + 1 : 0;
  return (
    <bdi className={sans ? "path-text" : "path-text mono"}>
      {name ? (
        <>
          {cut > 0 && <span className="muted">{s.slice(0, cut)}</span>}
          <strong>{s.slice(cut)}</strong>
        </>
      ) : (
        s
      )}
      {line ? `:${line}` : ""}
    </bdi>
  );
}

import { visibleText } from "../lib/text";

/** A path, package or language name from scanned code: monospaced text that wraps anywhere, kept
 *  apart from the text around it (bdi), with hidden characters made visible. Never a link. */
export function PathText({ children, line, sans }: { children: string; line?: number | null; sans?: boolean }) {
  return (
    <bdi className={sans ? "path-text" : "path-text mono"}>
      {visibleText(children)}
      {line ? `:${line}` : ""}
    </bdi>
  );
}

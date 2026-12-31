// v0.9: text that a scanned application sent back (evidence, endpoints, titles of its API
// description). React already keeps it from being markup; this keeps it from lying: control,
// bidirectional and invisible characters are written out as ⟨U+202E⟩, so a response can't reorder,
// hide or overwrite what the reader sees. Lengths are capped whatever the server sent.

// C0/C1 controls and DEL; soft hyphen; Arabic letter mark; Hangul fillers; Mongolian vowel
// separator; zero-width characters, bidi marks, embeddings, overrides and isolates; line and
// paragraph separators; invisible operators; BOM; interlinear annotations; tag characters; and
// surrogates without a partner (the u flag matches only lone ones).
const HIDDEN =
  /[\u0000-\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u2028-\u202f\u205f-\u206f\u3164\ufeff\uffa0\ufff0-\ufffb\u{1d173}-\u{1d17a}\u{e0000}-\u{e0fff}\ud800-\udfff]/gu;

const code = (c: string) => `⟨U+${(c.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, "0")}⟩`;

export interface VisibleOptions {
  /** Keep line breaks and tabs (a code block). Without it they are written out too. */
  multiline?: boolean;
  /** Characters kept; the rest is replaced by a note. */
  max?: number;
}

export function visibleText(raw: unknown, { multiline = false, max = 500 }: VisibleOptions = {}): string {
  if (typeof raw !== "string") return "";
  // Cut before replacing, so a huge string costs nothing; never through a surrogate pair.
  let s = raw;
  let cut = 0;
  if (s.length > max) {
    const last = s.charCodeAt(max - 1);
    const end = last >= 0xd800 && last <= 0xdbff ? max - 1 : max;
    cut = s.length - end;
    s = s.slice(0, end);
  }
  if (multiline) s = s.replace(/\r\n/g, "\n");
  const out = s.replace(HIDDEN, (c) => (multiline && (c === "\n" || c === "\t") ? c : code(c)));
  return cut > 0 ? `${out}… (${cut.toLocaleString("en-US")} more characters)` : out;
}

// Text from scanned code (paths, package and language names) is hostile: React renders it as text,
// but direction overrides and invisible characters can still make it read as something it isn't
// ("cod.exe" for "exe.doc"). `visibleText` shows each such character as U+FFFD, so nothing in a
// name can reorder or hide its neighbours. Pair it with <PathText> (a <bdi>), which also keeps
// right-to-left letters from moving the text around it.

const HIDDEN_RE = /[\p{Cc}\p{Cf}\u2028\u2029]/gu;

export function visibleText(s: string): string {
  return s.replace(HIDDEN_RE, "\uFFFD");
}

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`;
}

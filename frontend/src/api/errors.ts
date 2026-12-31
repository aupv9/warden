import { ApiError, HTTP_ERROR, NETWORK_ERROR } from "./client";

// Readable messages for API error codes, worded as in DESIGN.md "Error messages". Server
// `message` strings are not shown: they are written for developers, and authentication
// failures must stay generic (README "Security invariants"). Screens pass overrides where a
// code means something specific (CONFLICT especially).

export type ErrorOverrides = Partial<Record<string, string>>;

export const MESSAGES: Record<string, string> = {
  UNAUTHORIZED: "We couldn't sign you in. Try again.",
  FORBIDDEN: "You don't have permission to do that. The page now shows only what your role allows.",
  NOT_FOUND: "This no longer exists, or you no longer have access to it.",
  VALIDATION_FAILED: "Some fields need attention.",
  CONFLICT: "This conflicts with a change made in the meantime. Reload and try again.",
  VERSION_CONFLICT:
    "Someone changed this issue while you had it open. Your change wasn't saved. Reload to see the latest version, then try again.",
  INVALID_TRANSITION: "This issue can't make that change any more. Reload to see what changed.",
  USER_NOT_FOUND: "No one with this email has signed in to Warden yet. Ask them to sign in once, then add them here.",
  UPLOAD_MISMATCH: "The upload didn't arrive complete. Upload the file again.",
  RATE_LIMITED: "Too many requests in a short time. Wait a minute, then try again.",
  // v0.2
  MFA_REQUIRED: "Your role requires two-factor sign-in. Sign out, then sign in again with your second factor.",
  TOKEN_SCOPE: "This API token isn't allowed to do that.",
  PROJECT_ARCHIVED: "This project is archived, so it doesn't take new scans. Unarchive it first.",
  MFA_NOT_ENABLED:
    "Your current sign-in didn't use a second factor. Sign in with a second factor first, then require it for your own role.",
  // v0.5 wave 2: the two 409s of POST …/webhooks (the add dialog; the page hides Add in both
  // cases, so they only show after a race).
  WEBHOOK_LIMIT: "This org already has 20 webhooks, the most Warden allows. Delete one you no longer use, then add this one.",
  SECRETS_KEY_MISSING:
    "Webhooks are turned off on this server: it has no key to encrypt their URLs and signing secrets. Ask your operator to set WARDEN_SECRETS__KEY.",
  // v0.6: the rule's problems are shown at their lines in the editor (ruleProblems below); this
  // sentence goes above them.
  RULE_INVALID: "Warden can't use this rule. Fix the problems shown at their lines, then try again.",
  // v0.9: why nothing may be sent to a dynamic target (the same words as a disabled profile's).
  DAST_DISABLED: "Dynamic scanning is turned off on this server. Ask your operator.",
  DAST_PAUSED: "Dynamic scans are paused for this org. A security lead or an org admin can resume them.",
  DAST_NOT_VERIFIED: "Warden couldn't confirm that your org controls this host. Verify the target first.",
  DAST_NOT_APPROVED: "The target's current version isn't approved for this. Request an approval, or run a passive scan.",
  DAST_OUTSIDE_WINDOW: "The approval allows this only in its window. Try again when it is open.",
  DAST_SCAN_RUNNING: "A scan of this target is running already. Wait for it to end, or cancel it.",
  // A schedule's last_error, never an answer to a request.
  SCHEDULE_CREATOR_NOT_ALLOWED: "Whoever saved this schedule last may no longer run dynamic scans here. Someone who may has to save it again.",
  SCENARIO_INVALID: "Warden can't use this scenario. Fix the problems shown at their lines, then try again.",
  [NETWORK_ERROR]: "Warden didn't answer. Check your connection and try again.",
  // Client-side codes from the upload (lib/upload.ts).
  UPLOAD_FAILED: "The connection dropped. Your file is fine; try again.",
  UPLOAD_ABORTED: "Upload cancelled.",
  HASH_FAILED: "The browser couldn't read this file. Choose it again.",
  // v0.3: a download link that isn't an absolute http(s) URL is never followed.
  BAD_DOWNLOAD_URL: "The server sent a download link Warden doesn't follow. Tell your operator.",
};

const SERVER_ERROR = "Warden didn't answer. Check your connection and try again.";
const UNKNOWN = "Something went wrong. Try again.";

export function errorMessage(err: unknown, overrides: ErrorOverrides = {}): string {
  if (!(err instanceof ApiError)) return UNKNOWN;
  const override = overrides[err.code];
  if (override) return override;
  if (err.code === "RATE_LIMITED" && err.retryAfter !== undefined) {
    return `Too many requests in a short time. Try again in ${waitText(err.retryAfter)}.`;
  }
  const known = MESSAGES[err.code];
  if (known) return known;
  if (isServerError(err)) return SERVER_ERROR;
  return UNKNOWN;
}

export function waitText(seconds: number): string {
  if (seconds < 60) return seconds <= 1 ? "a second" : `${seconds} seconds`;
  const m = Math.ceil(seconds / 60);
  return m === 1 ? "a minute" : `${m} minutes`;
}

export function isServerError(err: unknown): boolean {
  return err instanceof ApiError && (err.status >= 500 || err.code === HTTP_ERROR || err.code === NETWORK_ERROR);
}

/** The request ID to quote to an operator, for server-side failures only. */
export function supportReference(err: unknown): string | undefined {
  if (err instanceof ApiError && isServerError(err)) return err.requestId;
  return undefined;
}

/** Per-field messages from a VALIDATION_FAILED error (`metadata.fields`), as plain strings. */
export function fieldErrors(err: unknown): Record<string, string> {
  if (!(err instanceof ApiError) || err.code !== "VALIDATION_FAILED") return {};
  const fields = err.body.metadata?.fields;
  if (!fields || typeof fields !== "object") return {};
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(fields as Record<string, unknown>)) {
    if (typeof v === "string") out[k] = v;
  }
  return out;
}

/** Field errors the form has no field for: they go in a banner instead. */
export function leftoverFieldErrors(err: unknown, known: string[]): string[] {
  return Object.entries(fieldErrors(err))
    .filter(([k]) => !known.includes(k))
    .map(([k, v]) => `${k}: ${v}`);
}

export function isNotFound(err: unknown): boolean {
  return err instanceof ApiError && (err.status === 404 || err.code === "NOT_FOUND") && err.code !== "USER_NOT_FOUND";
}

/** v0.2: the org's MFA rule blocks this session. The org layout shows a full-page state for it
 *  (lib/mfa.ts), so it is neither a 403 page nor a toast. */
export function isMfaRequired(err: unknown): boolean {
  return err instanceof ApiError && err.code === "MFA_REQUIRED";
}

export function isForbidden(err: unknown): boolean {
  return err instanceof ApiError && (err.status === 403 || err.code === "FORBIDDEN") && !isMfaRequired(err);
}

export function isUnauthorized(err: unknown): boolean {
  return err instanceof ApiError && (err.status === 401 || err.code === "UNAUTHORIZED");
}

/** A failed action (mutation) is reported as a toast for these; everything else is shown
 *  where the problem is (field, dialog banner, issue banner, upload card). */
export function isToastedActionError(err: unknown): boolean {
  if (!(err instanceof ApiError)) return true;
  if (isMfaRequired(err)) return false;
  return isForbidden(err) || isNotFound(err) || err.code === "RATE_LIMITED" || isServerError(err);
}

/** v0.6: the problems of a RULE_INVALID (v0.9: or SCENARIO_INVALID) error (`metadata.problems`), checked field by field: the
 *  server's words are shown as text at their line, and anything malformed is dropped. At most
 *  100, like the editor shows. */
export function ruleProblems(err: unknown): { line: number | null; column: number | null; message: string }[] {
  if (!(err instanceof ApiError) || (err.code !== "RULE_INVALID" && err.code !== "SCENARIO_INVALID")) return [];
  return parseRuleProblems(err.body.metadata?.problems);
}

export function parseRuleProblems(raw: unknown): { line: number | null; column: number | null; message: string }[] {
  if (!Array.isArray(raw)) return [];
  const out: { line: number | null; column: number | null; message: string }[] = [];
  for (const p of raw) {
    if (!p || typeof p !== "object") continue;
    const { line, column, message } = p as Record<string, unknown>;
    if (typeof message !== "string" || message.trim() === "") continue;
    const pos = (v: unknown) => (typeof v === "number" && Number.isInteger(v) && v >= 1 && v <= 1_000_000 ? v : null);
    out.push({ line: pos(line), column: pos(column), message: message.slice(0, 500) });
    if (out.length >= 100) break;
  }
  return out;
}

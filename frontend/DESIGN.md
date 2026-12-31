# Warden web UI: design spec (v0.9)

v0.1 was the first usable release: a team uploads code, sees issues, and works them to closed.
v0.2 adds CI (API tokens and a gate), notifications, an SLA policy, auto-assign rules, archived
projects, an Overview page and the MFA rule; see "v0.2 screens" below. v0.3 adds image scans,
SBOM downloads, the license policy and exploit data (CISA KEV, FIRST EPSS); see "v0.3 screens". v0.4 adds the
component inventory (which projects use a package version), malicious-package advisories (OSV) and SPDX downloads,
and in its second wave secrets in git history, webhooks and Slack, and pull/merge request comments from the CLI;
see "v0.4 screens". v0.5 reads the sign-in settings from the server, and its second wave closes
the API gaps this file listed: CSV export of the issue list, a chain check on the audit log, filters
fed by the server (org-wide images, the inventory's ecosystems, delivery states) and clearer errors;
the screen sections below say what changed. v0.6 wave 1 adds the org's own scan rules (Opengrep and
Gitleaks rules that only add findings); see "v0.6 screens: Scan rules". v0.7 wave 1 checks that
an exported CSV is complete before saving it and links a scan's org rules by id; its second wave
lets Warden pull an image by digest from a registry (with the org's registry credentials, or
anonymously) and finds secrets in an image's layers; see "v0.7 screens". v0.8 wave 1 shows results
imported from another tool (CodeQL, GitLab SAST, any SARIF file) that CI uploads with `warden
import`; see "v0.8 screens: imported results". v0.9 scans running applications (dynamic scans: targets,
approvals, scenarios); see "v0.9 screens: Dynamic scans". The images below are screenshots of the app running on its
mock data (`npm run dev:mock`), so names and numbers are examples. Earlier wireframes and the
design concepts live on a canvas that only maintainers can open; this file is the source of
truth for contributors.

## Flows

1. **Scan:** a project owner or developer uploads a `.zip`, watches each scanner run, and
   lands on the scan's results.
2. **Triage:** a security lead or project owner filters the issue list (severity, status,
   assignee, past SLA) and assigns issues.
3. **Fix:** the assignee starts work and fixes the code. The next scan moves the issue to
   *Fixed*, and the security lead or a later scan moves it to *Verified*. If the finding
   comes back, the issue is *Reopened*.
4. **Exception:** anyone who can update an issue may request *False positive* or *Risk
   accepted*. Only a security lead decides. An accepted risk lasts at most 180 days and then
   reopens by itself.
5. **Dynamic scan (v0.9):** a project owner adds a target (one origin of a running application),
   proves the org controls it (DNS record or file) and sets its scope and limits. A passive scan
   can run at once. For anything that changes data they ask for approval; a security lead who
   isn't the requester reads the exact scope and approves it, for a time and, in production, a
   window. Changing the scope voids the approval. Results are ordinary issues, with a Retest.
6. **Scenario (v0.9):** a project owner or security lead writes a business rule as steps and
   assertions (or starts from a draft), another person with the right to approve reads the methods
   it sends and approves that version, and scenario scans run it.
7. **Access:** an org admin gives people an org role; project owners and security leads give
   them project roles.

Status changes follow `backend/internal/domain/issuestate`, and permissions follow
`backend/internal/domain/rbac`. The UI hides actions the user may not take, and the API
enforces them anyway.

## Screens

| # | Screen | Who | Main content |
|---|---|---|---|
| 1 | Projects | everyone | Org summary (open issues, Critical + High, past SLA, exceptions to review); a card per project with open issues by severity, your role, the last scan and the number past SLA; an empty state for a project with no scan |
| 2 | Upload & scans (project) | owner, developer, security lead | Drop zone with the real limits (200 MB zipped, 1 GB unpacked, 100,000 files); scanner checkboxes (project defaults); live progress per scanner (queued, running, succeeded, failed, timeout); scan history with new / fixed / reopened counts, *partial* (a scanner failed) and *rejected* (archive refused, with the reason). v0.8: imports from CI show as **Imported** with the tool, never as an upload choice |
| 3 | Issue list | everyone with access | Saved views (Active, Assigned to me, Past SLA, Secrets); search (title, rule, file, `WEB-41`); filter chips for severity, status, project, assignee, scanner, past SLA; grouped by severity; bulk assign; sorted by due date; Export CSV (v0.5). See "Issue triage" |
| 4 | Issue detail | everyone with access | Opens beside the list on wide screens, as a page otherwise. Severity, status, SLA due date; status stepper; location with the masked snippet; what was found; how to fix; comments; details (assignee, rule, CWE/CVE, package and fixed version, first and last scan seen, number of scans it appeared in); activity from `issue_event`. Actions: start progress, reassign, request exception |
| 5 | Exceptions | security lead decides; others see their own | Tabs: pending, approved, rejected, expiring soon. A queue on the left and a review panel on the right: reason, "accepted until" (≤ 180 days), decision note (required to reject), approve or reject |
| 6 | Members & roles | org admin, security lead, project owner | Org members with org role, projects, MFA, status; project roles per project; the permission matrix, read-only, generated from `rbac.Matrix` |
| 7 | Audit log | org admin, security lead | Filters for action, actor and date range; one row per entry (time, actor, action, target, IP) that expands to show the entry's `data`; a note that the log is append-only and hash-chained, with "Verify chain" (v0.5) |
| 8 | Overview (v0.2) | everyone (`view_dashboard`) | First item in the navigation. Range 30 / 90 / 180 days and a project filter; open now, new, fixed, open past SLA; open issues per severity over time; new vs fixed; time to fix per severity; SLA compliance. Every chart has its data as a table |
| 9 | Project settings (v0.2) | everyone reads; project owner, security lead edit | General details; API tokens (create with a show-once token, revoke); CI setup snippets; auto-assign rules; archive / unarchive |
| 10 | Org settings (v0.2) | everyone reads; security lead edits (`configure_policy`) | SLA days per severity, with an option to recalculate open issues' due dates. Sign-in (org admin edits, security lead reads, hidden from members): the identity provider and the org's sign-in policy, see "Sign-in settings" |
| 11 | Notifications (v0.2) | everyone, own data | A bell with the unread count in the sidebar header (phone: top bar), a popover with the latest notifications, and a preferences page under the user menu |
| 12 | Components (v0.4) | everyone (their projects; org admins and security leads all) | Under Issues in the navigation. Search by name or name and version, ecosystem, project and "Malicious only" filters; a row per package version with licenses, projects and open issues; "Used in" beside the table. A project's Components tab lists its components per target |
| 13 | Integrations (v0.4) | org admins and security leads (`manage_integrations`); hidden from members | Under Organization in the navigation. Webhooks and Slack channels: add (a generic webhook's signing secret shown once), events, projects and minimum severity, send a test, turn off / on, rotate the secret, delete; a delivery log per webhook, filtered by state (v0.5) |
| 14 | Scan rules (v0.6) | everyone reads (`view_results`); org admins and security leads edit (`manage_rules`) | Under Organization in the navigation. The org's own Opengrep and Gitleaks rules: a list per scanner with an on/off switch; a rule page with a plain editor, a live check with problems at their lines, the canonical body, project scope, a snippet test and delete; its versions with a line diff. Issues from these rules carry an Org rule tag and card; the scan panel lists the rules a scan ran |
| 15 | Registries (v0.7) | org admins and security leads (`manage_registries`); hidden from everyone else | Org settings › Registries. The credentials Warden pulls images with, one per host: list (host, username, last used, last error), add, change the username or password, test, delete. New scan gains "Image from a registry"; issue pages gain "Found in image layer" |
| 16 | Dynamic scans (v0.9) | everyone; security leads decide approvals, they and org admins pause | In the navigation after Exceptions. Off / paused / running state, the org's kill switch, the server's limits, and the approvals inbox with the full scope of the version asked for |
| 17 | Dynamic targets (project, v0.9) | everyone reads (`view_results`); `manage_dast_targets` changes; `run_dast` scans; `manage_dast_scenarios` writes scenarios | The project's targets, and a page per target: Overview (ownership, approval, run a scan), Scope & limits, Credentials, Scenarios, Coverage, Schedules. The scan panel and the issue page gain dynamic parts |

Members without `view_audit_log` don't see "Audit log" in the navigation, and members don't see
"Integrations" or the Registries card in Settings.
States, the upload flow, dialogs and the phone layout are specified below the screenshots.

## Screens in the app

Desktop width (1440 px) unless marked as phone (390 px).

### 1. Projects
![Projects: stat strip and compact project cards](design/01-projects.png)

### 2. Upload & scans
![Project Scans tab: drop zone, scanner choice, scan progress, scan history](design/02-upload-and-scans.png)

### 3. Issue list
![Issue list: saved views, filter chips, issues grouped by severity, shortcut footer](design/03-issue-list.png)

### 4. Issue triage (split view)
![An issue open beside the list: stepper, masked snippet, how to fix, comments](design/04-issue-triage.png)

### 5. Exceptions
![Exceptions: pending queue and review panel](design/05-exceptions.png)

### 6. Members & roles
![Members and roles: org members, project roles, permission matrix](design/06-members-and-roles.png)

### 7. Audit log
![Audit log: append-only note, filters, entries](design/07-audit-log.png)

### 8. Command palette (⌘K)
![Command palette: jump to an issue, a project or a page](design/08-command-palette.png)

### 9. Assign dialog
![Assign dialog: searchable list of project members](design/09-assign-dialog.png)

### 10. Empty state
![No issues match the filters](design/10-empty-state.png)

### 11. Dark theme
![Issue triage in the dark theme](design/14-dark-issue-triage.png)

### 12. Phone (390 px)
<img src="design/11-phone-issue-list.png" alt="Phone: issue list as stacked rows" width="260"> <img src="design/12-phone-issue.png" alt="Phone: issue page with vertical stepper" width="260"> <img src="design/13-phone-menu.png" alt="Phone: navigation drawer open" width="260">

Screenshots 02 and 04–14 were taken before v0.2 and don't show the Overview and Settings
navigation items or the bell; 01 and 03 are current.

### 13. Overview (v0.2)
![Overview: filters, stat strip, open issues per severity, new vs fixed, time to fix, SLA compliance](design/15-overview.png)

### 14. Project settings: API tokens and CI setup (v0.2)
![Project settings: general, API tokens table, CI setup snippet](design/16-project-settings.png)

### 15. A new API token, shown once (v0.2)
![Create token dialog after creation: warning, the token, Copy](design/17-token-created.png)

### 16. Auto-assign rules (v0.2)
![Rules editor with a moved rule and an invalid new rule](design/18-assign-rules.png)

### 17. Org settings: SLA policy (v0.2)
![SLA policy form](design/19-org-settings.png)

### 18. Notifications (v0.2)
![Bell popover with unread and read notifications](design/20-notifications.png)
![Notification preferences: an email switch per type](design/21-notification-preferences.png)

### 19. Two-factor sign-in required (v0.2)
![MFA_REQUIRED full-page state](design/22-mfa-required.png)

### 20. Archived project (v0.2)
![Archived banner and the disabled upload on the Scans tab](design/23-archived-project.png)

### 21. Dark theme (v0.2 screens)
![Overview in the dark theme](design/24-dark-overview.png)
![A new API token in the dark theme](design/25-dark-project-settings.png)

### 22. Phone (v0.2)
<img src="design/26-phone-overview.png" alt="Phone: Overview with the severity panels stacked" width="260"> <img src="design/27-phone-notifications.png" alt="Phone: notifications popover from the top bar" width="260">

### 23. Image scan and SBOM (v0.3)
![Scans tab: a finished image scan with its target and the SBOM box](design/28-image-scan-sbom.png)
![New scan card in Container image mode](design/29-new-image-scan.png)

### 24. Known exploited issues (v0.3)
![Issue list on the Exploited (KEV) view, sorted by exploit probability](design/30-issues-kev.png)
![Issue detail with the Exploitation card](design/31-issue-kev.png)

### 25. License issue (v0.3)
![Issue detail of a license-policy issue](design/32-issue-license.png)

### 26. Org settings: license policy and vulnerability data (v0.3)
![License policy form](design/33-license-policy.png)
![Vulnerability data card](design/34-vuln-data.png)

### 27. Dark theme and phone (v0.3)
![Exploited (KEV) view in the dark theme](design/35-dark-issues-kev.png)
<img src="design/36-phone-issue-kev.png" alt="Phone: issue with the Exploitation card" width="260"> <img src="design/37-phone-new-image-scan.png" alt="Phone: new image scan" width="260">

### 28. Components (v0.4)
![Components page with "Used in" open beside the table on a malicious package](design/38-components.png)
![Searching by name and version at 1100 px: "Used in" as a dialog](design/39-components-search.png)

### 29. A project's Components tab and the Image filter (v0.4)
![Project Components tab narrowed to the image target](design/40-project-components.png)
![Project Issues tab: the Image filter lists the project's image repositories](design/41-project-image-filter.png)

### 30. Malicious packages (v0.4)
![Issue list on the Malicious view](design/42-issues-malicious.png)
![Issue page with the Malicious package card, opened by an advisory without a scan](design/43-issue-malicious.png)
![Overview with the malicious-package banner](design/44-overview-malicious.png)

### 31. SPDX download (v0.4)
![Scan panel: CycloneDX and SPDX downloads](design/45-scan-sbom-spdx.png)

### 32. Vulnerability data and notification preferences (v0.4)
![Vulnerability data with one OSV row per ecosystem](design/46-vuln-data-osv.png)
![Notification preferences with "Malicious package found"](design/47-notification-preferences.png)

### 33. Dark theme and phone (v0.4)
![Components page in the dark theme](design/48-dark-components.png)
![Malicious-package issue in the dark theme](design/49-dark-issue-malicious.png)
<img src="design/50-phone-used-in.png" alt="Phone: Used in as a full-screen sheet" width="260"> <img src="design/51-phone-issue-malicious.png" alt="Phone: malicious-package issue" width="260"> <img src="design/52-phone-component-filters.png" alt="Phone: component filters in a sheet" width="260">

### 34. Integrations: webhooks and Slack (v0.4 wave 2)
![Integrations: a Slack channel and a webhook turned off after failed deliveries](design/53-integrations.png)
![The delivery log beside the list, every state and error in words](design/54-delivery-log.png)
![Add dialog with the server's URL error under the field](design/55-add-webhook-errors.png)
![A new webhook's signing secret, shown once](design/56-webhook-secret.png)

### 35. Secrets in git history and CI setup (v0.4 wave 2)
![Issue page with the Found in git history card](design/57-issue-history.png)
![Scans tab: a history scan with its commits and the note under New scan](design/58-scan-history.png)
![CI setup with both switches on](design/59-ci-setup.png)

### 36. Dark theme and phone (v0.4 wave 2)
![Integrations and the delivery log in the dark theme](design/60-dark-integrations.png)
<img src="design/61-phone-integrations.png" alt="Phone: Integrations" width="260"> <img src="design/62-phone-delivery-log.png" alt="Phone: delivery log as a full-screen sheet" width="260"> <img src="design/63-phone-issue-history.png" alt="Phone: issue found in git history" width="260">

## Issue triage

- **Saved views** in the header are presets of the URL filters: Active (default), Assigned to me
  (`assignee=me`), Past SLA (`past_sla=true`), Secrets (`tool=gitleaks`); v0.3 adds Exploited (KEV)
  and Licenses, v0.4 Malicious (`kind=malicious`). Search, sort and project are kept when switching.
- **Filter chips** read as sentences ("Severity is Critical, High"), each with its own remove
  button; "+ Filter" adds severity, status, project, assignee, scanner or past SLA. "Group by"
  (severity or none, remembered per browser) and "Sort" sit on the right.
- **Groups** are collapsible with counts. Medium, Low and Info start collapsed when they hold 10
  or more issues, unless the open issue is in them.
- **Split view** from 1200 px: `/orgs/:org/issues/:id?<filters>` keeps the list on the left
  (compact rows, the open issue marked with an indigo bar) and the issue on the right, with
  previous/next/close controls and "n of m". Below 1200 px the issue is a page with a
  "‹ Issues / KEY" link back to the filtered list. Only known filters are carried in links.
- **Keyboard** (never while typing in a field or while a dialog is open):

  | Key | Action |
  |---|---|
  | `J` / `K` | Next / previous issue (the open pane follows) |
  | `Enter` | Open the selected issue |
  | `Esc` | Close the pane, focus back on its row |
  | `A` | Assign (bulk selection, else the open or selected issue, if allowed) |
  | `X` | Add or remove the selected issue from the bulk selection |
  | `/` | Focus the search box |
  | `⌘K` / `Ctrl+K` | Command palette: jump to an issue by key or title, a project, or a page |

  A footer bar shows these hints on the issue list.

- **Counts (v0.2):** every saved view shows its count from `GET /issues/counts` (for the
  project in scope). While a search narrows the current view, that view shows the live match
  count instead.
- **Export CSV (v0.5):** a small button with a download icon in the filter bar, before "Group
  by" (on a phone, in the Filters sheet), on the org list and on a project's Issues tab. Everyone
  who sees the list sees it; it is disabled, with a tooltip, when no issue matches. It downloads
  `GET /orgs/{org}/issues/export.csv` with the list's current filters (the project of a project's
  tab included, no paging): fixed columns (key, project, title, severity, status, scanner, rule,
  file and line, target, CVE, KEV, EPSS, assignee, due, created, updated), never descriptions,
  snippets or comments, and cells a spreadsheet would run as a formula start with an apostrophe
  (the server does this). While it runs the button reads "Exporting…". Success toast: "Issues
  exported as warden-issues-acme-engineering-2026-11-02.csv." When the server cut the file at
  50,000 rows (`X-Warden-Truncated: true`) the file is still saved and a warning toast that stays
  says "Export cut off. Only the first 50,000 rows were exported. Narrow the filters to export the
  rest." 429: the usual rate-limit toast with `Retry-After` ("Try again in 2 minutes"); 422: "Warden
  couldn't export with these filters. Clear them and try again."; other errors as in "Error
  messages". How the file is fetched and saved: see "Security rules for the UI".
  **v0.7: complete or not saved.** If the server fails after the first row, the response just
  ends (over HTTP/2 without an error), so before saving the page checks the file's end line: a
  complete export ends with exactly `#warden:end rows=<N>`, N being its data rows. When that line
  is missing or N doesn't match the rows, nothing is saved and an error toast says "The export
  was cut off. Nothing was saved; try again." (the button is back to "Export CSV" for the retry).
  A file the server cut at 50,000 rows still has its end line, so it is saved with the warning
  above. The end line stays in the saved file; a spreadsheet shows it as a last row.

## v0.2 screens

### Overview

- First item in the navigation (`/orgs/:org/overview`); the org still opens on Projects.
- One row of filters above everything they scope: range as a segmented control (30, 90, 180
  days; `?days=`) and a project select (`?project=`). Changing them keeps the previous charts
  on screen at reduced opacity until the new data arrives (no skeleton flash).
- Stat strip: open now (last day of `open_by_day`), new and fixed in the range, open past SLA
  (`sla.open_overdue`, in the danger colour when above 0).
- **Open issues by severity:** small multiples, one panel per severity, rather than a stacked
  area: Critical and High are too close in colour to share a chart, so each panel is named
  by its label and colour is only a second cue. 2 px line with a 10 % area wash, the current
  value and the change over the range in the panel header, each panel on its own scale (said
  in the subtitle, the maximum on the axis). One crosshair runs through all four panels and
  every header shows the value for that day; the group is focusable and the arrow keys
  (Shift for a week, Home/End, Esc) move the crosshair.
- **New vs fixed:** columns around one zero line, new above (accent) and fixed below (the
  verified green), on one scale. Per day for 30 days, per week (7-day buckets ending today)
  for 90 and 180. Columns are at most 24 px with a 4 px rounded end; hovering a column shows
  both values. A legend with the totals sits in the card header.
- **Time to fix:** a horizontal bar per severity (mean hours from found to first fixed or
  verified, for issues fixed in the range) with the value at the tip ("2.2 days");
  `null` reads "No fixes".
- **SLA compliance:** the share of SLA outcomes that met the SLA, `fixed_in_time ÷
  (fixed_in_time + fixed_late + open_overdue)`, as a large figure, a 100 % bar with 2 px gaps
  (in time green, late amber, open past SLA red) and a legend with the counts.
- Every chart card ends with "Show the data as a table" (a `<details>` with a real table, the
  text alternative for every chart); charts that aren't interactive carry a summary in
  `aria-label`. Colours are theme tokens, so both themes work; text never takes a series colour.

### Project settings

Cards in this order; a project owner or security lead (`manage_project_members`) edits, everyone
else reads.

- **General:** the v0.1 details plus Status (Active / Archived on a date).
- **API tokens:** table of name with the prefix only (`wdn_k7m2q4xa_…`), scopes, created
  (date and by), last used, status (Active with the end date, "Expires in n days" in amber
  within 7 days, Expired, Revoked with the date). Revoked rows are dimmed; "n active of m"
  under the table. "Create token" needs `run_scan` as well (a token scans as its creator): an
  org admin who isn't a project member sees it disabled, with the reason, and can still list
  and revoke. Archived projects can't get new tokens.
- **Create token dialog:** name (1–80, "say where it's used"), scopes as cards (Run scans
  `scan:write`, default on; Read issues `issues:read`; at least one), expiry (7, 30, 90
  (default), 180 days, 1 year, with the date). After "Create token" the same dialog shows the
  token once: a warning banner ("Copy the token now. This is the only time Warden shows it…"),
  the token in a read-only mono box that is focused and selected, a Copy button whose result
  is announced in a polite live region (or, when the Clipboard API fails, the text stays
  selected and the message says to press ⌘C / Ctrl+C), the hint to store it as `WARDEN_TOKEN`,
  and "Done".
- **Revoke:** confirm dialog naming the token and its prefix ("CI jobs that use it start failing
  at once. This can't be undone."), danger button "Revoke token".
- **CI setup:** three steps (create a token with `scan:write`, store it as the CI secret
  `WARDEN_TOKEN`, add the job), then tabs (ARIA tabs, arrow keys) for GitHub Actions and
  GitLab CI with a Copy button. The snippets run `warden scan --url <this server> --org <org id>
  --project <project id> --fail-on high` and read the token from the CI secret; no token is
  ever written into a snippet, not even right after one was created. A note explains the exit
  codes (1 gate failed, 2 error).
- **Auto-assign rules:** an ordered list; the first matching rule wins and only new issues are
  assigned. Each rule is a fieldset ("Rule n") with path glob (mono, ≤ 200 characters), scanner
  (Any or one), severity at least (Any or one) and the assignee (project members with their
  role). Move up / down and remove are icon buttons with names ("Move rule 2 up"); after a move
  focus stays on the moved rule and a live region says "Rule moved to position 1 of 3".
  Errors under the fields: no condition, glob too long or not printable, no assignee, an
  assignee who left the project ("Former member (skipped)" in the select); at most 50 rules.
  Server field errors (`items[i].…`) map to the rule. "n of 50", "Discard changes", "Save
  rules" (enabled when something changed). Without the permission the rules read as sentences
  ("Path matches deploy/** and severity is High or above → Linh Tran").
- **Archive / Unarchive** (org admin, security lead): a card with a red border, explaining what
  stops and what stays, and a confirm dialog.
- **Archived projects:** a warning-coloured strip under the project header ("Archived Oct 6,
  2026. This project takes no new scans…", with "Unarchive…" for those who may), an Archived
  tag in the title, no "Upload .zip" button, and the New scan card replaced by a disabled drop
  zone. The Projects page hides archived projects unless "Show archived" is ticked
  (`?archived=1`), where they carry an Archived tag. The scan history names the token for scans
  run from CI ("via token GitHub Actions (main)").

### Org settings

`/orgs/:org/settings`, "Settings" under Organization in the navigation. SLA policy: one field
per severity (whole days, 1–365, text inputs with a "days" suffix so scrolling can't change
them), and "Also recalculate the due dates of open issues" (`recompute_open`) with what it
does. "Save policy" is enabled once something changed; the toast says whether open issues
were recalculated. Without `configure_policy` the values are shown as text with "Only security
leads can change the SLA policy."

### Sign-in settings

Two more cards below the SLA policy on `/orgs/:org/settings`, from `GET /orgs/{org}/sign-in`.
Org admins and security leads see them; members don't (the API answers them 403), so the page
never requests the endpoint for a member. Not tabs: the page is short, and one scroll keeps
every setting in view.

- **Identity provider** (read-only for everyone): a short line that sign-in methods (single
  sign-on, social login, passkeys) are set up at the identity provider, not in Warden, and that
  changing the provider is a server setting for the operator (README "Sign-in and identity
  providers"). Then a key/value list: issuer, audience and algorithms (mono); signing keys
  "Discovered from the issuer" or "Pinned to <keys URL>"; key status as a dot and a sentence:
  OK (green) "2 signing keys loaded, last refreshed 7 min ago" (absolute time in the tooltip),
  Error (red) with one plain sentence per category (`unreachable`, `http_status`,
  `invalid_document`, `issuer_mismatch`, `no_usable_keys`, anything else generic) and either
  "Warden keeps using the n keys it already has" or "Until this is fixed, nobody can sign in.
  Tell your operator.", Not loaded yet (grey); and the `amr`/`acr` values that count as a second
  factor. "Open identity provider console" (new tab, `rel="noopener noreferrer"`) appears only
  when `console_url` parses as an absolute http(s) URL; anything else is not linked.
- **Sign-in policy:** one form, one "Save sign-in policy" (enabled once something changed,
  with "Discard changes"; success toast "Sign-in policy saved."). Two sections split by a
  divider:
  - *Require two-factor sign-in for:* a fieldset with a checkbox per org role. Roles in
    `instance_roles` are checked and disabled, with "Required by the server" (linked with
    `aria-describedby`). Under it, from the members list (`OrgMember.mfa`), for the roles
    currently ticked: either a check line "All org admins and security leads have signed in
    with two-factor." or a warning block "n members in roles that require two-factor haven't
    signed in with it: Huy Do, An Nguyen and 3 more." (first 5 names, by role then name;
    deactivated members are left out; `mfa: null` counts as no second factor), and that they
    see "Two-factor sign-in required" until they sign in again. While the ticked roles differ
    from the saved ones the text starts "With these changes, …".
  - *Allowed email domains:* one row per domain (mono text input, visually hidden label
    "Domain n", remove icon button named "Remove example.com"), "Add domain" and "n of 20".
    No rows reads "Any domain". The text says it only limits who can be added as a member,
    existing members stay, and subdomains count only if listed. Checked in the browser on
    save, then live: lowercase after trimming, letters/digits/hyphens/dots, at least one dot,
    no empty label or label starting or ending with a hyphen, at most 253 characters (63 per
    label), no wildcard, no `@`, no duplicates, at most 20. Server field errors
    `allowed_email_domains[i]` go under row i, `allowed_email_domains` and `mfa_roles` under
    their section, anything else in a banner. Focus moves to the first invalid row; adding a
    row focuses it, removing one focuses its neighbour (or "Add domain") and is announced.
  - `MFA_NOT_ENABLED` (409) shows as a banner above the Save button: "Your current sign-in
    didn't use a second factor. Sign in with a second factor first, then require it for your
    own role."
- **Security leads** see the same cards with the policy as text (each role "required" or "not
  required", "Required by the server" where it applies, the overview, the domains as tags or
  "Any domain") and "Only org admins can change the sign-in policy."
- Saving refreshes `/me`, because the effective roles decide `mfa_required_orgs`.

### Notifications

- **Bell:** next to the org switcher in the sidebar header (in the phone top bar, next to the
  avatar). The accessible name carries the count ("Notifications, 3 unread"); the badge shows
  up to 99+. The count is polled every 60 s while the tab is visible and not at all while it's
  hidden; coming back to the tab refreshes it at once.
- **Popover:** "Notifications" with "Mark all as read"; the latest 20 (then "Load older"), each
  with an unread dot, the server's title (as text), who and when, and the org when the user is in
  several; a check button marks one read. Opening one marks it read and goes to its link. Links
  are followed only when they are same-origin app paths (`/…`, not `//…` or a URL); otherwise
  the item has no link. Footer link to the preferences.
- **Preferences** (user menu → Notification preferences; `/orgs/:org/preferences`): one row per
  type with what it means and an Email switch (a checkbox with `role="switch"`). Defaults: all
  on except "Scan finished". These are the user's own and apply in every org.
- **User menu:** the person at the bottom of the sidebar is now a menu button (email,
  Notification preferences, Sign out).

### Two-factor sign-in required

When `me.mfa_required_orgs` lists the org, or any request in the org answers `MFA_REQUIRED`, the
org's pages are replaced by one full-page state: "Two-factor sign-in required", why (the role
in that org needs it; this session didn't use it), what to do, a primary "Sign out and sign in
again" button, and links to the user's other orgs. The org's navigation, search and data stay
unloaded behind it; the org switcher, theme and bell still work. It is never shown as a 403 or
a toast.

### Code splitting

Every page is its own chunk, loaded on first visit (`React.lazy`, a Suspense skeleton in the
org and project layouts after the usual 300 ms). React, the router, TanStack Query and
oidc-client-ts are vendor chunks preloaded next to the entry, cached across Warden upgrades.

### Mock mode (v0.2)

`npm run dev:mock` also has: tokens (active, expiring, expired, revoked; a created token is a
plainly fake `wdn_<prefix>_mocksecret…`), auto-assign rules on WEB, notifications, preferences,
deterministic metrics per project, an archived project (LEG), a read-only org (Acme Labs, where
the user is a member) and an org that requires MFA (Acme Security). `?mock_bulk=1` adds 240
tokens and 300 notifications to check long lists. Sign-in settings: `?mock_role=org_admin` (or
`member`) changes the user's role in Acme Engineering, so the policy form can be edited;
`?mock_keys=error` / `?mock_keys=not_loaded` show the other key states; Acme Engineering
allows only `acme.example`, so adding anyone else shows the domain error;
`?mock_error=MFA_NOT_ENABLED` makes saves fail with the 409.

## v0.3 screens

### Image scans (Scans tab)

The New scan card has a **Source code / Container image** switch (`aria-pressed`). Image mode
takes the plain `.tar` from `docker save` (`.tar.gz` and `.zip` are refused) up to
`limits.image_upload_max_mb` (default 2 GB). "Image repository" is required (the contract
pattern: lowercase, no tag); pasting `repo:tag` moves the full reference to "Image reference
(optional)" and announces it. The card shows copyable `docker save -o app.tar IMAGE` and
`warden scan --image IMAGE`. The scanner is fixed to Trivy; the button reads "Scan image". (v0.7
wave 2 changes this: image scans offer Trivy and Gitleaks, and the card points at "Image from a
registry"; see "v0.7 screens".)
History rows and the scan panel show an **Image** tag with the image reference (or target); the
panel adds "Issues tracked under <target>", and "View issues" opens the issue list with
`?target=`. `IMAGE_*` errors count as Rejected.

### SBOM

A completed or partial scan with `sbom` shows a "Software bill of materials" box: "CycloneDX
JSON · n components · size" and **Download SBOM (CycloneDX)**. Each click calls
`GET …/sbom` and starts a browser download through a temporary `<a download>`, only for
absolute http(s) URLs; the file is never fetched or rendered by the app. Then the box shows the
SHA-256 and a toast confirms. An expired SBOM (404) shows inline: "This scan's SBOM is no longer
available…".

### Exploit data in the issue list and issue page

- **List:** dependency rows show a red **KEV** tag (accessible name "Known exploited (CISA
  KEV)") and "EPSS 94%"; license issues a **License** tag; image issues' location starts with
  the target. Sort "Exploit probability" (`-epss`). Filters: Type (Vulnerabilities /
  Licenses), Known exploited (an on/off chip), EPSS ≥ 1 / 10 / 50 %, Source (Source code /
  Container images), Image (text, contract pattern, suggestions from loaded issues). Saved
  views with counts: **Exploited (KEV)** (`kev=true`) and **Licenses** (`kind=license`). On a
  phone the filters are in the Filters sheet.
- **Issue page:** an **Exploitation** card before Where: the KEV block (date added, a
  ransomware line when KEV says so, a "CISA KEV catalog" link in a new tab with
  `noopener noreferrer`), then the EPSS percentage with "higher than x% of scored CVEs", and the
  note that KEV and EPSS help decide what to fix first but don't change the severity or the
  SLA. CVE ids link to NVD only when they match `^CVE-\d{4}-\d{4,7}$`. License issues read
  "License <SPDX> (<category>) in <pkg ver>" with no upgrade line; image issues "Image <target> ·
  <path> · pkg ver → upgrade to fixed". The Details card gains License, Image and Exploitation
  rows.
- **Overview:** a fifth tile, **Known exploited** (`IssueCounts.kev`), links to
  `/issues?kev=true` with the project filter carried over.

### Org settings: license policy

A card under the sign-in cards, with an On/Off dot in its header, a short intro and the note
that license data depends on the lockfile (npm, Cargo and images have it; `go.mod` and
`requirements.txt` don't).

- *By category:* seven rows (name, one-line help, a select **Allow / Review · Medium issue /
  Block · High issue**) and **Apply recommended preset** (forbidden → Block, restricted →
  Review, the rest Allow; disabled when already applied).
- *Deny* and *Allow:* SPDX ids as chips with "Remove X from Deny" buttons, an input that takes
  pasted lists, and "n of 100". Ids are checked against the SPDX pattern; duplicates and a
  Deny/Allow overlap are refused regardless of case.
- The form says when the draft turns the policy off. Discard and Save work as in the sign-in
  form; 422 field errors map to `categories.x`, `deny[i]` and `allow[i]`; the toast says the
  policy applies from the next scan.
- People who aren't security leads see it as text: "Off. No license issues are created…", or
  the categories and lists.

### Org settings: vulnerability data

Every member sees one row per feed (Trivy DB, CISA KEV, FIRST EPSS): Up to date / Out of date /
Not loaded yet, "Updated <relative> · <absolute>", the record count and when it was loaded.
Stale rows get a warning tint, and a banner reads "Out of date or missing: … Ask your operator
to run `make mirror` daily."

### Mock mode (v0.3)

`?mock_vuln=fresh|stale|missing` switches the vulnerability data. Acme Labs' license policy is
off. Name an image upload `…multiple….tar` or `…invalid….tar` to see a rejection. SBOM links
are not followed in mock mode.

## v0.4 screens

### Components

`/orgs/:org/components`, "Components" under Issues in the navigation (and in the command palette,
with "Malicious packages"). The data is each (project, target)'s latest scan where Trivy ran, so a
component that leaves the lockfile leaves the page with the next scan; history stays in each scan's
SBOM. Members see their projects, org admins and security leads every project; archived projects
are left out.

- **Filters** in the URL, checked before they reach the API: the search box (`?q=`) takes a name
  prefix, or a name and an exact version ("xz 5.6.0", "log4j-core@2.14.1"; an npm scope such as
  `@acme/ui` stays part of the name); ecosystem (v0.5: the inventory's own ecosystems with their
  counts from `GET …/components/ecosystems`, most first, "npm (1,204)"; until that loads, or if it
  fails, the fixed list npm, PyPI, Go, Maven, crates.io, RubyGems, NuGet, Packagist, deb, apk, rpm;
  a value outside the contract's pattern is never offered, and a valid value from the URL that
  isn't listed stays selectable, without a count); project; and
  **Malicious only**, an on/off button (`aria-pressed`). "Clear" resets them. On a phone the search
  stays on the page and the rest is in the Filters sheet (a checkbox for Malicious only).
- **Table:** component (mono name, with a red **Malicious** tag whose accessible name is "Malicious
  package (OSV advisory)"), version, ecosystem, licenses, projects (and "· n targets" when one
  project has it in several), open issues (active Trivy issues on that package version). 50 per
  page, "Load more" (cursor). There is no total count in the contract, so the footer says
  "Showing n components".
- **Used in:** the component name is a button (`aria-expanded`); from 1200 px the panel opens beside
  the table (focus moves to its heading; Close returns focus to the row), between 800 and 1200 px as
  a dialog, on a phone as a full-screen sheet. It shows the purl as text, the ecosystem and
  licenses, a red block for a malicious version ("Remove it and rotate any credentials the build had
  access to", with a link to the malicious-package issues), then one entry per project, target and
  path from `GET …/components/usage`: the project (a link to its Components tab, narrowed to that
  target and name), "Source code" or an **Image** tag with the repository (a link to the project's
  issues in that image, only for a well-formed repository), the lockfile or layer path as mono text,
  "Scanned 2 h ago" (a link to that scan) and the first-seen date.
- **Empty states:** "No components yet" (they appear after a scan where Trivy runs: lockfiles such
  as package-lock.json, go.mod or poetry.lock, and container images) and "No components match these
  filters" with the filters in words and "Clear filters".

### A project's Components tab and targets

- A **Components** tab between Scans and Members: the project's components with where each one is
  (target and path) and the first-seen date, filtered by name prefix, ecosystem, target (All
  targets / Source code / each image repository from `GET …/targets`) and Malicious only. The
  target filter is `?target=(source)` for source code (parentheses
  can't occur in a repository) and is sent as `target=` (empty), as the contract asks.
- **Image filter on the issue list:** the free-text field is gone. With a project in scope (its
  Issues tab, or the project filter on the org list) the Image filter offers the project's image
  repositories from `GET …/targets`. v0.5: without one, it offers every visible project's image
  repositories from `GET /orgs/{org}/targets?kind=image` (the issue list's visibility, archived
  projects left out), grouped by project: a "WEB · Web storefront" heading per project in the
  "+ Filter" menu (each group a `role="group"` named by it), an `<optgroup>` in the phone sheet.
  The filter value is the repository, so picking it under one project lists that repository's
  issues in every visible project. A target already in the URL keeps its chip and stays listed
  (under "From the link" when no visible project has it). No images anywhere: the filter isn't
  offered.

### Malicious packages

An OSV `MAL-` advisory that lists a package version in the inventory makes a **Critical** Trivy
issue with rule id `malicious:<MAL id>`, at scan time or later without a scan. Advisories create or
reopen issues; they never fix, hide or downgrade one, and the usual auto-fix, gate, SLA and
exceptions apply.

- **List:** a red **Malicious** tag beside the title (no KEV/EPSS marks), the Type filter gains
  "Malicious packages", and the saved view **Malicious** (`kind=malicious`) shows
  `IssueCounts.malicious`.
- **Issue page:** a **Malicious package** card first, with a red border: "<pkg> <version> is listed
  as malicious", what installing it means, "Advisory MAL-…" linked to
  `https://osv.dev/vulnerability/<id>` (new tab, `noopener noreferrer`) only when the id matches
  `^MAL-\d{4}-\d{1,8}$` (otherwise the id is text), then **"Remove this version and rotate any
  credentials the build had access to."** and that it moves to Fixed when the package is gone from
  the next scan. Where reads "<pkg> <version> · remove this version" (never "no fixed version
  yet"); How to fix falls back to the same sentence; Details gains an Advisory row. An issue opened
  by an advisory without a scan shows the server's note in Activity ("Created “Found by
  malicious-package advisory MAL-… (no scan)”") instead of "from a scan".
- **Overview:** when `IssueCounts.malicious > 0` (for the project in scope), a red banner above the
  tiles: "n malicious-package issues are open", what to do, and "View malicious-package issues".
- **Notifications:** the preference "Malicious package found" (`component.malicious`, email on by
  default; sent to security leads and project owners).

### SPDX

The SBOM box lists the files the scan has (`Scan.sbom.formats`): "CycloneDX and SPDX JSON · n
components · size (CycloneDX)" and one button each, **Download SBOM (CycloneDX)** and **Download
SBOM (SPDX)**. Each calls `GET …/sbom?format=cyclonedx|spdx` and starts the download through the same
temporary `<a download>` (absolute http(s) only); the box then shows that file's SHA-256. A scan from
before v0.4 has CycloneDX only and shows one button.

### License category

License issues read their category from `license_category`; the title is no longer parsed. A value
outside the seven Trivy categories shows no category.

### Vulnerability data: OSV

One row per OSV ecosystem feed (`osv_mal:<ecosystem>`): "OSV malicious packages · npm", what it is,
the usual freshness, "n advisories · loaded …", and "n advisories skipped: version ranges not
supported" when the loader skipped some. The card says that an OSV advisory opens or reopens a
Critical issue and never closes or hides one, while KEV and EPSS only rank.

### Wave 2: secrets in git history

A **history scan** (`kind: history`) reads every commit of a repository, not only the files of
the current checkout. Only the CLI makes one: `warden scan --history` uploads a `git bundle` of the
repository (a browser can't build one), and only Gitleaks runs. Its issues have the target
`(history)`, so source scans and history scans never fix each other's issues.

- **Scans tab:** history rows and the scan panel show a **Git history** tag and "n commits"
  (`Scan.history.commits`); when `history.truncated`, "Only the newest n commits were scanned
  (the server's limit)". The panel adds "Issues tracked under Git history", and "View issues"
  opens the issue list with `?source=history`. The New scan card stays Source code / Container
  image; under it a line says history scans come from CI (`warden scan --history`, needs the full
  history: `fetch-depth: 0` / `GIT_DEPTH: 0`) with a link to the CI setup card.
- **Issue list:** the Source filter gains **Git history** (`source=history`); a history issue
  carries a small **History** tag beside the title. The Secrets view (`tool=gitleaks`) lists both.
- **Issue page:** a **Found in git history** card first: "Added in commit `abc1234` on <date>"
  (`commit.sha` shortened to 7, the full sha in the accessible name and a copy button; never a
  link, the UI doesn't know the repository host), "and in n more commits" when `commit.count > 1`,
  and the file and line from that commit. Then, in bold: **"Rotate this secret. Deleting the file
  or the line doesn't remove it from history; anyone with a clone still has it."** It moves to
  Fixed only when a later history scan no longer finds it in any commit (after the history is
  rewritten). Where reads "<file>:<line> in commit abc1234"; How to fix falls back to the same
  sentence. The snippet is the masked one, as for every secret.
- **Project targets:** `GET …/targets` lists `(history)` with kind `history`. The Components tab
  target filter and the issue list's Image filter leave it out (history scans have no components
  and aren't images).

### Wave 2: integrations (webhooks and Slack)

`/orgs/:org/integrations`, "Integrations" under Organization in the navigation, for org admins and
security leads (`manage_integrations`); members don't see it, and the page never calls the API for
them. When `GET …/webhooks` says `available: false`, the page shows only a note: the operator must
set `WARDEN_SECRETS__KEY` (README "Notifications"), and "Add" is hidden.

- **List:** one row per webhook: name, a **Slack** or **Webhook** tag, `url_hint` as mono text
  (never a link), events as short labels, "All projects" or "n projects", minimum severity, and
  the state: Active, **Off** (turned off by someone), or **Turned off after failed deliveries**
  (`disabled_reason: failures`, red) with "Turn on again". The last delivery ("Delivered 5 min
  ago", "Failed 2 h ago · HTTP 500"). At most 20; "n of 20".
- **Add / edit dialog:** type (Slack / Webhook, cards; fixed after creation), name (1–80), URL
  (`type="url"`, `autocomplete="off"`, never echoed back: editing shows "Enter a new URL to replace
  it" and an empty field), events (checkboxes, at least one: Scan finished, Issue assigned, Issue
  reopened, Exception requested, Exception decided, Malicious package found), projects (All
  projects, or a multi-select of up to 100), minimum severity for issue events (Any or one).
  The server's URL errors map to the field ("must use https", "resolves to a private address",
  "Slack URLs start with https://hooks.slack.com/services/"). A note says what is sent: keys,
  titles, severities, statuses and links; never code, descriptions, comments, emails or secrets.
  v0.5: the two 409s of `POST …/webhooks` have their own banner in the dialog (the page hides Add
  in both cases, so they only show after a race): `WEBHOOK_LIMIT` "This org already has 20
  webhooks, the most Warden allows. Delete one you no longer use, then add this one." and
  `SECRETS_KEY_MISSING` "Webhooks are turned off on this server: it has no key to encrypt their
  URLs and signing secrets. Ask your operator to set WARDEN_SECRETS__KEY."
- **Signing secret:** after creating a generic webhook, or after **Rotate secret** (confirm: "The
  old secret stops working at once"), the dialog shows the `whsec_…` secret once with the same
  rules as a new API token (warning banner, focused read-only mono box, Copy with a live region,
  "Done"), plus how to verify it (Standard Webhooks headers, a link to README "Notifications").
  Slack webhooks have no secret: the URL is the credential.
- **Send test:** queues a `webhook.test` delivery and opens the delivery log, which polls every
  5 s for a minute. 429 shows "You've sent 10 tests in the last hour. Try again later."
- **Delivery log** (a panel beside the list from 1200 px, a dialog between 800 and 1200 px, a
  full-screen sheet on phones, like "Used in"): newest first, 50 at a
  time, "Load older": event type, state (Pending with the next attempt time, Delivered, Failed),
  attempts, HTTP status, and the error in words (`timeout` "No answer within 10 seconds",
  `dns` "The host name didn't resolve", `connect` "Couldn't connect", `tls` "TLS failed",
  `blocked_address` "The host resolved to a private or internal address", `redirect` "The
  endpoint answered with a redirect; Warden doesn't follow redirects", `http_status` "The
  endpoint answered HTTP <status>", `disabled` "Not sent: the webhook was off",
  `key_unavailable` "The server can't read this webhook's URL or secret; edit the URL or ask your
  operator"). Response bodies are never shown (Warden doesn't keep them). v0.5: a segmented
  control under the heading, **All / Pending / Delivered / Failed** (buttons with
  `aria-pressed`), sends `?state=` so a busy webhook's failures don't scroll out of the first page;
  each state keeps its own pages and "Load older", polling after "Send test" refreshes all of them,
  another webhook's log starts on All, and an empty state reads "No failed deliveries in the last
  30 days."
- **Delete:** confirm dialog naming the webhook ("Its delivery log is deleted too").
- **Notification:** the preference "Webhook turned off" (`webhook.disabled`, email on by
  default; sent to org admins and security leads), linking to the Integrations page.

### Wave 2: CI setup (Project settings)

The CI setup card gains two switches that change the snippets:

- **Comment on pull requests / merge requests** adds `--comment auto`. GitHub: the job needs
  `permissions: pull-requests: write` and passes `GITHUB_TOKEN`; GitLab: a project access token
  with `api` scope stored as the masked variable `WARDEN_GITLAB_TOKEN` (`CI_JOB_TOKEN` can't write
  notes), and a rule on `$CI_PIPELINE_SOURCE == "merge_request_event"`. The note
  says the comment lists counts and the blocking issues (severity, rule, file and line, link),
  marks the new ones (`Gate.blocking_new`), is updated in place on every run, and never contains
  code, descriptions or secrets. Warden itself keeps no GitHub or GitLab credentials.
- **Scan git history** adds a second job on the default branch (scheduled nightly) with
  `fetch-depth: 0` / `GIT_DEPTH: 0` and `warden scan --history` (GitHub: an `on: schedule` cron,
  and the scan job skips scheduled runs; GitLab: a rule on a pipeline schedule for the default
  branch, which the user creates). Both switches only change the snippet; nothing is saved, and
  no snippet contains a token (`src/lib/history.test.ts`).

### Mock mode (v0.4 wave 2)

WEB has a history scan (2,481 commits, not truncated) with two history issues: an AWS access key
added in 3 commits and a Slack token added in one, and an older history scan rejected with
`BUNDLE_INCOMPLETE`. Acme Engineering has two webhooks: a Slack channel (Active, all projects,
Critical and above, a log long enough for "Load older") and a generic webhook, "Ticket relay",
turned off after failed deliveries, with a delivery log mixing every state and error; a test sent
to it fails a few seconds later, to Slack it is delivered. A created webhook's secret is a plainly
fake `whsec_…` built at runtime. `?mock_integrations=unavailable` shows the "operator must set the
key" note; `?mock_role=member` hides the page.

### Mock mode (v0.5 wave 2)

Every new endpoint has a mock route. The CSV export applies the list's filters and the server's
apostrophe rule; `?mock_export=truncated` marks it cut at 50,000 rows, `?mock_export=rate_limited`
answers 429 with `Retry-After: 120`, `?mock_export=invalid` a 422 (v0.7: the export ends with its
end line, `?mock_export=cut` drops it with the last row, `?mock_export=miscount` counts one row
too many; both show "The export was cut off"). "Verify chain" passes, and
`?mock_audit=broken` names a changed entry on the first page of the log; it is recorded as
`audit.verified`, refused for members and limited to 10 an hour. Audit entry ids are numbers, as
in the contract. PAY has an image scan (`ghcr.io/acme/payments`), so the org-wide Image filter has
two groups. The ecosystem list and the delivery state filter come from the inventory and the logs
above; adding a 21st webhook answers `WEBHOOK_LIMIT`, and with `?mock_integrations=unavailable`
`SECRETS_KEY_MISSING`. Bulk assign skips issues whose project the assignee isn't a member of and
says how many.

### Mock mode (v0.4)

Projects and issues now belong to one org: Acme Labs has its own project, LAB (the caller is a
developer there and a plain member of the org). The inventory covers WEB (npm, Go, the
`ghcr.io/acme/api` image with Debian and Maven packages), PAY and LAB (PyPI); LEG is archived and
never listed. Two made-up advisories: `acme-ui-icons` 3.1.4 (npm, PAY, found by a scan) and
`acme-dataloader` (PyPI, every version, LAB, found without a scan). Scans older than four days have
CycloneDX only. `?mock_vuln=stale|missing` also covers the OSV rows; `?mock_role=member` limits the
inventory to the caller's projects.

## v0.6 screens: Scan rules

v0.6 wave 1 lets an org write its own **Opengrep** (code patterns) and **Gitleaks** (secret
formats) rules. They run in every scan of the projects they apply to, next to Warden's built-in
rules, and their findings carry the rule id `org.<key>` (the `id` inside the rule's body). They
**only add findings**: a rule can't ignore, allowlist, exclude a path or fix anything (the server
refuses those keys, and regular expressions RE2 can't compile), and turning a rule off or deleting
it never fixes or closes its issues. Everyone who sees results reads the rules
(`view_results`); org admins and security leads (`manage_rules`) add, change, test and delete
them. API tokens can't use these endpoints.

### List

`/orgs/:org/settings/scan-rules`, **Scan rules** under Organization in the navigation (between
Integrations and Settings; Settings is no longer marked current there), a **Scan rules** card at
the end of Org settings ("Manage scan rules" / "View scan rules"), and in ⌘K ("Scan rules
(Opengrep and Gitleaks)"; "New Opengrep rule" and "New Gitleaks rule" for `manage_rules`).

- **Tabs** in the header: Opengrep / Gitleaks (links, `?tool=`), each with its count. The page
  loads the whole list once (`GET …/scan-rules`, at most 200 per scanner) and splits it.
- **Table:** rule (name as a link to its page, `org.<key>` in mono under it), severity, **Runs**
  (an on/off switch, `role="switch"`, named "run <name> in scans"; text On/Off without
  `manage_rules`), projects ("All projects" or "n projects"), last changed (relative time with
  the absolute one in the tooltip, "by <name>"). Off rules are dimmed. Newest change first.
  "n of 200 Opengrep rules" under the table; at 200 the Add button goes and a line says why.
- The switch PATCHes `{version, enabled}`. Toasts: "“No eval” is on. It runs from the next
  scan." / "“No eval” is off. Scans stop running it; the issues it found stay open."
  `VERSION_CONFLICT` is a warning toast ("Someone changed this rule. “No eval” changed while you
  had this page open. The list now shows the latest version; try again.") and the list reloads.
- **Empty state** per tab: "No Opengrep rules yet", what such rules are for (Opengrep: banned
  functions or unsafe calls of your own framework; Gitleaks: your own secret formats, such as
  internal API tokens), that findings become issues with `org.<key>`, and in bold "They only add
  findings." with: an org rule can't ignore, allowlist or exclude anything, Warden's built-in
  rules still run, and turning a rule off or deleting it doesn't close its issues. "Add an
  Opengrep rule" for `manage_rules`.
- Without `manage_rules`: the same list with "Only org admins and security leads can add or
  change scan rules.", no switches and no Add. A 403 from the API shows the 403 page.

### Rule page and editor

`/settings/scan-rules/new?tool=opengrep|gitleaks` (a page, not a dialog: the body needs the
room, and the test and delete dialogs open from it) and `/settings/scan-rules/:id` with **Rule /
History** links in the header (`?tab=history`). A "‹ Scan rules" link goes back to the right tab.
Under the header: the scanner tag, `org.<key>`, severity, the version and who changed it when.

- **Name** (1–200 characters).
- **Rule (YAML)** / **Rule (TOML)**: a plain `<textarea>` in JetBrains Mono, 20 px lines,
  `wrap="off"`, spellcheck and autocorrect off, with a line-number gutter beside it (hidden from
  screen readers; it scrolls with the textarea). No rich editor and no syntax colouring, so
  nothing is ever rendered as HTML. A new rule starts from a short template. The hint says one
  rule per body, its id is the key, no allowlists, ignores or path exclusions, and "n KiB of
  64 KiB" (UTF-8 bytes; more is refused in the browser).
- **Check:** 600 ms after typing stops, the body goes to `POST …/validate` (a newer check aborts
  the older one; nothing is cached). The line under the editor (`role="status"`, polite) reads
  "Checking…", "✓ Warden can use this rule. Findings carry org.<key> · High", "2 problems. Warden
  can't use this rule until they're fixed." or "Couldn't check the rule: … Warden checks it again
  when you save." **Problems** with a line mark that line in the gutter (red number with a bar)
  and are listed in a red block under the editor ("Line 7:5 “paths” isn't allowed: org rules
  only add findings"); each "Line n" is a button that puts the caret at that line. Problems
  without a line are listed as text. The textarea gets `aria-invalid` and `aria-describedby` on
  the list.
- **Warden will store:** when the check passes, a `<details>` shows the canonical body the server
  returned, as plain text with line numbers (no diff): Warden stores and runs the rule as it
  rendered it from what it understood, so comments and formatting aren't kept.
- **Where it runs:** All projects (including later ones) or Only these projects (checkboxes, up to
  200; projects the caller can't see stay selected and are counted), and the switch **Run this
  rule in scans** ("Turning it off stops new findings from the next scan. It never closes the
  issues the rule already found.").
- **Save** ("Add rule" / "Save rule", enabled once something changed, with "Discard changes")
  runs the check first and doesn't send a body with problems; then `POST` or `PATCH` with the
  version that was read and only the fields that changed. `RULE_INVALID` (422) puts
  `metadata.problems` at their lines the same way. `CONFLICT` (409) on create: "A Gitleaks rule
  with this key already exists, or the org has the most rules Warden allows (200 per scanner,
  1 MiB in all). Change the id in the rule, or delete a rule you no longer use."
  **`VERSION_CONFLICT`** (409): a warning banner above the form, "Someone changed this rule while
  you had it open. Your change wasn't saved. Reload to see the latest version, then make your
  change again." with **Reload rule**; the form is locked until then and the unsaved text stays
  readable (and copyable) in "Your unsaved text" below. Never retried automatically.
- **Delete** (a red "Delete this rule" card): a dialog "Delete “No eval of request data”?",
  "Scans stop running it from the next scan.", a note in bold "**Its issues stay open.**
  Deleting a rule never fixes or closes what it found; a security lead can close them.", and
  "Type `no-eval-of-request-data` to confirm" (the key exactly, or `org.<key>`); **Delete rule**
  stays disabled until it matches. `DELETE ?version=`; a `VERSION_CONFLICT` shows in the dialog.
- **Read-only** (without `manage_rules`): scanner, "Findings carry org.<key>", severity, Runs,
  projects by key, created by and when, and the stored body as text with line numbers.

### Test on a snippet

"Test on a snippet…" next to Save opens a dialog (at most 720 px wide). It tests the
body as it is in the editor, saved or not.

- **File name** (mono, `^[A-Za-z0-9._-]+$`, ≤ 255; Opengrep picks the language from the
  extension: `app.js`, `main.go`) and **Snippet** (mono textarea, "n KiB of 64 KiB"; more is
  refused), with: "Warden deletes the snippet when the run ends and never stores it with the
  results. Don't paste a real secret: use a made-up value in the same format."
- **Run test** → `POST …/tests` (202). Then `GET …/tests/{id}` after 1 s, 2 s, 3 s, then every
  5 s, until the state is `done` or `failed`, and never for more than 3 minutes. The state line
  (polite): "Queued · waiting for a scanner worker…", "Running in the scanner sandbox…", "2
  findings, on lines 3 and 7." or "No findings. The rule didn't match this snippet."
- **Findings:** "Line 3" / "Lines 7–8" in mono and the rule's message, then the snippet the way it
  was sent, with line numbers and the found lines highlighted (the issue page's flagged-line
  style, plus "(found)" for screen readers). Gitleaks adds "Gitleaks findings are reported by
  line only, never with the matched text." The note under it: "The snippet was deleted when the
  run ended. Warden keeps only the line numbers and the rule's message, for 24 hours."
- **Failed:** an error banner "The test failed." with the reason: `timeout` "The scanner didn't
  finish within its time limit. Make the rule's patterns narrower, or test a shorter snippet.",
  `scanner_failed` "The scanner failed on this rule and snippet. Check the file name's extension
  matches the snippet's language, then try again; if it keeps failing, tell your operator.",
  `rule_invalid` "The scanner refused the rule as Warden rendered it. …"; anything else "The test
  failed. Try again; if it keeps failing, tell your operator." After 3 minutes without a result:
  a warning "No result after 3 minutes. The scanner workers may be busy. Warden stopped asking;
  run the test again later."
- **429** (20 tests per user per hour), in the dialog, not a toast: "You've run 20 tests in the
  last hour, the most Warden allows. Try again in 40 minutes." (from `Retry-After`).
  `RULE_INVALID`: "Warden can't use this rule. Fix it in the editor first:" and the problems.
- "Change the snippet" goes back to the form with the snippet still there.

### History

`?tab=history`: **Versions**, newest first, 50 at a time with "Load older versions"
(`GET …/versions`): "Version 4", a **Current** tag on the rule's version, who and when, what it
changed compared with the version before ("Created for 1 project", "Turned on", "Turned off",
"Projects: 1 project → All projects", "Renamed from “No eval”", "Rule changed"), and its state
("On · All projects · <first 12 of the SHA-256>"). **Compare versions:** two selects (From,
To; by default the previous and the newest) and a line diff of the two bodies: "2 lines added, 2
removed from version 3 to version 4." plus the other changes ("Also: Turned on."), then the
lines in a code block with both line numbers, "−" and "+" signs (removed red, added green; the
words "Removed:" / "Added:" for screen readers). The diff is a small LCS over lines in
`src/lib/scanRules.ts` (no dependency); past 4 million cells it shows the changed middle as
removed then added.

### Issue page and scan panel

- **Issue page:** an issue from an org rule (`Issue.org_rule`) has an **Org rule** tag (indigo)
  beside its severity and status, and an **Org rule** card after the malicious-package card:
  "Found by **No eval of request data**, one of your org's own Opengrep rules ·
  `org.no-eval-of-request-data`", the name linked to the rule's page while the rule exists (the
  link is built from `scan_rule_id`, a UUID, never from text). Then: Org admins and security
  leads write these rules; the built-in rules ran too; turning the rule off or changing it
  doesn't close the issue, which moves to Fixed when a scan that runs the rule no longer finds
  it. A deleted rule (`name` and `scan_rule_id` null) reads "Found by **a deleted rule**" with
  the rule id, no link, and "The rule was deleted, so no scan runs it any more and none will fix
  this issue. It stays open until someone closes it."
- **Scan panel:** a scan that ran org rules (`Scan.org_rules`) lists them after the counts: "Org
  rules · 3", then per rule its name (a link to the rule that ran while it exists), `org.<key>`,
  the scanner and "version 2 (now 4)" when the rule changed since; a rule that no longer exists
  reads "Deleted rule org.no-pickle-loads · Opengrep · version 2". Under them: "Issues from an
  org rule are fixed only by scans that run it." v0.7: the rule that ran is found by
  `ScanRuleRef.scan_rule_id`, so a rule deleted and added again with the same key reads as the
  deleted rule and never links to the new one (whose versions are not the ones that ran). Only a
  scan recorded before v0.7 (`scan_rule_id` null) falls back to the current rule with that
  scanner and rule id (`ranRules` in `src/lib/scanRules.ts`).

### Security rules (Scan rules)

- Rule names, keys, bodies, the server's problems and test findings are text from users and
  scanners: rendered as React text, never as HTML (no `innerHTML`, no rich editor, no syntax
  highlighting library). The canonical body and the diff are text in `<pre>` blocks
  (`src/test/scanRules.test.tsx` renders hostile names and bodies).
- **The snippet** is kept in the test dialog's component state only and dropped when the dialog
  closes (the dialog unmounts; its cached result is removed too). It reaches the API through a
  closure, not as mutation variables (which TanStack Query keeps in its MutationCache), so it is
  never in a query or mutation cache, a query key, the URL, browser storage or a log; only the
  result (line numbers and messages) is cached, under the test's id
  (`src/api/scanRules.test.ts`). The dialog asks for a made-up value instead of a real secret.
- Links to a rule are built from its id only: an issue's `scan_rule_id` must be a UUID
  (`src/lib/scanRules.test.ts`), and the scan panel links only to rules the list returned.
- The UI hides what `manage_rules` doesn't allow; the API enforces it anyway.

### Mock mode (v0.6)

Acme Engineering has three Opengrep rules ("No eval of request data", four versions: created for
WEB as "No eval", made org-wide and renamed, turned off, changed and turned on; "Unsafe YAML load"
on WEB and PAY; "MD5 in payment signatures", off, PAY only) and one Gitleaks rule ("Acme internal
API token"). Acme Labs has none (the empty state, read-only: the caller is a member there);
`?mock_rules=empty` empties Acme Engineering too. The mock checks bodies like the server would
refuse them (more than one rule, `paths`, `exclude`, `allowlist` and other silencing keys,
lookaround and backreferences, a bad id, a missing message, severity, languages or pattern) and
reports each at its line; `sampleRuleBodies` in `fixtures.ts` has a valid and an invalid body per
scanner to paste. Opening "Unsafe YAML load" makes Huy change it a moment later (once), so saving
it shows the `VERSION_CONFLICT` banner, and Reload picks up his version. A snippet test is queued
for 1.5 s, runs until 4 s, then finds the lines that call the rule's pattern (the template finds
`eval(req.body…)` lines: paste two to see "2 findings"); a file name starting with `timeout`,
`crash` or `invalid` fails it with `timeout`, `scanner_failed` or `rule_invalid`. The 21st test in
an hour answers 429. The mock keeps the outcome, never the snippet. Two finished tests are seeded
(2 lines found, and a timeout). WEB's latest scan ran three rules (one at an older version); a PAY
scan ran `org.no-pickle-loads`, since deleted, whose issue shows "a deleted rule". New scans run
the enabled rules in their project's scope. `?mock_error=RULE_INVALID` makes the next write fail.
v0.7: every scan's rules carry `scan_rule_id`, except WEB's `storefront-2.2.zip` scan, recorded
"before v0.7", whose rules are found by scanner and rule id.

## v0.7 screens

v0.7 wave 2 lets Warden **pull an image itself**, by digest only, from a registry, and runs
**Gitleaks on an image's layers** next to Trivy (uploaded `.tar` or pulled). An org's
**registry credentials** say how Warden signs in to a host; without them it pulls anonymously.

### Registries

`/orgs/:org/settings/registries`, reached from a **Registries** card in Org settings ("Manage
registries") and the command palette. Org admins and security leads only (`manage_registries`):
others see neither the card nor the palette entry, and the page shows the 403 state without
calling the API if they open the URL.

- **Intro:** "Credentials Warden signs in with to pull images for scans of <org> (New scan ›
  Image from a registry). Warden pulls only by digest, and only from the hosts listed here or
  anonymously. Passwords and tokens are stored encrypted and never shown again; use a token that
  can only read images."
- **List:** one row per host, sorted by host: the host (mono, bold, text, never a link), "as
  <username>", "Used 2 h ago" / "Not used yet" (the full time in the tooltip) and who added it;
  a red **Refused** / **Unreachable** / **Blocked address** mark from `last_error`, with "Last
  attempt: <words>" under it (`unauthorized` "The registry refused these credentials. Check the
  username and the password or token (a token needs read access to packages), then change them
  here.", `unreachable` "Warden couldn't reach the registry. Check the host name and port, and
  that the registry answers on https.", `blocked` "The host resolves to a private or internal
  address, so Warden doesn't connect to it."; anything else "The last attempt with these
  credentials failed."). Buttons **Test**, **Change**, **Delete** (with the host in their
  accessible names). A footer "n of 20"; at 20, Add is disabled with the reason.
- **Test:** `POST …/registries/{id}/test`; the result goes on the row in a polite live region,
  "Test: Warden signed in to ghcr.io with these credentials." or the error words above, and the
  list refreshes (the test sets `last_error`). 429 (10 per credential per hour) is a toast:
  "These credentials were tested 10 times in the last hour, the most Warden allows. Try again
  later."
- **Add / change dialog:** host (add only; lower-cased, checked like the contract: a dot, an
  optional port, no `https://`, path, user info or IP literal, each with what to do instead;
  on change it is shown as text, "can't be changed; delete these and add new ones for another
  host"), username, and **Password or access token**: `type="password"`,
  `autocomplete="new-password"`, never prefilled; on change "New password or token (optional)",
  empty keeps the stored one, and only changed fields are sent. A note says Warden uses them only
  to pull by digest from that host, and the audit log records host and username, never the
  password. Errors: `SECRETS_KEY_MISSING` and `CONFLICT` (see "API error.code"); field errors under
  their field.
- **Delete:** confirm dialog: "Delete the credentials for <host> (<username>)? Scans then pull
  images from <host> anonymously, so private images there fail with “registry refused access”.
  This can't be undone."
- **Empty state:** "No registry credentials yet". "Warden pulls images only by digest
  (registry/repository@sha256:…), never by tag. It signs in only to the hosts listed here; any
  other image is pulled anonymously, so a private image needs credentials for its host first."
  Button "Add credentials".

### New scan: Image from a registry

The New scan switch has three buttons: **Source code / Container image / Image from a
registry** (`aria-pressed`; `?new=image|pull` opens the card on that mode).

- **Image reference** (mono, `autocomplete="off"`), hint "Pin by digest: registry/repo@sha256:….
  Warden never pulls by tag, because a tag can point to another image tomorrow." It is checked
  before anything is sent, with the contract's pattern last (`PULL_REF_RE`, compared with
  `openapi.json` in `src/lib/registries.test.ts`) and the common mistakes first, each saying what
  to do: a tag or no digest ("Pin the image by digest…"), a tag and a digest ("Leave out the
  tag…"), a scheme, upper case, a digest that isn't `sha256:` and 64 hex, and a first part that
  isn't a host ("Start with the registry host, such as docker.io/library/alpine@sha256:…"; the
  server's pattern would read `library` as a host).
- A copyable `docker inspect --format '{{index .RepoDigests 0}}' IMAGE` prints the digest.
- **Scanners (for images):** Trivy (packages) and Gitleaks (secrets in every layer), both on.
- Note: Warden pulls the image itself and signs in with the org's credentials for its host if
  an org admin or security lead added them under Registries (a link for those who can open it),
  otherwise anonymously; internal addresses are refused. "Nothing is uploaded from this browser.
  The image is deleted as soon as the scan ends." Button **Pull and scan**.
- 429 shows the hourly-limit banner ("Nothing was pulled."); a 422 on `image_ref` goes under the
  field; other errors in a banner in the card.
- **Container image** uploads now offer the same Trivy / Gitleaks choice, and say "Gitleaks reads
  every layer for secrets, also files a later layer deletes. To scan an image without saving it,
  choose Image from a registry."
- **Scans tab:** a pulled scan (`Scan.pulled`) shows no file name: history rows show the Image tag,
  the digest reference and "Pulled from ghcr.io" (the host of the reference); the panel's first
  line is "Pulled from ghcr.io · 191 MB · …". A `PULL_*` failure reads "Pull failed" with the
  words of "Scan error_code", "Nothing was scanned and no issues changed.", and **Pull again**,
  which opens Image from a registry with the same reference.
- **CI setup:** no snippet. The CLI's `--image-ref` only labels an uploaded `--image-tar`; it
  doesn't ask the server to pull, so the UI doesn't offer a pull command for CI.

### Issue page: Found in image layer

An issue with `Issue.image_layer` (a secret Gitleaks found in a pulled or uploaded image) opens
with a card in the warning colours, after "Found in git history":

- Title **"Found in image layer 4 (3f2a9c41b7d0)"**: the index (0 is the base layer) and the
  digest's first 12 hex characters. Then "Layer 4, counting the base layer as 0" (or "The base
  layer") · the file and line · in the image repository.
- "Digest" with the short form shown, the full `sha256:…` in the accessible name and a **Copy
  digest** button. Never a link; a digest that isn't `sha256:` and 64 hex is shown whole, as text.
- When `count > 1`: "It is also in n later layers. This is the lowest one."
- In bold: **"Rotate this secret. Deleting the file in a later layer doesn't remove it from the
  image: every layer ships with it, and anyone who pulls the image can read this one."** Then:
  rebuild the image so no layer ever holds it (a build secret mount, or a multi-stage build), and
  push it; the issue moves to Fixed when a scan of this image no longer finds it in any layer.
  How to fix falls back to the same sentence. The snippet is the masked one.

### Security rules (v0.7)

- The registry password is typed into a password field, sent once and never read back. The form
  drops it from its state as soon as the request is built (`credentialFormReducer`); the request
  body reaches the mutation through a ref, never as mutation variables, so it is never in TanStack
  Query's caches, a query key, the URL, browser storage or the console
  (`src/api/registries.test.ts`). After a failed save the field is empty and its hint says to
  enter it again.
- Hosts, usernames, image references and layer digests are text, never links or markup
  (`src/test/registries.test.tsx` renders hostile ones).
- The UI hides what `manage_registries` doesn't allow; the API enforces it anyway.

### Mock mode (v0.7 wave 2)

Acme Engineering has three credentials: `ghcr.io` (used 2.5 h ago), `registry.acme.example:5000`
(refused: `last_error: unauthorized`) and `harbor.acme.example` (never used); Acme Labs has none.
`?mock_registries=empty` empties the list; `?mock_registries=unavailable` answers
`SECRETS_KEY_MISSING` on add and change. The mock keeps no password. Test signs in to every host
except the refused one, hosts under `.internal` / `.local` (blocked) and `.invalid`
(unreachable); the 11th test of a credential in an hour answers 429. WEB has a pulled scan of
`ghcr.io/acme/api@sha256:…` (Trivy and Gitleaks) whose two Gitleaks issues are in image layers
(an AWS key in layer 4 of 2 layers, a Slack token in the base layer); PAY has one failed pull per
`PULL_*` code. A new pull fails a few seconds after it is queued when the repository name has
`private` (or the host's credentials are refused), `missing`, `huge`, `arm` or `flaky`, or the
host is under `.internal`; anything else runs like an uploaded image.

## v0.8 screens: imported results

v0.8 wave 1 imports another tool's results: a SARIF 2.1.0 file (CodeQL, Semgrep, Snyk Code,
SonarQube, any other as `external.<name>`) or a GitLab SAST report. Only CI makes an import:
`warden import --tool <tool> [--format gitlab-sast] [--category <c>] <file>` creates a scan of kind
`import` (tools `["external"]`, target `(import) <tool>[ <category>]`), uploads the file and
starts it, like `warden scan`. The worker treats the report as hostile input: it drops snippets,
code flows and fixes, keeps paths inside the source root, and screens every text it keeps with
Gitleaks before storing it. Its issues have tool `external` and `external_tool` naming the tool;
an import fixes only issues of its own tool and category, never a Warden scanner's.

Warden's own scanners and imported tools stay apart everywhere: separate filters, a tag with a
dashed border on imported issues (the word says it; the border is a second cue), and the imported
tool's name instead of "external". Every tool name, category, version and text from a report is
rendered as text, never as markup or a link (`src/test/imports.test.tsx` renders hostile ones).

### Scans tab

- **New scan:** no import button. The card stays Source code / Container image / Image from a
  registry; the note under it, which already says history scans come from CI, adds "Results of
  another tool (CodeQL, GitLab SAST, any SARIF file) are imported from CI with `warden import`"
  and links to the CI setup card. A browser has nothing to import: the report is made in CI.
- **History rows:** the file name (`python.sarif`, `gl-sast-report.json`) and an **Imported** tag
  with "CodeQL · /language:python/" (the tool's name and the category, when there is one).
- **Panel:** the first line as for an upload (file, size, time, who). Then the **Imported** tag
  with tool and category, the format ("SARIF" or "GitLab SAST report") and "version 2.23.1"
  (`tool_version`, when the report had one). Once processed: **"14 results read · 1 dropped · 2
  screened by Gitleaks"**, explained under it: "Dropped: results Warden refused (a path outside
  the source root, or over a limit). Screened: strings left out because they looked like secrets;
  Gitleaks checked every text and path from the report before anything was stored." Then "An
  import fixes only issues of its own tool and category, never those Warden's scanners found."
  Before processing the counts are left out. The scanner table is headed **Tool** and its one
  row names the imported tool ("CodeQL"), never `external`. "View issues" opens the issue list
  with `?source=import&external_tool=<tool>`.
- **Failures:** `IMPORT_INVALID` and `IMPORT_TOO_LARGE` read **Report rejected**;
  `IMPORT_SCREEN_FAILED` reads **Import failed** (see "Scan error_code"). Either way "Imports run
  from CI with warden import; run the job again once it is fixed." There is no "Upload a new …".
  A cancelled import reads "Import cancelled".

### Issue list

- An imported issue carries **Imported · CodeQL** beside its title (from `external_tool`, on list
  rows and the issue alike). Its target is never shown as an image;
  the Source column and the compact rows name the tool ("CodeQL").
- **Source** gains **Imported** (`source=import`).
- **Imported from** (`external_tool=<tool>`) is a filter of its own, apart from **Scanner**, which
  keeps Warden's four scanners only. In "+ Filter" it sits under a line after the others; its
  menu says "Results of other tools, imported from CI with warden import.", and Scanner's says
  "Warden's own scanners. Results of other tools are under Imported from." Its choices are the
  tools of the import targets in scope (a project's `GET …/targets`, else
  `GET /orgs/{org}/targets?kind=import`), by name; it is offered only when there are some, and a
  tool already in the URL stays listed. Picking one clears Scanner, and the other way round (an
  issue is either). On a phone both are selects in the Filters sheet. The URL value must match
  the contract's ImportTool pattern, or it is dropped.
- **Export CSV** takes both filters like every other; an imported issue's tool cell reads
  `external:<tool>` (`external:codeql`), as the server writes it.

### Issue page

- **Imported · CodeQL** next to severity and status.
- An **Imported from CodeQL** card, after the Org rule card: "Found by CodeQL (category
  /language:python/) and imported from its report with `warden import`. Warden didn't run this
  tool." and, small: "It moves to Fixed when a later import of the same tool and category no
  longer has it; Warden's own scans never fix it. The report's texts were screened by Gitleaks
  before they were stored, and its code snippets were left out."
- **Where** shows the file and line as for any issue, and no snippet section: "Imported results
  carry no code. Open the file at this line in your repository." (never "No code snippet for this
  finding").
- **Details:** "Imported from" with the tool and the category instead of "Scanner"; no Image row.
  How to fix falls back to "The report gave no fix advice for this rule." (a rule text that
  Gitleaks matched was dropped, and the title is then the rule id).

### Auto-assign rules and CI setup

- The rule editor's Scanner select adds **Imported (any tool)** (`match.tool: external`), so a rule
  can route imported issues, and one set through the API isn't widened to "Any" when edited. Its
  sentence reads "Imported from another tool → …".
- **CI setup** gains a third switch: **Import CodeQL results** on GitHub Actions, **Import GitLab
  SAST results** on GitLab CI. GitHub: a `codeql` job with a language matrix runs
  `github/codeql-action/init` and `analyze` (`category: "/language:<lang>/"`, `output:
  codeql-results`, `upload: never`; both pinned by commit SHA by the user, as the comment says),
  then `warden import --tool codeql --category "/language:<lang>/" … codeql-results/<lang>.sarif`
  with the same `--url`, `--org`, `--project`, `--fail-on` (the gate applies to an import as to a
  scan) and `WARDEN_TOKEN` as the scan job, the file last; the category is explicit, though the
  CLI would take it from the SARIF's `automationDetails.id` without it; one category per
  language, so each import fixes only its own language's issues. GitLab: `include:` of
  `Jobs/SAST.gitlab-ci.yml` and a `warden-import-sast` job (`needs: [semgrep-sast]`) running
  `warden import --tool gitlab-sast --format gitlab-sast … gl-sast-report.json`. The note names
  the other tools (`--tool semgrep`, `snyk-code`, `sonarqube`, `external.<name>`). With history on,
  the import jobs skip scheduled runs. No snippet contains a token (`src/lib/imports.test.ts`).

### Mock mode (v0.8 wave 1)

WEB has a CodeQL import from GitHub Actions (`/language:python/`, SARIF, version 2.23.1, 14 results
read, 1 dropped, 2 screened), a GitLab SAST import (no category, 1 result) and an older Semgrep
import rejected with `IMPORT_INVALID`. Three imported issues: a High CodeQL path injection, a
Medium CodeQL issue whose rule text was screened out (its title is the rule id, no fix text) and a
Medium GitLab SAST SQL injection; none has a snippet. `POST …/scans/import` checks the contract's
patterns (a Warden scanner as the tool is a 422) and the import finishes a few seconds after it is
started; name the file `…invalid…`, `…toolarge…` or `…screenfail…` to see each `IMPORT_*` code.
`external` as a chosen scan tool, `kind: import` on `POST …/scans`, and a malformed
`external_tool` or `source` on the issue list are 422s.

## v0.9 screens: Dynamic scans

v0.9 tests running applications. A **dynamic target** is one origin (`https://app.example.com`) that
belongs to a project. A dynamic scan (kind `dast`) sends it requests with ZAP, Nuclei, Warden's
own scenarios and a TLS check, all through an egress proxy that decides every request again. The
operator turns the feature on for the server; it is off by default.

Three things stand between a target and traffic, and the UI always says which one is missing:

1. **Verified:** the org proved that it controls the host (a DNS record or a file).
2. **Approved:** a security lead other than the requester approved the *current version* for
   active profiles. A passive scan (GET, HEAD, OPTIONS) needs no approval.
3. **Not paused:** the org's kill switch is off.

Everything a target sends back is hostile. See "Security rules" at the end of this section.

### Dynamic scans (org)

`/orgs/:org/dynamic-scans`, under the org's lists in the navigation after Exceptions, with the
number of requests waiting (`pending_approvals`) for those who can approve. Everyone sees the page;
approvals are those of the projects the caller can see.

- **Off on this server** (`enabled: false`): the empty state "Dynamic scanning is off on this
  server", "Whoever runs this Warden server turns it on with `WARDEN_DAST__ENABLED=true`; there is
  no switch in the app." plus what still works: targets, scopes and scenarios can be prepared. The
  navigation entry stays, so nobody has to guess why it is missing.
- **State card:** "Dynamic scans can run" or, paused, a warning banner "Dynamic scans are paused
  for this org. None is running and none starts." with **Resume scans**. **Pause all scans** is a
  danger button that opens a dialog: "Running dynamic scans stop within seconds and none starts
  until someone resumes. Results found so far are kept; a stopped scan fixes no issue." Pausing and
  resuming need `approve_dast` or org admin; others see the state and no button. Beside it, the
  server's ceilings: requests per second, connections, requests and minutes per scan. The paused
  banner also shows on every target page and on a project's list.
- **Approvals inbox:** the Exceptions layout (queue on the left, review panel on the right), tabs
  Pending, Approved, Rejected, Revoked, Expired (`?tab=`, `?id=`). A row: target name, project key,
  environment, how long it waits, who asked.
- **Review panel:** the approver reads everything they allow, not a summary: project, target, base
  URL (text, with Copy), environment (**Production** is a danger pill), who asked and when, the
  reason, how long the approval lasts, the window; then **What scans may do** from the requested
  *version* (`GET …/versions`): included and excluded paths, methods (POST, PUT, PATCH, DELETE
  marked "changes data", DELETE as danger), start paths, the four limits, invalid TLS, the sign-in
  check, the API description and **Signs in as**: each actor with its kind and its user name or client
  ID (written out like any hostile text), and for a login the path and each field's name with what it
  carries (user name, password, one-time code, CSRF token or "a fixed value", never the value). A
  header, bearer token or cookie says "Warden can't tell whose value it is"; a user name that might be
  a key says "user name not shown", as all do for who can't `manage_dast_targets` or `approve_dast`
  (they don't see the login either). A line says that only the target knows whose account a secret
  opens, and each actor says when its secret was set. **Changes since version N, the last one
  approved** (a revoked approval counts, or revoking it would hide what it had narrowed) shows the
  difference, also in the environment and of an API description replaced under the same title (not from the version just before, which would let a harmless
  change hide the one that matters), with "<actor>: new secret, perhaps of another account" for each
  new secret; without an approved version, "No earlier version was approved. Read all of it." If the version can't be loaded, Approve is disabled: nobody approves a scope they can't
  see. If the version is no longer current: "The target changed after this request. It can't be
  approved any more; reject it or wait for a new request."
- **Decisions:** Approve, or Reject with a note (required). An approved request can be revoked with
  a note by anyone with `approve_dast` or `manage_dast_targets`: "Scans that need it stop." The
  requester sees "You asked for this, so someone else has to approve it."

### Dynamic targets (project)

A tab of the project, after Components. `/orgs/:org/projects/:project/dynamic-targets`.

- **List:** name, base URL (text), environment, **State** (Not verified / Passive scans only /
  Active scans approved / Approval pending / Approval expired / Archived), open issues (linked to the
  issue list filtered on the target), last scan. "Show archived" is a toggle.
- **New target** (`…/new`, `manage_dast_targets`): name, key (suggested from the name until
  edited), base URL, environment. The form says that the base URL can't change later and that nothing
  is sent to the host before it is verified. The key and the base URL are checked in the browser
  with the server's rules (one canonical origin: no path, query, user name; ASCII host). Scope and
  limits start with safe defaults and are changed on the target's page.
- Without the permission, "New target" isn't shown and a line says who can add one.

### Target page

`…/dynamic-targets/:target`: name, environment, base URL (text and Copy), the key, and tabs. Each
tab has its own URL: Overview, Scope & limits (`/scope`), Credentials (`/credentials`), Scenarios
(`/scenarios`), Coverage (`/coverage`), Schedules (`/schedules`).

**Overview**

- **Ownership:** verified ("by DNS record, 12 Dec"; checked again before every scan) or the
  instructions: *either* a TXT record (name and value, each with Copy) *or* a file (URL and the
  token as its whole body, each with Copy), and **Verify now**. The last check's outcome is spelled
  out: not found, wrong value, unreachable, blocked (a private address the server doesn't allow;
  only the operator can change that, with `WARDEN_DAST__ALLOW_PRIVATE_CIDRS`). 20 checks an hour.
- **Approval:** the current version's state, until when, the window, the last decision note.
  **Request approval** opens a dialog: reason (20 to 2,000 characters), valid for (1 to 180 days)
  and the scan window: weekdays, from, to (earlier than from = the next day) and time zone.
  Production requires a window; elsewhere it is optional. It says which version is asked for and whom
  its scans sign in as, and sends that version. If the target has another one by then
  (`VERSION_CONFLICT`), nothing is sent: "Someone changed this target. … Close this, read the current
  version, then ask again."
- **Run a scan:** four profile cards (Passive, API, Full, Scenarios), each with what it does. One
  that can't run is disabled **and says why**, the first of: off on the server, paused, archived,
  not your role, not verified, never in production (Scenarios), no API description (API), no
  approved scenario (Scenarios), version not approved, outside the window (with the window), a scan
  is running (linked). The server decides again; its refusal is shown in the same words. Active
  profiles repeat "Changes data on the target". Scenarios may be limited to some.
- **Recent scans** of the target, linked to the Scans tab.
- **Details:** rename and change the environment (a new version: voids the approval), archive.

**Scope & limits**

- The editor: included paths (1 to 100), excluded, start paths (one per line), methods, the four
  limits with the server's ceiling in the hint, fewest endpoints, "Accept an invalid TLS certificate"
  and the sign-in check (path, status, text in the body). Problems show at their field.
- **Saving voids the approval** is said above the save button whenever the current version is
  approved or pending, and the button then reads "Save and void the approval". Before saving, the
  changes are listed in words ("+ /api", "DELETE added", "Requests per second 10 → 20"); a wider
  scope is marked "Allows more".
- **API description:** current format, title and number of operations; replace by choosing a file
  or pasting text (OpenAPI JSON or YAML, GraphQL SDL; up to 900 KB), or remove it. A chosen file is
  read as text in the browser, shown in the box, and sent only on Save.
- **Versions:** who, when, and the change from the version before, in the same words. A scan always
  names the version it ran.
- Saving over someone else's change is `VERSION_CONFLICT`: "Someone changed this target. Reload to
  see it; your changes stay in the form until you do."

**Credentials** (`manage_dast_targets`; others see why the tab is empty)

- Signed-in users ("actors") a scan can act as. The egress proxy signs in; scanners never see a
  password or a token. Kinds: Header, Bearer token, Basic, Cookie, OAuth 2 client credentials,
  Login form. The form shows only what the kind needs. Login: path, form or JSON, fields as
  name → value where the value may be `{username}`, `{password}` or `{totp}`, an optional CSRF
  page and field, an optional JSON pointer to a token.
- Secrets are write-only: password inputs, never prefilled, "Stored encrypted. Never shown again."
  Changing the kind or its settings asks for the whole secret again.
- Adding or deleting an actor, or changing its kind, settings, Default or secret, makes a new version
  of the target: the approval no longer covers it and a running scan stops. That goes for every new
  secret, also a new password for the same user name, because Warden can't tell whose it is. The intro
  and the Secret section say so, and the form says when saving voids the approval.
- A user name or client ID is part of the secret but shown when it is plainly a name and can't be a
  key: in the row, the versions and the approvals, to who can `manage_dast_targets` or `approve_dast`.
  It is information only: "user name", never "signs in as".
- A login's secret asks for a user name only if a field is `{username}`, and for a TOTP secret only if
  one is `{totp}`: a login may name its user in a fixed field.
- A header or field name that overrides the method or URL (`X-HTTP-Method-Override`, `_method`) is
  refused by the server at its field.
- A sign-in, CSRF or token path under an excluded path is refused at its field, and so is excluding a
  path an actor signs in at.
- Row: actor, kind, user name, **Default**, last used, last error in words. **Test sign-in** queues a test and
  polls the list until `last_used_at` or `last_error` moves (at most 2 minutes, then "Still
  running; the result shows here when it is done."). With no sign-in check set, the form links to
  Scope & limits, because the server needs one.

**Scenarios**

- Business rules no scanner can guess, as YAML: actors do steps, then assertions say what must hold.
- List: title, `biz.<key>`, severity, actors, methods, approved or not, on/off, the last result. The
  results have three looks and words, never two: **Passed** (green), **Violated** (red),
  **Inconclusive** (amber, "didn't prove anything"). Inconclusive is never green, never a check
  mark, and never counts as passed.
- Editor (`/scenarios/new`, `/scenarios/:id`): the Scan rules editor (line numbers, a check while
  typing, problems by line that jump to it, the canonical text as Warden stores it). Beside it, what
  Warden understood: key, severity, actors, methods; DELETE and other methods that change data are
  marked. The key can't change after the first save.
- **Approve this version:** needs `approve_dast` and another person than the version's author. The
  card lists the methods that change data and the actors before the button. A new version is not
  approved, and only approved versions run.
- **Drafts:** from the API description and two actors: *BOLA* (what one user reads, another one
  must not) and *BFLA* (operations a user must not have). Each draft opens in the editor; nothing is
  stored until saved. Skipped operations are listed with the reason.
- Versions with a line diff, and delete (typing the key), as for scan rules. Issues of a deleted
  scenario stay open until someone closes them.

**Coverage**

"31 of 42 described operations reached" when there is an API description, then the endpoints reached:
method, path, last answer ("No answer" for 0), requests, Described or **Not described** (amber: an
endpoint its own description doesn't know), last seen. The API lists only endpoints that scans reached,
so the described ones no scan reached are a number, not a list.

**Schedules**

Profile, weekdays, time and time zone, on/off, next run, last run, and why the last one didn't start.
A schedule that can't run is skipped, never queued. At most 10. Its scans run as whoever saved it
last, so adding and changing need `run_dast` as well; deleting needs only `manage_dast_targets`. If
that person loses the role, the schedule is skipped with the reason until somebody saves it again. The form warns when the profile isn't
available now.

### Scans tab and the scan panel

- History rows: "Dynamic" and the target's name with the profile, instead of a file.
- Panel: target (linked), base URL, profile, version, a **Retest of WEB-41** line, the tools (ZAP,
  Nuclei, Scenarios, TLS). While it runs: the tools' progress, elapsed time and "Requests and blocked
  counts show when the scan ends" (the API has no live numbers).
- When it ends: requests, endpoints (and the fewest asked for), sign-in (Not used / Signed in /
  Failed / Lost during the scan), and requests the proxy refused, by reason, with what each means.
- **Cut short:** max requests, max minutes, the window closed, the target kept failing, sign-in lost:
  a warning banner, "A scan that was cut short fixes no issue and doesn't pass the gate."
- **Scenarios:** each with its result (three states as above), its assertions, and the reason when
  inconclusive. **Test data left on the target** lists the teardown steps that failed: "Remove it by
  hand."
- **Pipeline gate:** `gate.problem` in words when the gate can't pass a clean-looking scan:
  cut short, signed out, too few endpoints, inconclusive scenarios.
- "Upload a new …" and "Scan again" are never offered here; "Open target" is.

### Issue list and issue page

- Source gains **Dynamic scans** (`source=dast`), and **Dynamic target** (`dast_target=<key>`) is a
  filter of its own, offered with a project in scope, since a key names a target within its project (it
  implies the source; picking a scanner or an import clears it). Scanner gains
  ZAP, Nuclei, Scenario and TLS check. The row's place is `GET /users/{id}`.
- The issue page shows a **Where** card for the request: method, path, parameter, "seen on 14 pages",
  and the confidence ("Low: never fails the gate"). No code section.
- **Evidence** is what the target answered: URL, request line, headers, the attack, the matched
  text, status. Text only, in a code block, under "This comes from the scanned application. Warden
  shows it as text; don't follow links in it."
- A scenario issue shows its **steps**: actor, request, expected and actual side by side, and which one
  failed, in words and not by colour alone.
- **Maybe the cause in code** (`related`): static issues, by key, title, scanner, why ("same weakness" or "same weakness, in code that
  names this route"), marked as a suggestion.
- **Retest** (`run_dast`, when `can_retest`): runs only that rule on that endpoint, then links to the
  scan. A refusal is shown in place.

### API tokens

The form gains **Run dynamic scans** (`dast:run`): "List this project's dynamic targets, scan them, read
and cancel those scans and their gate. Can't change a target, its scope or its credentials."

### Security rules

- Text from the target (evidence, paths, methods, API titles, scenario reasons) is React text, never
  HTML, never an `href`, never auto-linked; `javascript:` and `https:` URLs alike are just text.
- Control and bidirectional characters, zero-width ones too, are shown as visible escapes (`⟨U+202E⟩`),
  so that a response can't reorder or hide what a reviewer reads (`src/lib/visibleText.ts`). Lengths
  are capped in the browser too, whatever the API sent.
- The base URL is text with Copy, not a link: an approver shouldn't open a target by accident.
- Credential secrets reach the request through a closure, never TanStack Query's caches, URLs, storage or
  logs, and leave the form's state when it is sent or closed (`src/api/dast.test.ts`).
- Issue titles, descriptions and remediation of dynamic issues go through the same escapes; the palette, the
  exceptions queue and the forms that repeat a title too.
- Links are built from ids and from target keys that match the contract's pattern only.

### Mock mode (v0.9)

WEB has five targets: `shop-staging` (verified, approved, an API description, two actors, four
scenarios, a schedule, finished scans), `shop-prod` (production, verified, approval pending with a
window), `checkout-preview` (not verified, last check `not_found`), `search-staging` (the caller's own request
pending, a passive scan running) and an archived one. PAY has one whose
approval expired. The org's inbox has a pending request the caller can decide, one they asked for
themselves, and one of each other state. WEB's scans include one per outcome: clean, cut short,
sign-in lost, scenarios with all three results and leftover data, and failed ones. Dynamic issues have
hostile evidence (markup, a `javascript:` URL, bidi and control characters). A new target
verifies on the second try; hosts under `.internal` are blocked and under `.invalid` unreachable.
A new scan runs for a few seconds. `?mock_dast=off` turns the feature off, `?mock_dast=paused` starts
paused, `?mock_dast=empty` starts with no target; `?mock_role=` works as everywhere.

## Audit log

- Data: `GET /orgs/{org_id}/audit-log`, newest first, paginated with "Load older entries"
  (cursor), not page numbers. Only org admins and security leads (`view_audit_log`).
- Filters: action (the action names, shown as they are, in mono), actor (org members) and a
  from/to date range (local days; `to` is inclusive). "Clear" resets all three.
- Row: time (relative for today and yesterday, then `Oct 24 14:05`, in the viewer's time zone,
  stated above the table), actor (`null` = "System"), action, target, IP. The target column is
  a one-line summary built from `target_type`, `target_id` and `data` (an issue key and the
  status change, a project key and file name, a member and the role change). If the UI can't
  summarise an action, it shows `target_type` and `target_id`.
- The expand button (`aria-expanded`, `aria-controls`) shows the entry number, the actor's
  email, the full target ID, the UTC timestamp and `data` as pretty-printed JSON. `data` is
  shown as text, never as HTML.
- The note above the filters says how the log is built: entries can't be changed or deleted, and
  each hash covers the previous entry, so a changed or missing entry breaks the chain. It never
  claims the chain is intact by itself; it ends "Verify the chain to recompute every hash now."
- **Verify chain (v0.5):** a small button in the note (everyone on the page has
  `view_audit_log`, which the endpoint needs). It calls `POST /orgs/{org}/audit-log/verify`, which
  recomputes the org's whole chain the way `warden-admin audit verify` does; the button reads
  "Verifying…" meanwhile. The result goes under the note, in a polite live region:
  - intact: a check mark, "**Chain intact.** 12,480 entries checked Nov 2, 14:05: every hash
    matches its entry and the one before it."
  - broken: in the error colours, "**Chain broken.** Entry 4812 is the first whose hash doesn't
    match: it, or an entry before it, was changed or removed after it was written. 12,480 entries
    checked Nov 2, 14:05. Tell your operator; `warden-admin audit verify` shows the same." When
    that entry is loaded, "Show entry 4812" scrolls to it, opens its details and moves focus to its
    toggle; the row is highlighted with a red **Hash mismatch** tag. When it isn't loaded: "Entry
    4812 isn't among the entries loaded yet. Load older entries to find it." (with filters on:
    "isn't among the entries shown. Clear the filters or load older entries to find it.").
  - 429 (10 checks per org per hour): "The chain can be checked 10 times an hour in each
    organization. Try again in 15 minutes." (from `Retry-After`; "Try again later." without it).
    Other errors use the usual words, with the request ID for server errors. These show in place,
    not as toasts.
  The check is itself an audit entry (`audit.verified`, summarised "Chain intact · 12,480
  entries" or "Chain broken at entry 4812 · …"), so the list refreshes afterwards.

## States

### Loading
- Show a skeleton only if data takes more than 300 ms. The page title, tabs and filters render
  at once; only data areas get skeletons. Skeletons are static grey bars (`#E2E7EC`), no
  shimmer.
- The loading region has `aria-busy="true"` and a visually hidden `role="status"` text
  ("Loading issues…").
- Lists: 5 skeleton rows in the real column layout. Detail pages: header bars, then the real
  card layout with bars inside.

### Empty
| Where | Title | Text and action |
|---|---|---|
| `/me` returns no orgs | You're not in an organization yet | Shows the signed-in email and the operator command `warden-admin org create --name "…" --admin <your email>`; "or ask an org admin to add you". Buttons: Sign out, Reload. No navigation besides the logo. |
| Project with no scans | No scans yet | "Upload a .zip of the source to run the first scan. Issues appear here when it finishes." Button "Upload a .zip" only for roles with `run_scan`. Same block on the project's Issues tab. |
| Issue list, filters give nothing | No issues match these filters | Repeats the active filters in words; button "Clear filters". With the default filter: "No active issues. New findings appear here after a scan." |
| Exceptions, pending tab | Nothing to review | "New requests for a false positive or an accepted risk show up here." Non-security-leads: "You have no pending requests." |
| Dynamic scans, feature off (v0.9) | Dynamic scanning is off on this server | "Whoever runs this Warden server turns it on with `WARDEN_DAST__ENABLED=true`; there is no switch in the app." |
| Dynamic scans, pending tab (v0.9) | Nothing to approve | "Requests to run scans that change data show up here." |
| Project with no dynamic target (v0.9) | No dynamic targets yet | "A target is one running application Warden may test, such as a staging site. Nothing is sent to it until you prove that you control it." Button "New target" only with `manage_dast_targets` |
| Target with no credentials / scenarios / endpoints / schedules (v0.9) | No credentials yet / No scenarios yet / No endpoints yet / No schedules yet | One line on what it is for, and the add button for those who may |

### Errors
- **Load failed** (network or 5xx): in place of the data, "Couldn't load issues", a "Try again"
  button, and the `meta.request_id` (when there is one) in small mono text so people can quote
  it to the operator.
- **403 page:** "You don't have access to this", "Your role in <org> doesn't include this page.
  Ask an org admin if you need it." Button back to Projects.
- **404 page:** "Not found", "This page doesn't exist, or you don't have access to it." The API
  answers 404 for objects in orgs or projects the caller can't see, so the UI must not suggest
  which case it is.
- **Sign-in failed / session ended:** one message for every cause (see Security rules).
- **Sign-in settings unavailable (v0.5):** see below.

### Sign-in settings unavailable (v0.5)

The UI has no identity-provider settings of its own: at startup it reads them from the server it
is served by (`GET /api/v1/web-config`: issuer, client ID, scope, audience), before anything
signs in or calls the API. Until the answer arrives the sign-in card shows its skeleton (after
the usual 300 ms). If the request fails, answers anything but 200 with JSON, or any field is not
what the contract says (the issuer must be an `https` URL without credentials, query or fragment;
`http` only for `localhost`, `127.0.0.1` or `[::1]`, in `npm run dev` or when the UI itself is
on a loopback address; client ID and scope non-empty, the scope including `openid`; audience a
string or `null`), the same centered card shows one full-page state for every cause:

- Danger icon, title "Can't reach the server's sign-in settings".
- Text: "Warden loads them from its server before you can sign in, and that didn't work. Check
  your connection and try again. If it keeps happening, contact your Warden operator."
- A primary "Try again" button, which loads the settings again (skeleton, then the app or this
  state). No status code, request ID or response text is shown, and nothing is logged.

The request is same-origin, carries no token or cookie and refuses redirects. Mock mode answers it
from the fixtures; `?mock_web_config=unavailable` (a 500) or `?mock_web_config=invalid` (a
plain-http issuer) shows this state.

### Messages
- **Toasts** confirm a finished action or report an action that failed with no better place
  to show it. Bottom right on desktop, full width above the bottom edge on phones, newest at
  the bottom, at most 3. Success: dark (`#0B1220`) with a teal check, `role="status"`, closes
  after 6 s, paused while hovered or focused. Error (`#FFF1F2` / `#881337`) and warning
  (`#FFFBEB` / `#78350F`): `role="alert"`, stay until dismissed. The dismiss button is 44 px.
- **Inline banners** sit where the problem is: at the top of the issue page for
  `VERSION_CONFLICT` and `INVALID_TRANSITION` (actions disabled until "Reload issue"; a comment
  being typed is kept), at the top of a dialog for `CONFLICT`.
- **Field errors** go under the field: text plus an icon, `aria-invalid` and
  `aria-describedby`, a 2 px Critical-colored border, and focus moves to the first invalid
  field. Map `error.metadata.fields` to fields by name; anything left over goes in a banner.

## Error messages

Show the plain words; for scan errors also show the code in small mono text under them, so
people can search for it or quote it. Unknown codes fall back to the last row of each table.

### Scan `error_code`

A scan with status `failed` and a `ZIP_*`, `IMAGE_*`, `BUNDLE_*`, `IMPORT_INVALID`, `IMPORT_TOO_LARGE` or
`CHECKSUM_MISMATCH` code is shown as **Rejected** (the archive or report was refused before any
scanner ran); any other failed scan is **Failed** (v0.8: `IMPORT_SCREEN_FAILED` too, and the card's
title reads "Import failed"). There is no `rejected` status in the API. History rows use the short text; the scan
card uses the full text. v0.7: a `PULL_*` code (the worker couldn't pull the image) is **Failed**,
and the scan card's title reads "Pull failed": nothing was refused, the image never arrived. The
server's details (registry answers, addresses) are never shown.

| Code | Short (history) | Full message |
|---|---|---|
| `ZIP_PATH_TRAVERSAL` | path outside the root | The archive has a path outside its root. An entry such as `../config.yml` or `/etc/hosts` would land outside the folder. Re-create the .zip from inside the project folder. |
| `ZIP_BOMB` | suspected zip bomb | The archive unpacks to more than 1 GB, or a file in it is compressed more than 100 to 1. Remove large generated or binary files and try again. |
| `ZIP_TOO_LARGE` | archive over 200 MB | The archive is larger than 200 MB. Leave out dependencies and build output (`node_modules`, `vendor`, `dist`). |
| `ZIP_TOO_MANY_FILES` | over 100,000 files | The archive has more than 100,000 files. Leave out dependencies and build output. |
| `ZIP_ENCRYPTED` | password-protected | The archive is password-protected. Upload a .zip without a password. |
| `ZIP_INVALID` | not a readable .zip | This isn't a readable .zip file. Create the archive again with a standard zip tool. |
| `ZIP_EMPTY` | no source files | No files were left to scan. Warden skips `node_modules`, `vendor`, `dist`, `build`, `.git` and `.venv`. |
| `IMAGE_INVALID` | not a docker save archive | The file isn't a docker save archive with one image. Create it with `docker save -o app.tar IMAGE` and upload the .tar as it is, not compressed. |
| `IMAGE_TOO_LARGE` | image too large | The image is larger than Warden accepts (2 GB, or too many files or layers in the archive). Scan a smaller image, such as the final stage of a multi-stage build. |
| `IMAGE_MULTIPLE` | more than one image | The archive holds more than one image. Save one image per file: `docker save -o app.tar IMAGE`. |
| `BUNDLE_INVALID` | not a git bundle | The file isn't a git bundle Warden can read. Create it with `warden scan --history`, which runs `git bundle create`. |
| `BUNDLE_INCOMPLETE` | shallow clone | The bundle doesn't hold the full history (it was made from a shallow clone). In CI, check out with `fetch-depth: 0` (GitHub) or `GIT_DEPTH: 0` (GitLab). |
| `BUNDLE_TOO_LARGE` | history too large | The repository's history is larger than Warden accepts (or has too many branches and tags). Ask your operator about the limit. |
| `CHECKSUM_MISMATCH` | file changed in upload | The stored file doesn't match the one you picked, so it was not scanned. Upload it again. |
| `ALL_SCANNERS_FAILED` | every scanner failed | Every scanner failed, so there are no results. Each scanner's error is listed below. If it happens again, tell your operator. |
| `TIMEOUT` | took over 30 min | The scan took longer than the 30-minute limit and was stopped. |
| `UPLOAD_ABANDONED` (v0.5, on a cancelled scan) | upload never finished | The upload didn't finish within an hour, so Warden cancelled the scan. Nothing was scanned and no issues changed. Upload the file again. |
| `PULL_UNAUTHORIZED` (v0.7) | registry refused access | The registry refused to give Warden this image. If the image is private, an org admin or security lead must add credentials for its host under Settings › Registries, or fix the ones there (Test shows whether they work). Then scan again. |
| `PULL_NOT_FOUND` (v0.7) | image not found | The registry has no image with this digest. Check the repository and the sha256 digest (`docker buildx imagetools inspect IMAGE` prints it), then scan again. |
| `PULL_TOO_LARGE` (v0.7) | image too large to pull | The image is larger than this server pulls. Scan a smaller image, such as the final stage of a multi-stage build, or ask your operator about the limit. |
| `PULL_BLOCKED` (v0.7) | registry address blocked | Warden doesn't pull from this registry: its host resolves to a private or internal address, or it redirected there. Use the registry's public host, or ask your operator. |
| `PULL_PLATFORM` (v0.7) | no image for this platform | The digest names images for other platforms only, not the one this server scans (linux/amd64 unless your operator changed it). Pin the digest of that platform's image, or of a list that includes it. |
| `PULL_FAILED` (v0.7) | pull failed | Warden couldn't pull the image: the registry didn't answer, or sent something Warden can't read. Check that the registry is up, then scan again. If it keeps happening, tell your operator. |
| `IMPORT_INVALID` (v0.8) | not a SARIF or GitLab SAST report | The file isn't a SARIF 2.1.0 file or a GitLab SAST report Warden can read. Import the file the tool wrote as it is, and pass `--format gitlab-sast` for a GitLab report. |
| `IMPORT_TOO_LARGE` (v0.8) | report too large | The report has more than Warden imports at once (10 runs, 50,000 results or 5,000 rules). Import each run or language separately, with its own `--category`. |
| `IMPORT_SCREEN_FAILED` (v0.8) | secret check couldn't run | Gitleaks couldn't check the report's texts for secrets, so nothing was imported and no issues changed. Run the CI job again; if it keeps happening, tell your operator. |
| `DAST_DISABLED` (v0.9) | dynamic scans are off | Dynamic scanning is turned off on this server. Ask your operator. |
| `DAST_PAUSED` (v0.9) | dynamic scans paused | Someone paused dynamic scans for this org, so the scan stopped. Nothing it found was lost, and it fixed no issue. |
| `DAST_NOT_VERIFIED` (v0.9) | target not verified | Warden couldn't confirm that your org controls this host. Check the DNS record or the file on the target's page; it is looked up again before every scan. |
| `DAST_NOT_APPROVED` (v0.9) | version not approved | The target's current version has no valid approval for this profile (it changed, expired or was revoked). Request a new one on the target's page. |
| `DAST_OUTSIDE_WINDOW` (v0.9) | outside the approved window | The approval allows scans only in its window. Start the scan again when it is open. |
| `DAST_AUTH_FAILED` (v0.9) | sign-in failed | Warden couldn't sign in to the target, so nothing was scanned. Test the credentials on the target's page. |
| `DAST_TARGET_UNREACHABLE` (v0.9) | target didn't answer | The target didn't answer. Check that it is up and that this server can reach it. |
| `DAST_TARGET_BLOCKED` (v0.9) | target address blocked | The host resolves to a private or internal address this server doesn't scan. Your operator can allow it (`WARDEN_DAST__ALLOW_PRIVATE_CIDRS`). |
| `DAST_TARGET_TLS` (v0.9) | invalid TLS certificate | The target's certificate doesn't verify. Fix it or, for a test system, accept an invalid certificate under Scope & limits. |
| `DAST_EGRESS_FAILED` (v0.9) | egress proxy failed | The scan's egress proxy couldn't start or stopped, so the scan was ended. Try again; if it keeps happening, tell your operator. |
| `INTERRUPTED` (v0.9) | interrupted | The worker stopped during the scan. A dynamic scan is never repeated by itself, because it may have changed data. Start it again if you want. |
| anything else | failed | The scan failed (`<code>`). Tell your operator; the worker log has the details. |

The numbers are the server defaults (`WARDEN_SCAN__UPLOAD_MAX_MB`, `__UNZIP_MAX_MB`,
`__UNZIP_MAX_FILES`, `__IMAGE_UPLOAD_MAX_MB`, `__TIMEOUT`); the UI uses the server's own values
from `GET /me` (`limits`) and falls back to these for an older server. A *partial* scan says which scanner
failed or timed out: "Partial · Trivy timed out".

Status labels: `pending_upload` Uploading, `queued` Queued, `running` Running · *n* of *m* done,
`completed` Completed, `partial` Partial, `failed` Rejected or Failed, `cancelled` Cancelled.

### API `error.code`

| Code | Where it shows | Message |
|---|---|---|
| `UNAUTHORIZED` (401) | Whole app | Try one silent token refresh and repeat the request. If that fails, go to sign-in with the generic "We couldn't sign you in. Try again." |
| `FORBIDDEN` (403) | Page: 403 page. Action: error toast | "You don't have permission to do that." Then refetch, so the page shows only what the role allows. |
| `NOT_FOUND` (404) | Page: 404 page. Action: error toast | "This no longer exists, or you no longer have access to it." |
| `VALIDATION_FAILED` (422) | Under each field in `metadata.fields` | The server's per-field message; the UI checks the same rules first (key pattern, reason ≥ 20 characters, date ≤ 180 days). |
| `CONFLICT` (409) | Banner in the dialog or toast | Depends on the action: "A project with key WEB already exists." / "Thu Ha is already a member." / "<name> is the last org admin. Make someone else an org admin first." / "This scan already finished." / "This issue already has a pending exception request." |
| `VERSION_CONFLICT` (409) | Banner on the issue page | "Someone changed this issue while you had it open. Your change wasn't saved. Reload to see the latest version, then try again." Never retried automatically. |
| `INVALID_TRANSITION` (422) | Banner on the issue page | "This issue can't move to <status> any more. Reload to see what changed." |
| `USER_NOT_FOUND` (404) | Under the email field, add-member dialog | "No one with this email has signed in to Warden yet. Ask them to sign in once, then add them here." |
| `UPLOAD_MISMATCH` (422) | Upload card, same layout as "upload failed" | "The upload didn't arrive complete. Upload the file again." |
| `RATE_LIMITED` (429) | Upload card (scan create); toast elsewhere | Scans: "You've reached the scan limit for this hour. Nothing was uploaded. Try again later." Elsewhere: "Too many requests in a short time. Wait a minute, then try again." If the response has `Retry-After`, say when. |
| network error, 5xx | Load: in place of the data. Action: error toast | "Warden didn't answer. Check your connection and try again." plus the request ID if there is one. |
| `MFA_REQUIRED` (403, v0.2) | Whole org: the "Two-factor sign-in required" page | Never a 403 page or a toast. |
| `PROJECT_ARCHIVED` (409, v0.2) | Upload card | "This project is archived, so it doesn't take new scans. Unarchive it first." (The UI hides uploads for archived projects, so this only shows after a race.) |
| `TOKEN_SCOPE` (403, v0.2) | CLI only | "This API token isn't allowed to do that." The UI never uses tokens. |
| `MFA_NOT_ENABLED` (409) | Banner in the sign-in policy form | "Your current sign-in didn't use a second factor. Sign in with a second factor first, then require it for your own role." |
| `WEBHOOK_LIMIT` (409, v0.5) | Banner in the add-webhook dialog | "This org already has 20 webhooks, the most Warden allows. Delete one you no longer use, then add this one." |
| `SECRETS_KEY_MISSING` (409, v0.5) | Banner in the add-webhook dialog | "Webhooks are turned off on this server: it has no key to encrypt their URLs and signing secrets. Ask your operator to set WARDEN_SECRETS__KEY." |
| `SECRETS_KEY_MISSING` (409, v0.7, registries) | Banner in the add / change credentials dialog | "Registry credentials are turned off on this server: it has no key to encrypt them. Ask your operator to set WARDEN_SECRETS__KEY." |
| `CONFLICT` (409, v0.7, add credentials) | Banner in the add credentials dialog | "This org already has credentials for this host. Change those instead of adding new ones." or, at 20, "This org already has credentials for 20 hosts, the most Warden allows. Delete one you no longer use, then add this one." |
| `RULE_INVALID` (422, v0.6) | Rule editor: each of `metadata.problems` at its line (gutter mark and the list under the editor), and a banner; the snippet test dialog lists them | "Warden can't use this rule. Fix the problems shown at their lines, then try again." The problems are the server's words, shown as text. |
| `SCENARIO_INVALID` (422, v0.9) | Scenario editor, like `RULE_INVALID` | "Warden can't use this scenario." with the problems at their lines |
| `DAST_DISABLED`, `DAST_PAUSED`, `DAST_NOT_VERIFIED`, `DAST_NOT_APPROVED`, `DAST_OUTSIDE_WINDOW`, `DAST_SCAN_RUNNING` (409, v0.9) | Banner beside Run scan, Test sign-in or Retest | The same words as the disabled profile's reason: what is missing and who can change it. Never retried |

## Upload flow

What the New scan card shows at each step:

1. **Choose a file.** The browser checks the extension (`.zip`), the name (≤ 255 characters, no
   `/` or `\`) and the size (≤ 200 MB) before anything is sent.
2. **Checking the file:** the SHA-256 is computed in the browser, with a progress bar. Use
   an incremental hash in a Web Worker (`crypto.subtle.digest` has no progress and needs the
   whole file in memory). "Cancel" stops it; nothing has been sent yet.
3. `POST …/scans` with name, size, hash and the chosen scanners. A 429 shows the hourly-limit
   banner here and nothing is uploaded.
4. **Uploading:** PUT the file to `upload.url` with exactly `upload.headers`, using
   `XMLHttpRequest` so `upload.onprogress` can drive "18 of 48 MB · 38%" (`fetch` has no
   upload progress). "Cancel upload" aborts the request and calls `…/cancel` on the scan.
5. **Upload failed** (network error or a non-2xx answer from storage): "Upload failed at 64%",
   with "Retry upload" and "Choose another file". Retry PUTs again while the link is valid
   (`expires_at`, 15 minutes); after that it cancels the old scan and starts again from step 3,
   without hashing again. The user doesn't see the difference.
6. `POST …/start`. `UPLOAD_MISMATCH` shows the upload-failed card with its own message. On
   success the right-hand card becomes "Scan progress" (screenshot 2).
7. **Finished:** Completed, Partial, Failed or Rejected. A rejected archive shows the full
   message from the table above, the code, "Nothing was scanned and no issues changed" and
   "Upload a new .zip". A cancelled scan shows who cancelled it, when, each scanner's state, and
   "A cancelled scan doesn't change any issue."

Keep the tab open during steps 2–5; if the user tries to leave, the browser's
"leave page?" prompt asks first (`beforeunload`). Poll `GET …/scans/{id}` every 3 s while a
scan is queued or running, and stop when it finishes. If the tab closes anyway, the scan stays
*Uploading* until the server cancels it, one hour after it was created (`UPLOAD_ABANDONED`, worded
in the table above); the upload link itself expires after 15 minutes.

## Dialogs

All dialogs (screenshot 9 shows one): modal, `role="dialog"`, `aria-modal="true"`, `aria-labelledby` on the
title; focus starts on the first field, stays in the dialog, Esc and the 44 px close button
cancel, and focus returns to the button that opened it. The primary button is on the right
and says what it does ("Create project", not "OK"). While the request runs, the primary button
is disabled and shows a spinner; errors appear in the dialog, which stays open.

- **New project** (Projects page; org admin, security lead): key (mono, uppercased while
  typing, `^[A-Z][A-Z0-9]{1,9}$`, "can't be changed later"), name, optional description, default
  scanners (all four checked, at least one). 409: "A project with key WEB already exists."
- **Assign** (issue list bulk action; issue detail "Reassign"; security lead, project owner):
  the selected issues as chips, a search box, and a radio list of the project's members
  (`GET …/projects/{id}/members`) with their project role. The button names the person
  ("Assign to Minh Pham"). `POST …/issues/assign` returns `updated` and (v0.5) `skipped`: the
  issues the server left unchanged because the caller may not assign them, their status can't be
  assigned, or the assignee isn't a member of their project. The UI can't tell which reason
  applied to which issue, so the toast names all three: "3 issues assigned to Minh Pham." or, as a
  warning, "2 issues assigned to Minh Pham. 1 skipped: it can't be assigned (fixed or closed, or
  not yours to assign), or Minh Pham isn't a member of its project." A single issue assigned from
  the list reads "WEB-41 assigned to Minh Pham."
- **Request exception** (issue detail; when `can_request_exception`): the issue key, title and
  severity; type as two radio cards (False positive / Risk accepted, each with one line on what
  it means); reason (live character count, at least 20); "Accepted until" only for Risk accepted:
  a date input with `min` tomorrow and `max` today + 180 days, and the help text names the last
  allowed date. The issue keeps its status until a security lead decides; afterwards the issue
  page shows "Exception requested" and hides the button (`pending_exception_id`).
- **Add org member** (Members page; org admin): email, and the org role as radio cards with one
  line each on what the role can do (Member, Security lead, Org admin). `USER_NOT_FOUND` shows
  under the email field, and so does a `VALIDATION_FAILED` field error on `email` (an address
  outside the org's allowed email domains). Warden sends no invitations.

## Phone layout

Below 800 px (screenshots in section 12):

- The sidebar becomes a 56 px light top bar: a 44 px menu button (`aria-expanded`,
  `aria-controls`), the logo, the org name (truncated) and the user's initials. The menu opens
  as a 304 px drawer from the left over a dimmed page, with the org switcher, the navigation,
  the user and "Sign out". Esc, the close button or a tap outside closes it.
- Tables become stacked rows. An issue row is one link (the whole row): key, severity and status;
  title; file and scanner; assignee and due date. Other tables (scans, exceptions, members, audit
  log) follow the same pattern with their first column as the title.
- Issue list: search, then "Filters · *n*" (opens the other filters in a full-screen sheet) and
  the sort select side by side, then the severity chips in one row that scrolls sideways. No
  checkboxes and no bulk assign on phones.
- Issue detail: a 44 px "‹ Issues" back link; the actions under the title, primary full width
  and the others side by side; then the sections in one column in the desktop order (status
  stepper, shown vertically; where; what was found; how to fix; comments; details; activity). The code snippet scrolls sideways inside
  its block (`tabindex="0"` so keyboard users can scroll it).
- Page padding is 16 px; every control stays at least 44 px tall.

## Security rules for the UI

- Never show a raw secret. Secret findings show the masked value only (`AKIA****`, from
  `redact.Mask`) and say that Warden does not keep the secret.
- The comment box warns people not to paste secrets.
- Show authentication errors as one generic message; the reason goes to the server logs.
- **Dynamic scans (v0.9):** evidence, endpoints and scenario results come from the scanned application.
  They are text only (no HTML, links or `href`s), with control and bidirectional characters shown as
  escapes; credentials are write-only and stay out of every cache. See "v0.9 screens".
- **Sign-in settings (v0.5)** come only from the server's `GET /web-config`, checked field by
  field (`src/auth/webConfig.test.ts`); there are no build-time or built-in fallbacks. Tokens
  stay in memory.
- **Content Security Policy (v0.5):** the server sends `script-src 'self'; style-src 'self';
  font-src 'self'` for the UI. No inline `<script>` or `<style>`, no `style="…"` in HTML strings,
  no `eval`, no library that injects `<style>` elements; React `style` props are fine (they
  set CSSOM properties). Fonts are files, never `data:` URLs (`assetsInlineLimit` in
  `vite.config.ts`).
- Severity is never shown by color alone: every badge carries its label.
- Uploads go straight to object storage. The UI never reads the archive's contents (it
  only hashes the bytes).
- Text that came from scanned code or other users (titles, snippets, comments, audit `data`,
  server error messages) is rendered as text, never as HTML.
- A 404 never says whether the object exists in an org or project the user can't see.
- **API tokens (v0.2):** the full token is in the create response only. It is kept in the
  dialog's component state and dropped when the dialog closes; the create mutation resolves
  with the token's metadata only, so it never reaches TanStack Query's caches, and it is never
  put in the URL, browser storage or a log (`src/api/tokens.test.ts`). Lists show the prefix
  only. CI snippets read the token from a CI secret and never contain one.
- **Notification links (v0.2)** are followed only when they are same-origin app paths.
- **SBOM downloads (v0.3)** go through a temporary `<a download>` to the presigned URL, only
  when it is an absolute http(s) URL. The app never fetches, parses or renders the SBOM: its
  content comes from the scanned code.
- **External links (v0.3):** NVD links are built only from ids matching the CVE pattern; KEV,
  NVD and identity-provider links open with `rel="noopener noreferrer"`.
- **Components (v0.4):** component names, versions, licenses, paths and purls come from scanned
  lockfiles and images. They are rendered as text, never as HTML and never as an `href`. Links on
  the Components pages are built from ids (project, scan) and from image repositories that match the
  contract's pattern; a name only travels encoded in a query string, as text for a search box. Every
  URL filter is checked against the contract (ecosystem pattern, UUIDs, lengths) before it reaches
  the API (`src/lib/components.test.ts`, `src/test/screens.test.tsx`).
- **OSV links (v0.4)** are built only from ids matching `^MAL-\d{4}-\d{1,8}$` and open with
  `rel="noopener noreferrer"`; any other id is shown as text (`src/lib/malicious.test.ts`).
- **SPDX downloads (v0.4)** use the SBOM download rules above; the app never reads either file.
- **Webhooks (v0.4):** a webhook's URL is sent once (create, or a replacement on edit) and never
  read back; the list shows `url_hint` as text, never as a link. The signing secret follows the
  API token rules: dialog state only, dropped on close, never in TanStack Query's caches, the URL,
  browser storage or a log. Commit shas are shown as text, never linked. The URL (and on edit a
  replacement URL) reaches the mutation through a closure, not as mutation variables, which
  TanStack Query keeps in its cache (`src/api/webhooks.test.ts`).
- **CSV export (v0.5):** the export needs the bearer token, so it is never a plain link: the page
  fetches it with the token in the `Authorization` header only (never in the URL, where it would
  reach history, logs and `Referer`), same-origin and without cookies, refreshing the token once
  on 401 like every API call. The body is taken as a Blob, re-typed `application/octet-stream` so
  no browser renders it in place, and saved through a temporary hidden `<a download>` on a `blob:`
  URL that is revoked a minute later. The page never parses or renders the CSV (its cells come
  from scanned code and other users). v0.7: the completeness check reads as text only the last
  256 bytes of the Blob (`blob.slice`), to find the end line, and counts newline bytes over the
  whole Blob through `blob.stream()` without decoding it or building strings; data rows = line
  breaks minus the header's and the end line's. That count is right because a cell never holds a
  raw line break (the server turns control characters, CR and LF included, into spaces), and no
  row can pass for the end line because each starts with the issue key. CRLF and LF both count;
  blank lines after the end line are ignored; the end line must be a whole line and exactly that
  text. An incomplete file is never handed to the browser (`src/lib/issueExport.test.ts`: complete,
  cut, miscounted, cut at 50,000 with its end line, CRLF, and no CSV text in the DOM or a toast). The file name comes from `Content-Disposition`, reduced
  to its last path segment, letters, digits, `.`, `-` and `_`, no leading dot, at most 120
  characters and ending in `.csv`, else `warden-issues-<date>.csv` (`src/lib/issueExport.test.ts`).
  An error body is read only as the JSON envelope; anything else (a proxy's HTML page) is neither
  saved nor shown.
- **Audit chain check (v0.5):** the result shows the server's numbers and entry id as text; the
  entry is found among the loaded rows by id, never by a selector built from unescaped input.
- **Scan rules (v0.6):** rule bodies, names, problems and test findings are text, never HTML; a
  test snippet lives in the test dialog's state only and never reaches a cache, the URL, storage
  or a log. See "Security rules (Scan rules)".

## Visual system

Quiet and light: neutral greys, one indigo accent, severity as small coloured marks next to
their label. Tokens live in `frontend/src/styles/tokens.css`.

| Token | Value | Use |
|---|---|---|
| Ground | `#FBFBFC` | Page background |
| Surface | `#FFFFFF` | Panels, tables, header bars |
| Sidebar | `#F6F6F8` | Sidebar; active item `#E9E9EE` |
| Hover | `#F3F4F6` / `#EEEFF2`; rows `#F8F8FA` | Hover backgrounds |
| Lines | `#ECEDF0` dividers, `#F1F2F4` rows, `#E3E5E8` controls, `#D3D6DB` chips | Borders |
| Ink | `#111318` | Text; primary button (white text, hover `#2A2D35`); code blocks |
| Text 2 / muted / faint | `#3F4450` / `#5E6470` / `#6B7079` | Secondary text; faint is the lightest text colour and is never used on `#EEEFF2` or `#E9E9EE` |
| Accent | `#4F46E5` (hover `#4338CA`) | Links, focus rings, selection, active tabs; tints `#F5F5FF` / `#E8E7FC` |
| Danger | `#D1343A` | Overdue and past-SLA text |

Severity is a 8 px square (radius 2) beside its label, never colour alone:

| Severity | Mark |
|---|---|
| Critical | `#E5484D` |
| High | `#F76B15` |
| Medium | `#FFB224` |
| Low | `#8B8D98` |
| Info | `#C1C4CB` |

Status is a small icon beside its label: open (grey ring), assigned (indigo half ring), in
progress (indigo ring with a filled quarter), reopened (amber `#D97706` dashed ring), fixed
(indigo check), verified (green `#2B9A66` check), false positive and risk accepted (grey
slashed ring).

### Dark theme

The app follows the operating system (`prefers-color-scheme`) unless the viewer picks
System, Light or Dark with the switch at the bottom of the sidebar (also in the phone menu).
The choice is stored per browser (`warden.theme` in localStorage, ignored if invalid) and
applied before the first render as `data-theme` on `<html>`; no inline script, so a strict
CSP still works. Dark tokens use the same names, with the same 4.5:1 rule:

| Token | Dark value |
|---|---|
| Ground / surface / sidebar | `#0E0F12` / `#15171B` / `#111216` |
| Hover / active nav | `#1C1E23`, `#23262C` / `#24272E` |
| Lines | `#24272D` dividers, `#2E3138` controls |
| Ink / text 2 / muted / faint | `#EDEEF0` / `#C5C8CE` / `#A1A5AD` / `#8E929B` |
| Accent | `#8F8BFF` (hover `#AAA7FF`), tints `#1D1C33` / `#2A2850` |
| Primary button | inverted: `#EDEEF0` with `#111318` text |
| Danger | `#FF6B6F` |
| Severity | Critical `#F2555A`, High `#FF802B`, Medium `#FFC53D`, Low `#9497A2`, Info `#6B6F78` |
| Messages | errors `#2A1416` / `#FFA3A6`, warnings `#2A1F0E` / `#FFC97A` |
| Code blocks | `#0A0B0D`, flagged line `#3A1619` |

- **Type:** Inter 400/500/600 for text, JetBrains Mono 400/500 for issue keys, paths, rules
  and code; both self-hosted (`@fontsource`), no requests to font CDNs. Base size 13 px;
  numbers are tabular.
- **Shapes and sizes:** radius 6 for controls, 8 for panels, 2 for marks; 1 px borders and
  almost no shadow. Controls 32 px, table rows 46 px, header bars 52 px, sidebar 224 px; on
  phones every target is at least 44 px.
- **Code blocks:** `#111318` background, `#E6E8EB` text, `#8B8D98` line numbers; the flagged
  line `#4A1D22` with a `#E5484D` bar.
- **Messages:** errors `#FEF2F2` with text `#9B1C1F`; warnings `#FFF8EB` with text `#7A2E0B`;
  skeleton bars `#EDEEF1`.
- **Accessibility:** real `<button>`, `<a>`, `<label>` and `<input>` elements; `aria-label`
  on icon-only controls; visible indigo focus rings; every text/background pair at least
  4.5:1; reduced motion respected.

## Open decisions

Closed in v0.5 (the UI relies on them; each is described in its screen section): a security lead
can't decide an exception they requested themselves (403, also enforced in the database); the
"Expiring soon" tab for accepted risks; cancelling a scan, a running one included; the audit log's
from/to dates; the server's limits from `GET /me` (`limits`); `Retry-After` on 429; abandoned
uploads, which the server cancels one hour after the scan was created (`UPLOAD_ABANDONED`; not
after the 15-minute upload link, as first proposed); bulk assign's `skipped` count; org-wide
targets for the issue list's Image filter; the inventory's ecosystem list; `WEBHOOK_LIMIT` and
`SECRETS_KEY_MISSING` instead of one ambiguous 409; the delivery log's state filter; the audit
chain check; CSV export of the issue list. (In v0.3, closed in v0.4: license issues have
`license_category`, and `GET …/targets` lists a project's image targets.)

Closed in v0.7 wave 1: `ScanRuleRef.scan_rule_id`, so the scan panel links to the rule that ran
and a rule deleted and added again with the same key no longer links to the new one (see "Issue
page and scan panel").

Still in the design but not in the API contract:

- v0.6: there is no list of a user's snippet tests (only `GET …/tests/{id}`), so a test whose
  dialog was closed can't be found again; the UI doesn't need it, as results are dropped with the
  dialog.
- v0.6: the list has no "who created it" column and no filter; at 200 rules per scanner the page
  shows them all.

- Show users who are deactivated in the identity provider. The API has only Warden's own
  `is_active` flag.
- Cancelled scans: the design says a cancelled scan changes no issue, and that scanners which
  didn't finish show as *Skipped*. The worker must behave that way.
- `GET …/components/usage` takes `name`; the contract doesn't say whether that is the display name
  or the normalised match name. The UI sends the `name` from the list row.
- The org-wide component list has no total count and no documented sort order; the UI shows
  "Showing n" and doesn't reorder. (A project's components now come malicious first, then by name
  and version, so its tab leads with them.)
- An issue created or reopened by an advisory without a scan has no event type of its own; the UI
  relies on the server's note on the `created` (or `status_changed`) event.
- The success toast names the exported file but not its row count. Since v0.7 the end line's N
  is checked against the rows, so the toast could say "1,204 issues exported"; not decided yet.

## Not in v0.4

Component history over time (the inventory keeps only the current
components; each scan's SBOM keeps the rest); exporting the inventory; VEX; pulling images from a
registry; secrets in image layers; Checkov severities. Microsoft Teams and other chat apps (a generic
webhook can feed them through a relay); webhooks for SLA digests; incremental history scans (each
history scan reads the whole bundle); comments on lines of the diff (the PR/MR comment is one summary).

## Not in v0.3

Org-wide component search ("which projects use xz 5.6.0?"), SPDX output and malicious-package
advisories (all in v0.4); pulling images from a registry, secrets in image layers.

## Not in v0.2

Slack notifications, severity overrides, editing project details (name, default scanners),
and a custom date range on the Overview. (API tokens and the CI gate, email notifications,
trend charts, auto-assign rules, the per-org SLA policy and archiving shipped in v0.2.)

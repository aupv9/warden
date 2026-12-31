package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Dynamic scans: `warden dast --target web --profile passive` starts a scan
// of a target somebody set up in Warden, then waits, applies the gate and
// comments like `warden scan`. Nothing is uploaded, and nothing about the
// target can be changed from here: its scope, credentials and approval belong
// to people in the web UI.

const (
	profilePassive  = "passive"
	profileScenario = "scenario"
	// dastTimeout is longer than a source scan's: a target may allow hours.
	dastTimeout = 2 * time.Hour
)

var (
	dastProfiles = []string{profilePassive, "api", "full", profileScenario}
	// The server's patterns, so a typo fails before anything is sent.
	dastTargetPattern   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$`)
	dastScenarioPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$`)
)

// dastErrors explains the refusals and scan errors of dynamic scans, by code
// (dast.Err*; TestDastErrorCodes keeps them in step).
var dastErrors = map[string]string{
	"DAST_DISABLED":           "dynamic scanning is turned off on this server (dast.enabled)",
	"DAST_PAUSED":             "dynamic scans are paused for this organization; a security lead can resume them",
	"DAST_NOT_VERIFIED":       "the target's host isn't verified, or the verification no longer holds; check it on the target's page",
	"DAST_NOT_APPROVED":       "this profile needs an approval for the target's current version: ask for one on the target's page (a change to the target voids the last one), or use --profile passive",
	"DAST_OUTSIDE_WINDOW":     "the approval doesn't allow scans at this time; run it inside the approved window",
	"DAST_SCAN_RUNNING":       "a scan of this target is already running; only one may run at a time",
	"DAST_AUTH_FAILED":        "Warden couldn't sign in to the target; test its credentials on the target's page",
	"DAST_TARGET_UNREACHABLE": "the target didn't answer",
	"DAST_TARGET_BLOCKED":     "the target's address isn't allowed: internal addresses need the server's dast.allow_private_cidrs",
	"DAST_TARGET_TLS":         "the target's TLS certificate doesn't verify",
	"DAST_EGRESS_FAILED":      "the scan's egress proxy failed",
	"INTERRUPTED":             "the scan's worker stopped; start the scan again",
	"PROJECT_ARCHIVED":        "the project is archived",
	"TOKEN_SCOPE":             "the API token needs the scope dast:run",
	"RATE_LIMITED":            "too many requests; try again later",
}

// gateProblems says why a dynamic scan fails the gate whatever it found.
var gateProblems = map[string]string{
	"truncated":    "it was cut short, so it didn't look at everything",
	"auth":         "it wasn't signed in to the target the whole time",
	"coverage":     "it reached no endpoint, or fewer endpoints than the target requires",
	"inconclusive": "a scenario came to no conclusion",
	"tools":        "a tool failed, or not all it found could be kept",
}

var cutReasons = map[string]string{
	"max_requests":  "it reached the target's request limit",
	"max_minutes":   "it reached the target's time limit",
	"window_closed": "the approved window closed",
	"target_errors": "the target kept failing",
	"auth_lost":     "it was signed out and couldn't sign in again",
}

var authStates = map[string]string{
	"none":   "no credential used",
	"ok":     "signed in",
	"failed": "signing in failed",
	"lost":   "signed out during the scan",
}

// explain is table's text for a code, or the code itself.
func explain(table map[string]string, code string) string {
	if s, ok := table[code]; ok {
		return s
	}
	return truncate(clean(code), 60)
}

type dastInfo struct {
	TargetKey string `json:"target_key"`
	BaseURL   string `json:"base_url"`
	Version   int    `json:"version"`
	Profile   string `json:"profile"`
	Summary   *struct {
		Requests     int64            `json:"requests"`
		Blocked      map[string]int64 `json:"blocked"`
		Endpoints    int              `json:"endpoints"`
		MinEndpoints int              `json:"min_endpoints"`
		Auth         string           `json:"auth"`
		Truncated    *string          `json:"truncated"`
		Warnings     []string         `json:"warnings"`
		Scenarios    []dastScenario   `json:"scenarios"`
	} `json:"summary"`
}

type dastScenario struct {
	Key      string   `json:"key"`
	Version  int      `json:"version"`
	Result   string   `json:"result"`
	Reason   *string  `json:"reason"`
	Leftover []string `json:"leftover"`
}

func runDast(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer, d deps) int {
	fs := flag.NewFlagSet("warden dast", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf := addCommonFlags(fs)
	*cf.timeout = dastTimeout
	fs.Lookup("timeout").DefValue = dastTimeout.String()
	target := fs.String("target", "", "key of the target, as shown in the web UI")
	profile := fs.String("profile", profilePassive, "passive|api|full|scenario")
	scenarios := fs.String("scenario", "", "comma-separated scenario keys (default: every approved one)")
	wait := fs.Bool("wait", true, "wait for the scan and check the gate; --wait=false only starts it")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(stderr, usage)
		return exitError
	}
	o := options{stdout: stdout, stderr: stderr, dastTarget: *target, dastProfile: *profile, dastNoWait: !*wait}
	problems := cf.apply(&o, getenv)
	if !dastTargetPattern.MatchString(o.dastTarget) {
		problems = append(problems, "--target: must be a target's key (a-z, 0-9 and -, at most 40)")
	}
	if !slices.Contains(dastProfiles, o.dastProfile) {
		problems = append(problems, "--profile: must be "+strings.Join(dastProfiles, ", "))
	}
	for _, k := range strings.Split(*scenarios, ",") {
		if k = strings.TrimSpace(k); k == "" || slices.Contains(o.dastScenarios, k) {
			continue
		}
		if !dastScenarioPattern.MatchString(k) {
			problems = append(problems, "--scenario: must be scenario keys (a-z, 0-9 and -), separated by commas")
			break
		}
		o.dastScenarios = append(o.dastScenarios, k)
	}
	if len(o.dastScenarios) > 0 && o.dastProfile != profileScenario {
		problems = append(problems, "--scenario: needs --profile scenario")
	}
	if o.dastNoWait && o.comment != commentOff {
		problems = append(problems, "--comment: needs the scan's result, so not with --wait=false")
	}
	if fs.NArg() > 0 {
		problems = append(problems, "unexpected argument after the flags")
	}
	return execute(ctx, o, d, problems)
}

// dastError adds what to do about a refusal the server only names.
func dastError(err error) error {
	var ae *apiError
	if errors.As(err, &ae) {
		if s, ok := dastErrors[ae.code]; ok {
			return fmt.Errorf("%s (%s)", s, ae.code)
		}
	}
	return err
}

// findTarget returns the id of the project's target with the key asked for.
func (c client) findTarget(ctx context.Context) (string, error) {
	var list struct {
		Items []struct {
			ID       string `json:"id"`
			Key      string `json:"key"`
			Archived bool   `json:"archived"`
		} `json:"items"`
	}
	err := c.call(ctx, "GET", "/orgs/"+c.o.org.String()+"/projects/"+c.o.project.String()+"/dast/targets", nil, &list)
	if err != nil {
		var ae *apiError
		if errors.As(err, &ae) && ae.status == http.StatusNotFound {
			return "", errors.New("no such project for this API token, or the server is older than dynamic scans")
		}
		return "", dastError(err)
	}
	var keys []string
	for _, t := range list.Items {
		if t.Archived {
			continue
		}
		if t.Key == c.o.dastTarget {
			return t.ID, nil
		}
		if len(keys) < 20 {
			keys = append(keys, truncate(clean(t.Key), 40))
		}
	}
	if len(keys) == 0 {
		return "", errors.New("the project has no dynamic scan targets; add one in the web UI")
	}
	return "", fmt.Errorf("the project has no target %q; it has %s", c.o.dastTarget, strings.Join(keys, ", "))
}

// dastScan runs the whole flow and returns the exit status.
func dastScan(ctx context.Context, o options, d deps) (int, error) {
	c := client{o: o, d: d}
	targetID, err := c.findTarget(ctx)
	if err != nil {
		return exitError, err
	}
	body := map[string]any{"profile": o.dastProfile}
	if len(o.dastScenarios) > 0 {
		body["scenario_keys"] = o.dastScenarios
	}
	create := "/orgs/" + o.org.String() + "/projects/" + o.project.String() + "/dast/targets/" + url.PathEscape(targetID) + "/scans"
	if ctx.Err() != nil {
		return exitError, ctx.Err()
	}
	// Once this is sent the scan may exist, so an interrupt doesn't cut it
	// short: without the answer there would be no id to cancel.
	var created scanResp
	if err := c.call(context.WithoutCancel(ctx), "POST", create, body, &created); err != nil {
		var ae *apiError
		if !errors.As(err, &ae) || ae.status >= 500 {
			err = fmt.Errorf("%w; the scan may have started, check the target's page", err)
		}
		return exitError, dastError(err)
	}
	c.printf("==> scan %s created: target %s, profile %s\n", clean(created.ID), o.dastTarget, o.dastProfile)
	if o.dastNoWait {
		if id, err := uuid.Parse(created.ID); err == nil {
			c.printf("==> %s\n", c.scanLink(id))
		}
		return exitPass, nil
	}
	scanPath := "/orgs/" + o.org.String() + "/scans/" + url.PathEscape(created.ID)
	final, err := c.wait(ctx, scanPath)
	if err != nil {
		if ctx.Err() == nil {
			return exitError, fmt.Errorf("%w; scan %s may still be running", err, clean(created.ID))
		}
		why := "gave up waiting for scan " + clean(created.ID) + " after " + o.timeout.String()
		if errors.Is(ctx.Err(), context.Canceled) {
			why = "interrupted while waiting for scan " + clean(created.ID)
		}
		// A scan nobody waits for would keep sending requests to the target.
		if err := c.cancelDast(scanPath); err != nil {
			return exitError, fmt.Errorf("%s; it may still be running, cancelling it failed: %w", why, err)
		}
		return exitError, errors.New(why + "; cancelled it")
	}
	if final.Status == "failed" || final.Status == "cancelled" {
		c.printDast(final.DAST)
		msg := fmt.Sprintf("scan %s %s", clean(created.ID), final.Status)
		if final.ErrorCode != nil {
			if s, ok := dastErrors[*final.ErrorCode]; ok {
				msg += ": " + s
			}
			msg += " (" + clean(*final.ErrorCode) + ")"
		}
		return exitError, errors.New(msg)
	}
	c.printDast(final.DAST)

	gatePath := scanPath + "/gate?fail_on=" + url.QueryEscape(o.failOn)
	if o.failOnKEV {
		gatePath += "&fail_on_kev=true"
	}
	var g gate
	if err := c.call(ctx, "GET", gatePath, nil, &g); err != nil {
		return exitError, err
	}
	g.dast = final.DAST
	code := c.report(g, created.ID)
	c.comment(ctx, g, created.ID) // best effort: never changes code
	return code, nil
}

// cancelDast has its own deadline: the overall one has passed. A scan that
// just finished is as good as cancelled.
func (c client) cancelDast(scanPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := c.call(ctx, "POST", scanPath+"/cancel", nil, nil)
	var ae *apiError
	if errors.As(err, &ae) && ae.status == http.StatusConflict {
		return nil
	}
	return err
}

func plural(n int64, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %ss", n, one)
}

// printDast says what the scan looked at. A scan that saw little must not
// read as a clean one, so this comes before the verdict.
func (c client) printDast(i *dastInfo) {
	if i == nil || i.Summary == nil {
		return
	}
	s := i.Summary
	line := fmt.Sprintf("==> %s, %s answered", plural(s.Requests, "request"), plural(int64(s.Endpoints), "endpoint"))
	if s.MinEndpoints > 0 {
		line += fmt.Sprintf(" (the target requires %d)", s.MinEndpoints)
	}
	c.printf("%s; %s\n", line, explain(authStates, s.Auth))
	var blocked []string
	for _, k := range []string{"origin", "scope", "address", "budget", "request", "client"} {
		if n := s.Blocked[k]; n > 0 {
			blocked = append(blocked, fmt.Sprintf("%s %d", k, n))
		}
	}
	if len(blocked) > 0 {
		c.printf("==> requests the egress proxy refused: %s\n", strings.Join(blocked, ", "))
	}
	if s.Truncated != nil {
		c.printf("==> cut short: %s\n", explain(cutReasons, *s.Truncated))
	}
	const most = 50
	for _, w := range s.Warnings[:min(len(s.Warnings), most)] {
		c.printf("==> warning: %s\n", truncate(clean(w), 300))
	}
	for _, sc := range s.Scenarios[:min(len(s.Scenarios), 2*most)] {
		line := fmt.Sprintf("==> scenario %s (v%d): %s", truncate(clean(sc.Key), 64), sc.Version, truncate(clean(sc.Result), 20))
		if sc.Reason != nil && *sc.Reason != "" {
			line += ": " + truncate(clean(*sc.Reason), 300)
		}
		c.printf("%s\n", line)
		if len(sc.Leftover) > 0 {
			c.printf("==> scenario %s left test data behind; steps that failed: %s\n", truncate(clean(sc.Key), 64),
				truncate(clean(strings.Join(sc.Leftover, ", ")), 300))
		}
	}
}

// maxCommentScenarios: inconclusive scenarios listed in a comment.
const maxCommentScenarios = 10

// dastComment is the part of a comment only dynamic scans have. Scenario
// reasons may quote the target, so they are as hostile as an issue's title.
func dastComment(o options, i *dastInfo) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Dynamic scan of target %s, profile %s.", mdText(o.dastTarget, 40), mdText(o.dastProfile, 20))
	if i == nil || i.Summary == nil {
		return b.String() + "\n\n"
	}
	s := i.Summary
	fmt.Fprintf(&b, " %s, %s answered; %s.\n\n", plural(s.Requests, "request"), plural(int64(s.Endpoints), "endpoint"), mdText(explain(authStates, s.Auth), 60))
	if s.Truncated != nil {
		fmt.Fprintf(&b, "Cut short: %s.\n\n", mdText(explain(cutReasons, *s.Truncated), 100))
	}
	shown, more := 0, 0
	for _, sc := range s.Scenarios {
		if sc.Result != "inconclusive" {
			continue
		}
		if shown == maxCommentScenarios {
			more++
			continue
		}
		shown++
		reason := "no conclusion"
		if sc.Reason != nil && *sc.Reason != "" {
			reason = *sc.Reason
		}
		fmt.Fprintf(&b, "- Inconclusive: %s %s\n", mdCode(sc.Key, 64), mdText(reason, 200))
	}
	if more > 0 {
		fmt.Fprintf(&b, "- Inconclusive: %d more\n", more)
	}
	if shown > 0 {
		b.WriteString("\n")
	}
	return b.String()
}

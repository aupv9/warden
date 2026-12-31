// Package dast holds what every part of a dynamic scan shares: a target's
// configuration, the scope and address rules, the policy handed to the egress
// proxy and what it reports back, findings and their proof.
//
// A dynamic scan is the only one that talks to a network, so it is built the
// other way round from the rest: a DAST scanner never gets an upload or source
// code, and reaches nothing but the scan's own egress proxy (internal/dast/egress).
// The proxy decides every request again; a scanner's own scope settings only
// save requests, they protect nothing.
package dast

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Kind is scan.kind of a dynamic scan.
const Kind = "dast"

// Tools of a dynamic scan (scan_tool.tool, issue.tool).
const (
	ToolZAP      = "zap"
	ToolNuclei   = "nuclei"
	ToolScenario = "scenario"
	// ToolTLS has no container: its findings come from what the egress proxy
	// saw of the target's certificate, since scanners only see the proxy's.
	ToolTLS = "tls"
)

// Tools is the canonical order.
var Tools = []string{ToolZAP, ToolNuclei, ToolScenario, ToolTLS}

// IsTool reports whether tool's issues are dynamic findings.
func IsTool(tool string) bool { return slices.Contains(Tools, tool) }

type Profile string

const (
	Passive  Profile = "passive"  // crawl, GET/HEAD/OPTIONS only
	API      Profile = "api"      // active rules on the described API
	Full     Profile = "full"     // crawl and active rules
	Scenario Profile = "scenario" // business scenarios
)

var Profiles = []Profile{Passive, API, Full, Scenario}

// Active profiles change data on the target: they need an approval.
func (p Profile) Active() bool { return p != Passive }

func (p Profile) Valid() bool { return slices.Contains(Profiles, p) }

// ProfileTools are the tools a profile runs.
func ProfileTools(p Profile) []string {
	switch p {
	case Passive, Full, API:
		return []string{ToolZAP, ToolNuclei, ToolTLS}
	case Scenario:
		return []string{ToolScenario}
	}
	return nil
}

type Environment string

const (
	Production Environment = "production"
	Staging    Environment = "staging"
	Ephemeral  Environment = "ephemeral"
)

var Environments = []Environment{Production, Staging, Ephemeral}

// Allows: scenarios change business data, so production never runs them,
// whoever approves. Checked by the API and again by the worker.
func (e Environment) Allows(p Profile) bool {
	return slices.Contains(Environments, e) && p.Valid() && !(e == Production && p == Scenario)
}

// TargetPrefix starts scan.target and issue.target of dynamic scans.
// Parentheses never occur in an image repository, so no other scan's target
// can equal one.
const TargetPrefix = "(dast) "

func TargetName(key string) string { return TargetPrefix + key }

// VerifyPath and VerifyDNSLabel are where an org publishes a target's token.
const (
	VerifyPath      = "/.well-known/warden-verify"
	VerifyDNSLabel  = "_warden-verify"
	VerifyTXTPrefix = "warden-verify="
)

// ScanHeader names the scan on every request, so the target's operators can
// recognise the traffic.
const ScanHeader = "X-Warden-Scan"

// Error codes of a dynamic scan (scan.error_code).
const (
	ErrNotVerified   = "DAST_NOT_VERIFIED"
	ErrNotApproved   = "DAST_NOT_APPROVED"
	ErrOutsideWindow = "DAST_OUTSIDE_WINDOW"
	ErrPaused        = "DAST_PAUSED"
	ErrDisabled      = "DAST_DISABLED"
	ErrAuthFailed    = "DAST_AUTH_FAILED"
	ErrUnreachable   = "DAST_TARGET_UNREACHABLE"
	ErrTargetBlocked = "DAST_TARGET_BLOCKED"
	ErrTargetTLS     = "DAST_TARGET_TLS"
	ErrEgress        = "DAST_EGRESS_FAILED"
	ErrInterrupted   = "INTERRUPTED"
)

// Why a scan was cut short (Summary.Truncated). A truncated scan proves
// nothing fixed.
const (
	CutRequests     = "max_requests"
	CutTime         = "max_minutes"
	CutWindow       = "window_closed"
	CutTargetErrors = "target_errors"
	CutAuthLost     = "auth_lost"
)

// Origin is scheme, host and port: all a target can reach.
type Origin struct {
	Scheme string `json:"scheme"`
	Host   string `json:"host"` // lower case, no brackets
	Port   int    `json:"port"`
}

func (o Origin) HostPort() string { return net.JoinHostPort(o.Host, strconv.Itoa(o.Port)) }

func (o Origin) defaultPort() bool {
	return o.Scheme == "http" && o.Port == 80 || o.Scheme == "https" && o.Port == 443
}

// Authority is the Host header the target gets.
func (o Origin) Authority() string {
	h := o.Host
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	if o.defaultPort() {
		return h
	}
	return h + ":" + strconv.Itoa(o.Port)
}

func (o Origin) String() string { return o.Scheme + "://" + o.Authority() }

var hostName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

var ErrBaseURL = errors.New("must be http(s)://host[:port] with no path, query or user name")

// ParseBaseURL reads a target's base URL. Only the canonical spelling of an
// origin is accepted (ASCII names; punycode for others), so what is stored,
// verified, shown to an approver and dialled is one and the same host.
func ParseBaseURL(s string) (Origin, error) {
	u, err := url.Parse(s)
	if err != nil || len(s) > 512 || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery ||
		strings.Contains(s, "#") || (u.Path != "" && u.Path != "/") || (u.Scheme != "http" && u.Scheme != "https") {
		return Origin{}, ErrBaseURL
	}
	o := Origin{Scheme: u.Scheme, Host: strings.ToLower(u.Hostname())}
	if ip, err := netip.ParseAddr(o.Host); err == nil {
		if ip.Zone() != "" || ip.Is4In6() {
			return Origin{}, ErrBaseURL
		}
		o.Host = ip.String()
	} else if len(o.Host) > 253 || !hostName.MatchString(o.Host) || numericHost(o.Host) {
		return Origin{}, ErrBaseURL
	}
	switch p := u.Port(); {
	case p != "":
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return Origin{}, ErrBaseURL
		}
		o.Port = n
	case strings.HasSuffix(u.Host, ":"):
		return Origin{}, ErrBaseURL
	case o.Scheme == "http":
		o.Port = 80
	default:
		o.Port = 443
	}
	return o, nil
}

// numericHost: "2130706433", "0x7f.1" and "127.1" are addresses to some
// resolvers and names to others. No public suffix is numeric.
func numericHost(h string) bool {
	last := h[strings.LastIndexByte(h, '.')+1:]
	_, err := strconv.ParseUint(last, 0, 64)
	return err == nil || strings.Trim(last, "0123456789") == ""
}

// Config is one version of a target (dast_target_version.config).
type Config struct {
	// IncludePaths and ExcludePaths are path prefixes, matched on whole
	// segments ("/admin" covers /admin and /admin/x, not /administrator).
	IncludePaths []string `json:"include_paths"`
	ExcludePaths []string `json:"exclude_paths"`
	// Methods active profiles may send. DELETE has to be asked for.
	Methods []string `json:"methods"`
	// SeedPaths are where crawling starts, besides "/".
	SeedPaths      []string `json:"seed_paths"`
	MaxRPS         int      `json:"max_rps"`
	MaxConnections int      `json:"max_connections"`
	MaxRequests    int      `json:"max_requests"`
	MaxMinutes     int      `json:"max_minutes"`
	// MinEndpoints: a scan that saw fewer endpoints answer doesn't pass the gate.
	MinEndpoints int `json:"min_endpoints"`
	// AllowInvalidTLS scans a target whose certificate doesn't verify
	// (staging); it is still reported as an issue.
	AllowInvalidTLS bool `json:"allow_invalid_tls"`
	// AuthCheck tells whether an actor is signed in; required once the target
	// has credentials.
	AuthCheck *AuthCheck `json:"auth_check"`
}

// AuthCheck: GET Path answers Status, with BodyContains in the body if set.
type AuthCheck struct {
	Path         string `json:"path"`
	Status       int    `json:"status"`
	BodyContains string `json:"body_contains"`
}

// Caps are the server's ceilings on a target's limits (dast.max_*).
type Caps struct {
	RPS, Connections, Requests, Minutes int
}

// SafeMethods are all a passive scan sends.
var SafeMethods = []string{"GET", "HEAD", "OPTIONS"}

// ActiveMethods may appear in Config.Methods.
var ActiveMethods = []string{"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}

func DefaultConfig() Config {
	return Config{
		IncludePaths: []string{"/"}, ExcludePaths: []string{}, SeedPaths: []string{},
		Methods: []string{"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"},
		MaxRPS:  10, MaxConnections: 4, MaxRequests: 20_000, MaxMinutes: 60,
	}
}

const (
	maxPaths   = 100
	maxPathLen = 512
)

// Validate returns a message per field, nil when the config is fine.
func (c Config) Validate(caps Caps) map[string]string {
	out := map[string]string{}
	paths := func(field string, ps []string, atLeast int) {
		if len(ps) < atLeast || len(ps) > maxPaths {
			out[field] = fmt.Sprintf("must list %d to %d paths", atLeast, maxPaths)
			return
		}
		for i, p := range ps {
			if !ValidPath(p) || slices.Contains(ps[:i], p) {
				out[field] = "each path must be unique, start with / and be written plainly: no query, no %-escapes of ordinary characters, no . or .. segments"
				return
			}
		}
	}
	paths("include_paths", c.IncludePaths, 1)
	paths("exclude_paths", c.ExcludePaths, 0)
	paths("seed_paths", c.SeedPaths, 0)
	if len(c.Methods) == 0 {
		out["methods"] = "must not be empty"
	}
	for i, m := range c.Methods {
		if !slices.Contains(ActiveMethods, m) || slices.Contains(c.Methods[:i], m) {
			out["methods"] = "must be unique methods of " + strings.Join(ActiveMethods, ", ")
		}
	}
	limit := func(field string, v, lo, hi int) {
		if v < lo || v > hi {
			out[field] = fmt.Sprintf("must be between %d and %d", lo, hi)
		}
	}
	limit("max_rps", c.MaxRPS, 1, caps.RPS)
	limit("max_connections", c.MaxConnections, 1, caps.Connections)
	limit("max_requests", c.MaxRequests, 1, caps.Requests)
	limit("max_minutes", c.MaxMinutes, 1, caps.Minutes)
	limit("min_endpoints", c.MinEndpoints, 0, 100_000)
	if a := c.AuthCheck; a != nil {
		if !ValidPath(a.Path) || a.Status < 200 || a.Status > 299 || len(a.BodyContains) > 200 || !utf8.ValidString(a.BodyContains) {
			out["auth_check"] = "needs a path, a 2xx status and at most 200 characters of body text"
		} else if !c.Scope(Passive).Path(a.Path) {
			out["auth_check"] = "the path must be in scope"
		}
	}
	if _, bad := out["include_paths"]; !bad {
		for _, p := range c.SeedPaths {
			if ValidPath(p) && !c.Scope(Passive).Path(p) {
				out["seed_paths"] = "every path must be in scope"
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// Window is when an approval lets scans run. End before Start crosses
// midnight; the day is the one it started on.
type Window struct {
	Days     []int  `json:"days"` // ISO: 1 Monday … 7 Sunday
	Start    string `json:"start"`
	End      string `json:"end"`
	Timezone string `json:"timezone"`
}

func clock(s string) (int, bool) {
	t, err := time.Parse("15:04", s)
	if err != nil || len(s) != 5 {
		return 0, false
	}
	return t.Hour()*60 + t.Minute(), true
}

func (w Window) Valid() bool {
	s, ok1 := clock(w.Start)
	e, ok2 := clock(w.End)
	if !ok1 || !ok2 || s == e || len(w.Days) == 0 || len(w.Days) > 7 || w.Timezone == "" || w.Timezone == "Local" {
		return false
	}
	for i, d := range w.Days {
		if d < 1 || d > 7 || slices.Contains(w.Days[:i], d) {
			return false
		}
	}
	_, err := time.LoadLocation(w.Timezone)
	return err == nil
}

// Closes returns when the window that is open at t closes; ok is false when t
// is outside it. A malformed window is never open.
func (w Window) Closes(t time.Time) (_ time.Time, ok bool) {
	if !w.Valid() {
		return time.Time{}, false
	}
	loc, _ := time.LoadLocation(w.Timezone)
	s, _ := clock(w.Start)
	e, _ := clock(w.End)
	t = t.In(loc)
	for _, back := range []int{0, -1} {
		d := time.Date(t.Year(), t.Month(), t.Day()+back, 0, 0, 0, 0, loc)
		iso := (int(d.Weekday())+6)%7 + 1
		if !slices.Contains(w.Days, iso) {
			continue
		}
		start := time.Date(d.Year(), d.Month(), d.Day(), s/60, s%60, 0, 0, loc)
		endDay := d.Day()
		if e < s {
			endDay++
		}
		end := time.Date(d.Year(), d.Month(), endDay, e/60, e%60, 0, 0, loc)
		if !t.Before(start) && t.Before(end) {
			return end, true
		}
	}
	return time.Time{}, false
}

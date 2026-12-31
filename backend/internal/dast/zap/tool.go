// Package zap runs ZAP (scanners/zap) and reads its report.
//
// ZAP only ever talks to the scan's egress proxy, which decides every request
// again, signs in and trusts the target's certificate or not. The scope here
// just saves requests.
package zap

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/apispec"
	"github.com/aupv9/warden/backend/internal/dast/engine"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
)

// Tool implements engine.Tool.
type Tool struct{}

var _ engine.Tool = Tool{}

func (Tool) Name() string { return dast.ToolZAP }

const (
	planFile    = "plan.yaml"
	configFile  = "zap.properties"
	openAPIFile = "openapi.json"
	schemaFile  = "schema.graphql"
	reportFile  = "zap.json"

	// ZAP takes half a minute to start under gVisor, twice that on a busy
	// host, and then has to write its report: the plan gets the tool's
	// minutes less this, or else a timeout would lose the results.
	overhead = 3 * time.Minute
	// minPlan is the least a plan gets, whatever is left for the tool.
	minPlan = time.Minute

	// maxAlerts bounds what one rule reports. A rule that reaches it stops
	// early, so it proves nothing (see provenRules).
	maxAlerts = 200
	// Warden limits the rate and the total at the proxy; these keep one
	// endless site (calendars, sessions in paths) from taking all the time.
	maxDepth    = 10
	maxChildren = 200
)

// Spec: verified under runsc with these limits (scanners/zap).
func (Tool) Spec(in engine.Input) sandbox.ToolSpec {
	return sandbox.ToolSpec{
		Name: dast.ToolZAP, Network: true, SarifName: reportFile,
		Timeout: planTime(in) + overhead,
		CPUs:    "2", Memory: "4g", TmpfsSize: "1g", Pids: 512,
		// Everything that differs between scans is in files: the token must
		// not show in a process list or a Pod spec.
		Command: []string{
			"java", "-Xmx2g", "-XX:-UsePerfData", "-Djava.awt.headless=true", "-Duser.home=/tmp",
			"-jar", "/opt/zap/zap.jar", "-dir", "/tmp/zap", "-cmd", "-silent", "-notel",
			"-configfile", "/src/" + configFile, "-autorun", "/src/" + planFile,
		},
		// 2: the plan had warnings, such as a start page that isn't a 200 or
		// the time running out. The report says which.
		OKExitCodes: []int{0, 2},
	}
}

func planTime(in engine.Input) time.Duration {
	return max(time.Duration(in.Minutes)*time.Minute-overhead, minPlan)
}

func (Tool) Files(in engine.Input) (map[string][]byte, error) {
	conf, err := config(in)
	if err != nil {
		return nil, err
	}
	p, err := newPlan(in)
	if err != nil {
		return nil, err
	}
	files := p.files
	files[configFile] = conf
	var b bytes.Buffer
	enc := json.NewEncoder(&b) // JSON is YAML, and quotes whatever a path holds
	enc.SetEscapeHTML(false)
	if err := enc.Encode(p.doc()); err != nil {
		return nil, fmt.Errorf("zap: plan: %w", err)
	}
	files[planFile] = b.Bytes()
	return files, nil
}

// config is ZAP's -configfile, a Java properties file.
func config(in engine.Input) ([]byte, error) {
	proxy, err := netip.ParseAddrPort(in.ProxyAddr)
	if err != nil {
		return nil, errors.New("zap: the proxy's address must be ip:port")
	}
	if in.ProxyToken == "" {
		return nil, errors.New("zap: no proxy token")
	}
	var b bytes.Buffer
	for _, kv := range [][2]string{
		{"network.connection.httpProxy.enabled", "true"},
		{"network.connection.httpProxy.host", proxy.Addr().String()},
		{"network.connection.httpProxy.port", strconv.Itoa(int(proxy.Port()))},
		{"network.connection.httpProxy.authEnabled", "true"},
		{"network.connection.httpProxy.realm", ""},
		{"network.connection.httpProxy.username", dast.ToolZAP},
		{"network.connection.httpProxy.password", in.ProxyToken},
		// ZAP verifies no server certificate, and has no setting to. Nothing
		// is lost: the only peer is the proxy, at a fixed address on a network
		// that leads nowhere else, and the proxy verifies the target's
		// certificate. So in.CAPEM isn't written.

		// The proxy may hold a request back to keep to the target's rate.
		{"network.connection.timeoutInSecs", "60"},
		// Report template and image go together (scanners/zap/report-templates).
		{"reports.templateDir", "/opt/zap/reports"},
		// The session database is in memory (/tmp): no transaction log, and
		// no copy of the thousands of requests that found nothing.
		{"database.recoverylog", "false"},
		{"scanner.persistTemporaryMessages", "false"},
		{"view.locale", "en_GB"}, // timeUp is matched in the report
	} {
		b.WriteString(kv[0])
		b.WriteByte('=')
		for _, r := range kv[1] {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-', r == '/':
				b.WriteRune(r)
			case r <= 0xffff:
				fmt.Fprintf(&b, `\u%04x`, r)
			default:
				return nil, errors.New("zap: unexpected character in the proxy token")
			}
		}
		b.WriteByte('\n')
	}
	return b.Bytes(), nil
}

// renderOpenAPI is replaced in tests.
var renderOpenAPI = (*apispec.API).OpenAPI

// Contexts of the plan: the whole scope, and a retest's one endpoint.
const (
	ctxSite     = "site"
	ctxEndpoint = "endpoint"
)

type plan struct {
	in       engine.Input
	scope    dast.Scope
	contexts []map[string]any
	jobs     []map[string]any
	files    map[string][]byte
}

func (p *plan) doc() map[string]any {
	return map[string]any{
		"env": map[string]any{
			"contexts": p.contexts,
			"parameters": map[string]any{
				// An error (the proxy is gone, a file is bad) fails the tool:
				// a scan that didn't look must not read as clean.
				"failOnError": true, "failOnWarning": false, "progressToStdout": true,
				// Ends the running job, skips the others but writes the
				// report, with timeUp among its warnings.
				"maxDuration": int(planTime(p.in).Seconds()),
			},
		},
		"jobs": p.jobs,
	}
}

func (p *plan) job(typ string, params map[string]any, extra map[string]any) {
	j := map[string]any{"type": typ, "parameters": params}
	for k, v := range extra {
		j[k] = v
	}
	p.jobs = append(p.jobs, j)
}

func newPlan(in engine.Input) (*plan, error) {
	p := &plan{in: in, scope: in.Config.Scope(in.Profile), files: map[string][]byte{}}
	p.context(ctxSite, p.startURLs(), p.includes())
	if in.Retest != nil {
		return p, p.retest()
	}
	passive := policy(rules.Passive, nil)
	switch in.Profile {
	case dast.Passive:
		p.passiveConfig(passive)
		if err := p.describe(nil); err != nil {
			return nil, err
		}
		p.spider()
		p.wait()
	case dast.API:
		if in.Spec == nil {
			return nil, errors.New("zap: the api profile needs an API description")
		}
		p.passiveConfig(passive)
		if err := p.describe(nil); err != nil {
			return nil, err
		}
		p.wait()
		p.active(ctxSite, policy(rules.Active, nil))
	case dast.Full:
		p.passiveConfig(passive)
		if err := p.describe(nil); err != nil {
			return nil, err
		}
		p.spider()
		p.wait()
		p.active(ctxSite, policy(rules.Active, nil))
	default:
		return nil, fmt.Errorf("zap: doesn't run the profile %q", in.Profile)
	}
	p.report()
	return p, nil
}

// escapePath is how a configured path looks in a URL. "{" is always escaped,
// so no "${name}" is left for the plan's variables.
func escapePath(p string) string { return (&url.URL{Path: p}).EscapedPath() }

func (p *plan) url(path string) string { return p.in.Origin.String() + escapePath(path) }

// startURLs are where the spider starts: "/", the seeds, and included paths
// when "/" isn't one.
func (p *plan) startURLs() []string {
	var out []string
	for _, s := range slices.Concat([]string{"/"}, p.scope.Include, p.in.Config.SeedPaths) {
		if u := p.url(s); p.scope.Path(escapePath(s)) && !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	return out
}

// under matches the URLs at and below a path. ZAP matches whole URLs, with
// Java's syntax; QuoteMeta's escapes mean the same there.
func (p *plan) under(path string) string {
	return regexp.QuoteMeta(p.url(strings.TrimSuffix(path, "/"))) + `(?:[/?#;].*)?`
}

func (p *plan) includes() []string {
	var out []string
	for _, s := range p.scope.Include {
		out = append(out, p.under(s))
	}
	return out
}

func (p *plan) context(name string, urls, include []string) {
	exclude := []string{}
	for _, s := range p.scope.Exclude {
		exclude = append(exclude, "(?i)"+p.under(s))
	}
	p.contexts = append(p.contexts, map[string]any{
		"name": name, "urls": urls, "includePaths": include, "excludePaths": exclude,
	})
}

func (p *plan) passiveConfig(on []map[string]any) {
	p.job("passiveScan-config", map[string]any{
		"disableAllRules": true, "scanOnlyInScope": true, "enableTags": false,
		"maxAlertsPerRule": maxAlerts, "maxBodySizeInBytesToScan": 2 << 20,
	}, map[string]any{"rules": on})
}

// describe loads the described API from a file: ZAP requests each operation
// once and knows its parameters from then on. only limits it to one operation.
func (p *plan) describe(only *engine.Retest) error {
	s := p.in.Spec
	if s == nil {
		return nil
	}
	origin := p.in.Origin.String()
	api := *s
	api.Operations = slices.DeleteFunc(slices.Clone(s.Operations), func(o apispec.Operation) bool {
		return !p.scope.Allows(o.Method, escapePath(o.Path)) ||
			only != nil && (o.Method != only.Method || dast.Template(o.Path, s.Templates()) != only.Path)
	})
	if len(api.Operations) > 0 {
		b, err := renderOpenAPI(&api, origin)
		if err != nil || len(b) == 0 {
			return fmt.Errorf("zap: rendering the API description: %w", errors.Join(err, errNoDoc(b)))
		}
		p.files[openAPIFile] = b
		p.job("openapi", map[string]any{"apiFile": "/src/" + openAPIFile, "targetUrl": origin, "context": ctxSite}, nil)
	}
	// Generated GraphQL requests include mutations: never in a passive scan.
	if s.SDL != "" && p.in.Profile.Active() && p.scope.Allows("POST", escapePath(s.GraphQLPath)) &&
		(only == nil || only.Method == "POST" && dast.Template(escapePath(s.GraphQLPath), s.Templates()) == only.Path) {
		p.files[schemaFile] = []byte(s.SDL)
		p.job("graphql", map[string]any{
			"endpoint": p.url(s.GraphQLPath), "schemaFile": "/src/" + schemaFile,
			"requestMethod": "post_json", "maxQueryDepth": 3, "maxArgsDepth": 3,
		}, nil)
	}
	return nil
}

func errNoDoc(b []byte) error {
	if len(b) == 0 {
		return errors.New("empty document")
	}
	return nil
}

func (p *plan) spider() {
	forms := p.in.Profile.Active() && slices.Contains(p.scope.Methods, "POST")
	p.job("spider", map[string]any{
		"context": ctxSite,
		// A quarter of the time; a crawl that is cut proves less, not more.
		"maxDuration": max(1, int(planTime(p.in).Minutes())/4),
		"maxDepth":    maxDepth, "maxChildren": maxChildren, "threadCount": p.threads(),
		// Filling in a form is an action even when it is sent with GET.
		"processForm": p.in.Profile.Active(), "postForm": forms,
		"parseRobotsTxt": true, "parseSitemapXml": true, "parseComments": true,
		"parseGit": false, "parseSVNEntries": false, "parseDsStore": false,
		"logoutAvoidance": true, "acceptCookies": true,
	}, nil)
}

// wait has no limit of its own: the plan's applies, and shows in the report.
func (p *plan) wait() { p.job("passiveScan-wait", map[string]any{}, nil) }

func (p *plan) threads() int { return min(max(p.in.Config.MaxConnections, 1), 20) }

func (p *plan) active(ctx string, on []map[string]any) {
	p.job("activeScan-config", map[string]any{
		"maxRuleDurationInMins": 0, "maxScanDurationInMins": 0, "maxAlertsPerRule": maxAlerts,
		"handleAntiCSRFTokens": true, "injectPluginIdInHeader": false, "threadPerHost": p.threads(),
	}, map[string]any{"inputVectors": map[string]any{
		"urlQueryStringAndDataDrivenNodes": map[string]any{"enabled": true, "addParam": false, "odata": false},
		"postData": map[string]any{
			"enabled": true, "multiPartFormData": true, "xml": true,
			"json": map[string]any{"enabled": true, "scanNullValues": false}, "googleWebToolkit": false, "directWebRemoting": false,
		},
		"urlPath":     false,
		"httpHeaders": map[string]any{"enabled": false, "allRequests": false},
		// The session is the proxy's: ZAP has no cookie worth testing.
		"cookieData": map[string]any{"enabled": false, "encodeCookieValues": false},
		"scripts":    false,
	}})
	p.job("activeScan", map[string]any{
		"context": ctx, "maxAlertsPerRule": maxAlerts, "threadPerHost": p.threads(), "handleAntiCSRFTokens": true,
	}, map[string]any{"policyDefinition": map[string]any{
		"defaultStrength": "medium", "defaultThreshold": "off", "rules": on,
	}})
}

func (p *plan) report() {
	p.job("report", map[string]any{
		"template": "warden-json", "reportDir": "/out", "reportFile": reportFile, "displayReport": false,
	}, map[string]any{"alwaysRun": true})
}

var placeholder = regexp.MustCompile(`\{[A-Za-z0-9_.-]{1,64}\}`)

// retest plans one rule on one endpoint.
func (p *plan) retest() error {
	r := p.in.Retest
	plugin, rl := rules.split(r.RuleID)
	if rl == nil {
		return fmt.Errorf("zap: rule %q can't be retested: no scan runs it", r.RuleID)
	}
	if !slices.Contains(p.scope.Methods, r.Method) || rl.active && !p.in.Profile.Active() {
		return errors.New("zap: the profile doesn't allow this retest")
	}
	only := append([]string{plugin}, needs[plugin]...)
	p.passiveConfig(policy(rules.Passive, only))

	// The rule must see the endpoint the way it did before: as described, as
	// a plain GET, or by crawling to the form or script that calls it.
	described := p.in.Spec != nil && (slices.ContainsFunc(p.in.Spec.Operations, func(o apispec.Operation) bool {
		return o.Method == r.Method && dast.Template(o.Path, p.in.Spec.Templates()) == r.Path
	}) || p.in.Spec.SDL != "" && r.Method == "POST" && dast.Template(escapePath(p.in.Spec.GraphQLPath), p.in.Spec.Templates()) == r.Path)
	// Stored input shows on other pages than the one it was sent to, and
	// nothing tells which that was: ask all of them, but crawl only if the scan
	// that found the issue did.
	stored := needs[plugin] != nil
	if stored {
		if err := p.describe(nil); err != nil {
			return err
		}
		if !described || p.in.Profile == dast.Full {
			p.spider()
		}
	} else if described {
		if err := p.describe(r); err != nil {
			return err
		}
	} else if !strings.Contains(r.Path, "{") && r.Method == "GET" && (r.Param == "" || !rl.active) && p.scope.Path(r.Path) {
		p.job("requestor", map[string]any{}, map[string]any{"requests": []map[string]any{{
			"url": strings.ReplaceAll(p.in.Origin.String()+r.Path, "$", "%24"), "method": "GET",
		}}})
	} else {
		p.spider()
	}
	p.wait()
	if rl.active {
		ctx := ctxSite
		if !stored {
			ctx = ctxEndpoint
			path := strings.TrimSuffix(r.Path, "/")
			re, last := regexp.QuoteMeta(p.in.Origin.String()), 0
			for _, m := range placeholder.FindAllStringIndex(path, -1) {
				re += regexp.QuoteMeta(path[last:m[0]]) + `[^/?#]+`
				last = m[1]
			}
			p.context(ctxEndpoint, p.startURLs(), []string{re + regexp.QuoteMeta(path[last:]) + `/?(?:[?#;].*)?`})
		}
		p.active(ctx, policy(rules.Active, only))
	}
	p.report()
	return nil
}

// Package nuclei runs Nuclei with the templates in the offline mirror and
// reads its results.
//
// Which templates those are is decided when the mirror's lists are made
// (selecttemplates, scanners/nuclei/*.sha256). Like ZAP, Nuclei only ever
// talks to the scan's egress proxy.
package nuclei

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/engine"
	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/scan/sandbox"
)

// Tool implements engine.Tool.
type Tool struct{}

var _ engine.Tool = Tool{}

func (Tool) Name() string { return dast.ToolNuclei }

const (
	configFile = "nuclei.yaml"
	reportFile = "nuclei.jsonl"
	traceFile  = "trace.jsonl" // one line per request, see readTrace

	// overhead is for starting (every signature is checked) and for writing
	// the results after a cut.
	overhead = time.Minute
	minRun   = time.Minute
	maxTrace = 64 << 20
)

// script stops Nuclei when its time is up, so that what it found isn't lost
// to the sandbox's timeout: its own -max-time does nothing in v3.11.1. Only a
// run that got to its end leaves the last line in the trace.
const script = `end=$(($(date +%s) + $1))
timeout -s INT -k 20 "$1" nuclei -config /src/` + configFile + `
code=$?
if [ "$(date +%s)" -ge "$end" ]; then exit 0; fi
if [ "$code" = 0 ]; then echo '{"done":true}' >> /out/` + traceFile + `; fi
exit "$code"`

func (Tool) Spec(in engine.Input) sandbox.ToolSpec {
	run := max(time.Duration(in.Minutes)*time.Minute-overhead, minRun)
	return sandbox.ToolSpec{
		Name: dast.ToolNuclei, Network: true, SarifName: reportFile,
		Timeout: run + overhead,
		CPUs:    "1", Memory: "2g", TmpfsSize: "256m", Pids: 256,
		Command:   []string{"sh", "-c", script, "sh", strconv.Itoa(int(run.Seconds()))},
		Artifacts: map[string]sandbox.ArtifactSpec{"trace": {File: traceFile, MaxBytes: maxTrace}},
	}
}

// The mirror's two directories (scripts/sync-mirror.sh).
const (
	passiveDir = "/data/passive" // well-known files and pages, GET only
	activeDir  = "/data/active"  // known vulnerabilities, and what needs a POST
)

func (Tool) Files(in engine.Input) (map[string][]byte, error) {
	proxy, err := netip.ParseAddrPort(in.ProxyAddr)
	if err != nil {
		return nil, errors.New("nuclei: the proxy's address must be ip:port")
	}
	if !isToken(in.ProxyToken) {
		return nil, errors.New("nuclei: no usable proxy token")
	}
	dirs := []string{passiveDir}
	switch in.Profile {
	case dast.Passive:
	case dast.API, dast.Full:
		dirs = append(dirs, activeDir)
	default:
		return nil, fmt.Errorf("nuclei: doesn't run the profile %q", in.Profile)
	}
	conf := map[string]any{
		"target":    []string{in.Origin.String()},
		"templates": dirs,
		// The mirror holds nothing else; this is for one somebody added to.
		"type": []string{"http"}, "severity": severityNames(),
		"exclude-tags":               []string{"dos", "intrusive", "fuzz", "default-login", "oast", "oob"},
		"disable-unsigned-templates": true,

		// In a file and not in argv, which other processes can read. Nuclei
		// verifies no certificate, and has no setting to: its only peer is the
		// proxy, which verifies the target's.
		"proxy": []string{"http://" + dast.ToolNuclei + ":" + in.ProxyToken + "@" + proxy.String()},

		"no-interactsh": true, "disable-update-check": true, "no-httpx": true, "no-stdin": true,
		"rate-limit": max(in.Config.MaxRPS, 1), "concurrency": min(max(in.Config.MaxConnections, 1), 20), "payload-concurrency": 1,
		// The proxy may hold a request back to keep to the target's rate.
		"timeout": 60, "retries": 0,

		"jsonl-export": "/out/" + reportFile, "trace-log": "/out/" + traceFile, "omit-template": true, "no-color": true,
		// Both would leave templates out of the trace: requests that several
		// have in common are logged for one of them, and a host with a few
		// errors is skipped without a word.
		"disable-clustering": true, "no-mhe": true,
	}
	if r := in.Retest; r != nil {
		if !idRe.MatchString(r.RuleID) {
			return nil, fmt.Errorf("nuclei: %q isn't a template", r.RuleID)
		}
		conf["template-id"] = []string{r.RuleID}
	}
	b, err := json.MarshalIndent(conf, "", " ") // JSON is YAML
	if err != nil {
		return nil, err
	}
	return map[string][]byte{configFile: b}, nil
}

// isToken: letters and digits, "-", "_" and "." stand for themselves in a
// URL's password.
func isToken(s string) bool {
	return s != "" && !slices.ContainsFunc([]byte(s), func(c byte) bool {
		return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.')
	})
}

func severityNames() []string {
	return []string{string(severity.Low), string(severity.Medium), string(severity.High), string(severity.Critical)}
}

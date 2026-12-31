// Command selecttemplates picks the nuclei-templates Warden runs and writes
// scanners/nuclei/{passive,active}.sha256, the lists scripts/sync-mirror.sh
// copies from. Run it on an unpacked release when scanners/images.lock.json
// moves to another one, and review the difference:
//
//	go -C backend run ./internal/dast/nuclei/selecttemplates TEMPLATES_DIR ../scanners/nuclei
//
// Choosing here and not with Nuclei's own filters means a template that isn't
// wanted is never on the scanner's disk, and that every change is reviewed.
package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// dirs of nuclei-templates that are looked at. The rest of http/ guesses
// passwords (default-logins, credential-stuffing), sends found tokens to
// other sites (token-spray), or tells what a site is rather than what is
// wrong with it (technologies, osint, takeovers, honeypot, iot).
var dirs = []string{"cves", "cnvd", "vulnerabilities", "exposures", "misconfiguration", "exposed-panels"}

// quiet dirs ask for well-known files and pages; the others send exploits.
var quiet = []string{"exposures", "misconfiguration", "exposed-panels"}

var badTags = []string{
	"dos", "intrusive", // may break or change the target
	"fuzz", "fuzzing", "brute-force", "bruteforce", "default-login", "creds-stuffing", "token-spray", // guesses
	"file-upload", "fileupload", "upload", // leaves something behind
	"oast", "oob", // needs a server on the Internet to call back
	"time-based-sqli",                                          // slow, and wrong on a slow site
	"code", "js", "headless", "network", "dns", "ssl", "local", // not HTTP
	"osint", "phishing", "honeypot", "iot", "ics", "scada", // not about a web application
}

var (
	idRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)
	// Text that rules a template out wherever it stands: a callback server,
	// requests Nuclei sends around its HTTP client (which would reach the
	// proxy without the token), and probes that make the target wait.
	badText = regexp.MustCompile(`(?i)interactsh|\boast\.|@Host:|@tls-sni:|\bsleep\s*\(|waitfor\s+delay|pg_sleep|benchmark\s*\(|dbms_pipe|\bduration(_\d+)?\s*[<>]`)
	// Requests that look like they create an account, change a password or
	// write something. Templates that do are meant to have the tag
	// "intrusive", and not all have it.
	changes = regexp.MustCompile(`(?i)(user|account|admin)[ _-]*(creation|registration)|(creat|add|regist)\w*[ _/-]{0,3}(new[ _-]?)?(a |an )?(\w+ )?(user|account|admin)|user_?add|sign-?up|/register` +
		`|(reset|chang|updat|set)\w*[ _-]{0,3}(the )?(\w+ )?(password|passwd|pwd)|forgot` +
		`|file_put_contents|\brm -|drop\s+table|update\s+\S+\s+set|insert\s+into|delete\s+from|into\s+(out|dump)file|fopen\(|>\s*/(tmp|var)|move_uploaded|multipart/form-data|writefile|fileoutputstream` +
		`|(update|save|set|modify|import|delete|remove|install|create|add|write)[_-]?(option|setting|config|plugin|theme|post|page|file|item|role)`)
	reqLine = regexp.MustCompile(`^([A-Z]+) (\S.*)$`)
)

const maxRequests = 50 // of one template: a few send over a thousand

type template struct {
	ID   string `yaml:"id"`
	Info struct {
		Severity string    `yaml:"severity"`
		Tags     yaml.Node `yaml:"tags"`
		Metadata struct {
			MaxRequest int `yaml:"max-request"`
		} `yaml:"metadata"`
	} `yaml:"info"`
	HTTP []struct {
		Method   string               `yaml:"method"`
		Path     []string             `yaml:"path"`
		Raw      []string             `yaml:"raw"`
		Body     string               `yaml:"body"`
		Payloads map[string]yaml.Node `yaml:"payloads"`
		Unsafe   bool                 `yaml:"unsafe"`
		Race     bool                 `yaml:"race"`
		Pipeline bool                 `yaml:"pipeline"`
		Fuzzing  yaml.Node            `yaml:"fuzzing"`
	} `yaml:"http"`
}

// choose returns why a template is left out, or "" and whether it may run in
// a passive scan.
func choose(dir, name string, raw []byte) (why string, passive bool) {
	var top map[string]yaml.Node
	var t template
	if yaml.Unmarshal(raw, &top) != nil || yaml.Unmarshal(raw, &t) != nil {
		return "not readable", false
	}
	for k := range top {
		if !slices.Contains([]string{"id", "info", "http", "variables", "flow"}, k) {
			return "uses " + k, false
		}
	}
	if !idRe.MatchString(t.ID) || t.ID+".yaml" != name {
		// The trace log names files, results name ids: they must agree.
		return "id isn't the file's name", false
	}
	if !slices.Contains([]string{"low", "medium", "high", "critical"}, t.Info.Severity) {
		return "severity " + t.Info.Severity, false
	}
	tags := strings.Split(t.Info.Tags.Value, ",")
	for _, n := range t.Info.Tags.Content {
		tags = append(tags, n.Value)
	}
	for i := range tags {
		tags[i] = strings.TrimSpace(tags[i])
	}
	for _, b := range badTags {
		if slices.Contains(tags, b) {
			return "tag " + b, false
		}
	}
	if dir == "cves" && !slices.Contains(tags, "kev") && !slices.Contains(tags, "vkev") {
		// Over two thousand more, most for one plugin each: they would take
		// longer than the rest of the scan.
		return "CVE not known to be exploited", false
	}
	if badText.Match(raw) {
		return "callback, raw connection or delay", false
	}
	if i := bytes.Index(raw, []byte("\nhttp:")); !slices.Contains(quiet, dir) && changes.Match(raw[max(i, 0):]) {
		return "seems to change something", false
	}
	if t.Info.Metadata.MaxRequest > maxRequests {
		return "too many requests", false
	}
	if len(t.HTTP) == 0 {
		return "no request", false
	}
	passive = slices.Contains(quiet, dir)
	for _, h := range t.HTTP {
		if h.Unsafe || h.Race || h.Pipeline || !h.Fuzzing.IsZero() {
			return "raw connection or fuzzing", false
		}
		for _, p := range h.Payloads {
			if p.Kind == yaml.ScalarNode {
				return "needs a word list", false
			}
		}
		type req struct{ method, target string }
		var reqs []req
		for _, p := range h.Path {
			if !strings.HasPrefix(p, "{{BaseURL}}") && !strings.HasPrefix(p, "{{RootURL}}") {
				return "requests another site", false
			}
			reqs = append(reqs, req{h.Method, "/"})
		}
		for _, r := range h.Raw {
			line := ""
			for l := range strings.Lines(r) {
				if l = strings.TrimSpace(l); l != "" && l[0] != '@' {
					line = l
					break
				}
			}
			m := reqLine.FindStringSubmatch(line)
			if m == nil {
				return "unusual request line", false
			}
			reqs = append(reqs, req{m[1], m[2]})
		}
		for _, r := range reqs {
			if !strings.HasPrefix(r.target, "/") && !strings.HasPrefix(r.target, "{{") {
				return "requests another site", false
			}
			switch r.method {
			case "GET", "HEAD", "OPTIONS":
			case "POST":
				passive = false
			default:
				return "method " + r.method, false
			}
		}
		if h.Body != "" {
			passive = false
		}
	}
	return "", passive
}

func run(src, dst string) error {
	lists := map[bool]*bytes.Buffer{true: {}, false: {}}
	left, kept := map[string]int{}, map[string]string{}
	for _, d := range slices.Sorted(slices.Values(dirs)) {
		err := filepath.WalkDir(filepath.Join(src, "http", d), func(p string, e fs.DirEntry, err error) error {
			if err != nil || !e.Type().IsRegular() || path.Ext(p) != ".yaml" {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			why, passive := choose(d, e.Name(), b)
			if why != "" {
				left[why]++
				return nil
			}
			rel, err := filepath.Rel(src, p)
			if err != nil {
				return err
			}
			// They are copied to one directory, and some file systems
			// ignore case.
			if old := kept[strings.ToLower(e.Name())]; old != "" {
				return fmt.Errorf("%s and %s have the same name", old, rel)
			}
			kept[strings.ToLower(e.Name())] = rel
			fmt.Fprintf(lists[passive], "%x  %s\n", sha256.Sum256(b), filepath.ToSlash(rel))
			return nil
		})
		if err != nil {
			return err
		}
	}
	for passive, name := range map[bool]string{true: "passive", false: "active"} {
		if err := os.WriteFile(filepath.Join(dst, name+".sha256"), lists[passive].Bytes(), 0o644); err != nil {
			return err
		}
		fmt.Println(name, strconv.Itoa(bytes.Count(lists[passive].Bytes(), []byte("\n"))))
	}
	for _, w := range slices.Sorted(maps.Keys(left)) {
		fmt.Printf("  left out %5d: %s\n", left[w], w)
	}
	return nil
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: selecttemplates TEMPLATES_DIR LIST_DIR")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, "selecttemplates:", err)
		os.Exit(1)
	}
}

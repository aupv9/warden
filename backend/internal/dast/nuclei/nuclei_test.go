package nuclei

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/engine"
	"github.com/aupv9/warden/backend/internal/dast/report"
	"github.com/aupv9/warden/backend/internal/domain/severity"
)

func input(t testing.TB) engine.Input {
	o, err := dast.ParseBaseURL("http://shop.test")
	if err != nil {
		t.Fatal(err)
	}
	return engine.Input{Profile: dast.Full, Origin: o, Config: dast.DefaultConfig(), Minutes: 20,
		ProxyAddr: "172.20.0.2:3128", ProxyToken: fmt.Sprintf("%032x", rand.Uint64())}
}

// testdata is from a run of the pinned image against a small vulnerable
// server; "ECHOED" stands for the random password that server showed.
func golden(t testing.TB) (report, trace []byte) {
	r, err := os.ReadFile("testdata/nuclei.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	tr, err := os.ReadFile("testdata/trace.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	return r, tr
}

func TestFiles(t *testing.T) {
	in := input(t)
	for _, p := range []dast.Profile{dast.Passive, dast.API, dast.Full} {
		in.Profile = p
		files, err := Tool{}.Files(in)
		if err != nil || len(files) != 1 {
			t.Fatal(p, err, len(files))
		}
		var c map[string]any
		if err := json.Unmarshal(files[configFile], &c); err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprint(c["templates"]); strings.Contains(got, activeDir) != p.Active() {
			t.Errorf("%s: %s", p, got)
		}
		if fmt.Sprint(c["proxy"]) != "[http://nuclei:"+in.ProxyToken+"@172.20.0.2:3128]" {
			t.Error("proxy")
		}
		for _, k := range []string{"no-interactsh", "disable-update-check", "disable-unsigned-templates", "disable-clustering", "no-mhe"} {
			if c[k] != true {
				t.Errorf("%s: %v", k, c[k])
			}
		}
		if strings.Contains(strings.Join(Tool{}.Spec(in).Command, " "), in.ProxyToken) {
			t.Error("token in argv")
		}
	}
	bad := func(name string, edit func(*engine.Input)) {
		i := in
		edit(&i)
		if _, err := (Tool{}).Files(i); err == nil {
			t.Errorf("%s: accepted", name)
		} else if i.ProxyToken != "" && strings.Contains(err.Error(), i.ProxyToken) {
			t.Errorf("%s: token in %v", name, err)
		}
	}
	bad("scenario", func(i *engine.Input) { i.Profile = dast.Scenario })
	bad("address", func(i *engine.Input) { i.ProxyAddr = "proxy" })
	bad("token", func(i *engine.Input) { i.ProxyToken = "a@evil.example/" })
	bad("retest", func(i *engine.Input) { i.Retest = &engine.Retest{RuleID: "*"} })
}

func TestSpecCutsBeforeTheTimeout(t *testing.T) {
	in := input(t)
	for _, m := range []int{0, 1, 5, 60} {
		in.Minutes = m
		s := Tool{}.Spec(in)
		var secs int
		if _, err := fmt.Sscan(s.Command[len(s.Command)-1], &secs); err != nil || secs < 60 || float64(secs) > s.Timeout.Seconds()-30 {
			t.Errorf("%d minutes: %d s of %s", m, secs, s.Timeout)
		}
	}
}

func TestParseGolden(t *testing.T) {
	r, tr := golden(t)
	password := fmt.Sprintf("%016x", rand.Uint64())
	r = bytes.ReplaceAll(r, []byte("ECHOED"), []byte(password))
	dir := t.TempDir()
	for n, b := range map[string][]byte{reportFile: r, traceFile: tr} {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := Tool{}.Parse(t.Context(), filepath.Join(dir, reportFile), input(t))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	echoed := 0
	for _, f := range out.Findings {
		got = append(got, fmt.Sprint(f.RuleID, " ", f.Severity, " ", f.Method, " ", f.Path, " ", f.CWE, f.CVE, " ", out.Rules[f.RuleID]))
		if strings.Contains(f.Evidence.Match, password) {
			echoed++
		}
		f.Evidence = nil
		if strings.Contains(fmt.Sprintf("%+v", f), password) {
			t.Errorf("%s: the target's password is outside the evidence", f.RuleID)
		}
	}
	want := []string{
		"CVE-2021-41773 high GET /cgi-bin/.%2e/.%2e/.%2e/.%2e/etc/passwd [CWE-22] [CVE-2021-41773] true",
		"git-config medium GET /.git/config [CWE-200] [] true",
		"laravel-env high GET /.env [CWE-522] [] true",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
	// Otherwise the check above shows nothing.
	if echoed != 1 {
		t.Errorf("password in %d matches", echoed)
	}
	if len(out.Warnings) != 0 {
		t.Error(out.Warnings)
	}

	// No trace, or one that isn't a file: findings, but no proof.
	tp := filepath.Join(dir, traceFile)
	_ = os.Rename(tp, tp+".x")
	for _, setup := range []func() error{func() error { return nil }, func() error { return os.Symlink(tp+".x", tp) }} {
		if err := setup(); err != nil {
			t.Fatal(err)
		}
		if out, err := (Tool{}).Parse(t.Context(), filepath.Join(dir, reportFile), input(t)); err != nil || len(out.Findings) != 3 || len(out.Rules) != 0 || len(out.Warnings) != 1 {
			t.Errorf("%v %v", out, err)
		}
	}
}

func TestParseRules(t *testing.T) {
	line := func(id, err string) string {
		return fmt.Sprintf(`{"template":"/data/active/%s.yaml","type":"http","input":"x","error":%q}`+"\n", id, err)
	}
	const done = `{"done":true}` + "\n"
	in := input(t)
	for _, c := range []struct {
		name, report, trace string
		retest              *engine.Retest
		want                []string
	}{
		{"done", "", line("a", "none") + line("b", "none") + line("b", "timeout") + line("b", "none") + done, nil, []string{"a"}},
		{"cut", "", line("a", "none"), nil, nil},
		{"done, then more", "", line("a", "none") + done + line("b", "none"), nil, nil},
		{"broken trace", "", line("a", "none") + "{\n" + done, nil, nil},
		{"elsewhere", "", strings.ReplaceAll(line("a", "none"), "/data/active", "/tmp") + strings.ReplaceAll(line("a", "none"), "active/", "active/../") + done, nil, nil},
		{"cut in a line", `{"template-id":"a","matched-at":"http://shop.test/","request":"GET / HTTP/1.1"}` + "\n" + `{"templ`, line("a", "none"), nil, nil},
		{"half a line", `{"template-id":"a","matched-at":"http://shop.test/","request":"GET / HTTP/1.1"}` + "\n" + `{"templ`, line("a", "none") + done, nil, nil},
		{"dropped", `{"template-id":"a","matched-at":"http://shop.test/","request":"??"}`, line("a", "none") + line("b", "none") + done, nil, []string{"b"}},
		{"retest", "", line("a", "none") + line("b", "none") + done, &engine.Retest{RuleID: "b"}, []string{"b"}},
	} {
		in.Retest = c.retest
		out, err := parse(t.Context(), strings.NewReader(c.report), strings.NewReader(c.trace), in)
		if err != nil {
			t.Fatal(c.name, err)
		}
		// A field, not only a warning: the script ends with 0 either way.
		if cut, part := !strings.HasSuffix(c.trace, done) || c.name == "broken trace", strings.HasSuffix(c.report, "{\"templ"); out.Cut != cut || out.Incomplete != part {
			t.Errorf("%s: cut %v, incomplete %v", c.name, out.Cut, out.Incomplete)
		}
		var got []string
		for id := range out.Rules {
			got = append(got, id)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestParseLimits(t *testing.T) {
	in := input(t)
	var b strings.Builder
	for n := range report.MaxFindings + 1 {
		fmt.Fprintf(&b, `{"template-id":"a","matched-at":"http://shop.test/p%c%c%c","request":"GET / HTTP/1.1"}`+"\n", 'a'+n%26, 'a'+n/26%26, 'a'+n/676)
	}
	trace := `{"template":"/data/active/a.yaml","error":"none"}` + "\n" + `{"done":true}`
	out, err := parse(t.Context(), strings.NewReader(b.String()), strings.NewReader(trace), in)
	if err != nil || !out.Incomplete || out.Cut || len(out.Rules) > 0 || len(out.Findings) != report.MaxFindings {
		t.Errorf("%d findings, incomplete %v, cut %v, %v, %v", len(out.Findings), out.Incomplete, out.Cut, out.Rules, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if out, err := parse(ctx, strings.NewReader(b.String()), strings.NewReader(trace), in); !errors.Is(err, context.Canceled) || len(out.Findings) > 0 {
		t.Error("read on after the scan was stopped", err)
	}
}

func TestParseHostile(t *testing.T) {
	in := input(t)
	big := strings.Repeat("A", 1<<20)
	for _, l := range []string{
		`{"template-id":["x"],"info":{"name":{"a":1},"severity":7,"classification":{"cve-id":[1,"cve-2021-1234","CVE-1-1","<b>"],"cwe-id":"CWE-0,x,cwe-79"}},"matched-at":"http://shop.test/a","request":"GET /a HTTP/1.1"}`,
		`{"template-id":"x","info":{"name":"<script>\u202e\u0000` + big + `","description":"` + big + `","severity":"HIGH"},"matched-at":"http://shop.test/` + big + `","request":"POST / HTTP/1.1\r\nCookie: s=1\r\nAuthorization: x\r\n` + big + `","response":"` + big + `","extracted-results":["` + big + `",null,{"a":1}]}`,
	} {
		out, err := parse(t.Context(), strings.NewReader(l), strings.NewReader(""), in)
		if err != nil || len(out.Findings) != 1 {
			t.Fatalf("%.80s: %v", l, err)
		}
		check(t, out)
	}
	for _, l := range []string{
		`{"template-id":"x","matched-at":"http://evil.example/","request":"GET / HTTP/1.1"}`,
		`{"template-id":"x","matched-at":"http://a:b@shop.test/","request":"GET / HTTP/1.1"}`,
		`{"template-id":"x","matched-at":"http://shop.test/","request":"GET / HTTP/1.1","matcher-status":false}`,
		`{"template-id":"x","matched-at":"http://shop.test/","request":"GET / HTTP/1.1","response":"HTTP/1.1 502 Bad Gateway\r\nX-Warden-Error: upstream\r\n"}`,
	} {
		if out, err := parse(t.Context(), strings.NewReader(l), strings.NewReader(""), in); err != nil || len(out.Findings) != 0 {
			t.Errorf("%s: %+v %v", l, out.Findings, err)
		}
	}
	for _, r := range []string{"<html>", "[]", `{"template-id":"../x"}`} {
		if _, err := parse(t.Context(), strings.NewReader(r), strings.NewReader(""), in); err == nil || strings.Contains(err.Error(), "html") {
			t.Errorf("%q: %v", r, err)
		}
	}
}

// check holds for whatever was parsed.
func check(t *testing.T, out engine.Output) {
	t.Helper()
	seen := map[string]bool{}
	for _, f := range out.Findings {
		id := strings.Join([]string{f.RuleID, f.Method, f.Path, f.Param}, "\x00")
		if seen[id] {
			t.Errorf("twice: %q", id)
		}
		seen[id] = true
		if f.Tool != dast.ToolNuclei || !idRe.MatchString(f.RuleID) || f.Title == "" || len(f.Title) > 300 || len(f.Description) > 8000 ||
			!slices.Contains(severity.All, f.Severity) || f.Confidence == "" || !strings.HasPrefix(f.Path, "/") || len(f.Path) > 1024 ||
			f.URLCount < 1 || strings.ContainsAny(f.Title+f.Description+f.Path+f.Param, "\x00\x1b\u202e") || !utf8.ValidString(f.Path) {
			t.Errorf("%.300q", fmt.Sprintf("%+v", f))
		}
		if !strings.HasPrefix(f.Evidence.URL, "http://shop.test/") {
			t.Errorf("URL %.100q", f.Evidence.URL)
		}
		for _, h := range []map[string]string{f.Evidence.RequestHeaders, f.Evidence.ResponseHeaders} {
			for k := range h {
				if !slices.Contains(dast.EvidenceHeaders, k) {
					t.Errorf("header %q", k)
				}
			}
		}
		if b, err := json.Marshal(f.Evidence); err != nil || len(b) > 65536 {
			t.Errorf("evidence of %d bytes: %v", len(b), err)
		}
	}
}

func FuzzParse(f *testing.F) {
	r, tr := golden(f)
	f.Add(r, tr)
	f.Add([]byte(`{"template-id":"x","info":{"severity":"low"},"matched-at":"http://shop.test/a?b#c","request":"GET /a HTTP/1.1"}`), []byte(`{"template":"/data/active/x.yaml","error":"none"}`+"\n"+`{"done":true}`))
	in := input(f)
	f.Fuzz(func(t *testing.T, r, tr []byte) {
		out, err := parse(t.Context(), bytes.NewReader(r), bytes.NewReader(tr), in)
		if err != nil {
			return
		}
		check(t, out)
		if out.Cut && len(out.Rules) > 0 {
			t.Errorf("%v proven by a run that was cut", out.Rules)
		}
		for id := range out.Rules {
			if !bytes.Contains(tr, []byte(`"done"`)) && !bytes.Contains(bytes.ToLower(tr), []byte("done")) && !bytes.Contains(tr, []byte(`\u`)) {
				t.Errorf("%s proven by an unfinished run", id)
			}
		}
	})
}

// The lists are what the mirror holds, and rule ids come from their names.
func TestLists(t *testing.T) {
	ids := map[string]bool{}
	for _, l := range []string{"passive", "active"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "scanners", "nuclei", l+".sha256"))
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for sc := bufio.NewScanner(bytes.NewReader(b)); sc.Scan(); n++ {
			sum, file, ok := strings.Cut(sc.Text(), "  ")
			id := strings.ToLower(strings.TrimSuffix(path.Base(file), ".yaml"))
			if !ok || len(sum) != 64 || !strings.HasPrefix(file, "http/") || path.Clean(file) != file || !idRe.MatchString(id) || ids[id] {
				t.Errorf("%s: %q", l, sc.Text())
			}
			ids[id] = true
			if l == "passive" && (strings.Contains(file, "/cves/") || strings.Contains(file, "/vulnerabilities/")) {
				t.Errorf("exploit in the passive list: %s", file)
			}
		}
		if n < 500 {
			t.Errorf("%s: %d templates", l, n)
		}
	}
}

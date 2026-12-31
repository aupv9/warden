package egress

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/http/httpguts"
	"golang.org/x/text/encoding/charmap"

	"github.com/aupv9/warden/backend/internal/dast"
)

func always() bool { return true }

func formDecode(s string) string {
	d, err := url.QueryUnescape(s)
	if err != nil {
		return s
	}
	return d
}

// phpForm and phpMultipart are what PHP 8 makes of a body, written after what
// its built-in server was seen to do, not after the code under test.
func phpForm(body string) map[string]string {
	out := map[string]string{}
	for _, p := range strings.Split(body, "&") {
		k, v, _ := strings.Cut(p, "=")
		dec := func(s string) string {
			return regexp.MustCompile(`%[0-9a-fA-F]{2}`).ReplaceAllStringFunc(strings.ReplaceAll(s, "+", " "), func(e string) string {
				b, _ := hex.DecodeString(e[1:])
				return string(b)
			})
		}
		out[phpName(dec(k))] = dec(v)
	}
	return out
}

func phpName(n string) string {
	n, _, _ = strings.Cut(n, "\x00")
	n = strings.TrimLeft(n, " ")
	if i := strings.IndexByte(n, '['); i >= 0 && strings.Contains(n[i:], "]") {
		return n // an array
	}
	return strings.NewReplacer(".", "_", " ", "_", "[", "_").Replace(n)
}

const phpLine = 5120

// phpCut is a name that isn't _method until PHP cuts the line behind it.
var phpCut = `name="` + strings.Repeat(" ", phpLine-len(`Content-Disposition: form-data; name="_method`)) + `_methodx: y"`

func phpMultipart(ct, body string) map[string]string {
	out := map[string]string{}
	_, b, ok := strings.Cut(ct, "boundary")
	if !ok || !strings.HasPrefix(strings.ToLower(ct), "multipart/form-data") {
		return out
	}
	_, b, _ = strings.Cut(b, "=")
	if strings.HasPrefix(b, `"`) {
		b, _, _ = strings.Cut(b[1:], `"`)
	} else if i := strings.IndexAny(b, ",;"); i >= 0 {
		b = b[:i]
	}
	if b == "" {
		return out
	}
	name := regexp.MustCompile(`(?i)[;\s]name\s*=\s*(?:"([^"]*)(?:"|$)|'([^']*)'|([^;\s]*))`) // what follows a closing quote is ignored
	var lines []string
	for _, l := range strings.Split(body, "\n") {
		for len(l) > phpLine { // it comes in pieces
			l, lines = l[phpLine:], append(lines, l[:phpLine])
		}
		lines = append(lines, l)
	}
	for i := 0; i < len(lines); i++ {
		if strings.TrimSuffix(lines[i], "\r") != "--"+b {
			continue
		}
		field := ""
		for i++; i < len(lines) && strings.TrimSuffix(lines[i], "\r") != ""; i++ {
			if m := name.FindStringSubmatch(lines[i]); m != nil && field == "" && strings.HasPrefix(strings.ToLower(lines[i]), "content-disposition:") {
				field = m[1] + m[2] + m[3]
			}
		}
		var value []string
		for i++; i < len(lines) && !strings.HasPrefix(lines[i], "--"+b); i++ {
			value = append(value, strings.TrimSuffix(lines[i], "\r"))
		}
		i-- // the boundary may begin the next part
		out[phpName(field)] = strings.Join(value, "\n")
	}
	return out
}

var (
	rackDisposition = regexp.MustCompile(`(?i)Content-Disposition:.*;\s*name=("(?:\\"|[^"])*"|[^\s()<>,;:\\"/\[\]?=]+)`)
	rackFile        = regexp.MustCompile(`(?i)Content-Disposition:.*;\s*filename=("(?:\\"|[^"])*"|[^\s()<>,;:\\"/\[\]?=]+)`)
	rackID          = regexp.MustCompile(`(?i)Content-ID:\s*([^\r\n]*)`)
	rackName        = regexp.MustCompile(`^[\[\]]*([^\[\]]+)\]*$`)
)

// rackMultipart is Rack 2.2's parser, after its regular expressions.
func rackMultipart(ct, body string) map[string]string {
	out := map[string]string{}
	m := regexp.MustCompile(`(?i)^multipart/.*boundary="?([^";,]+)"?`).FindStringSubmatch(ct)
	if m == nil {
		return out
	}
	for _, p := range regexp.MustCompile(`(?:^|\r?\n)--`+regexp.QuoteMeta(m[1])+`(?:--)?`).Split(body, -1)[1:] {
		head, value, ok := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(p, "\r"), "\n"), "\r\n\r\n")
		if !ok {
			continue
		}
		name := ""
		for _, re := range []*regexp.Regexp{rackDisposition, rackID, rackFile} {
			if m := re.FindStringSubmatch(head); m != nil && name == "" {
				name = regexp.MustCompile(`\\(.)`).ReplaceAllString(strings.Trim(m[1], `"`), "$1")
			}
		}
		if m := rackName.FindStringSubmatch(name); m != nil {
			out[m[1]] = value
		}
	}
	return out
}

// tomcat reads a part's parameters one after the other, the last of a name
// counts, and decodes encoded words; and forms in the charset of the request.
func tomcat(ct, body string) map[string]string {
	out := map[string]string{}
	_, params, _ := mime.ParseMediaType(ct)
	if b := params["boundary"]; strings.HasPrefix(strings.ToLower(ct), "multipart/form-data") && b != "" {
		for _, p := range strings.Split("\r\n"+body, "\r\n--"+b)[1:] {
			head, value, _ := strings.Cut(strings.TrimPrefix(p, "\r\n"), "\r\n\r\n")
			for _, l := range strings.Split(head, "\r\n") {
				if k, v, _ := strings.Cut(l, ":"); strings.EqualFold(k, "Content-Disposition") {
					name := ""
					for _, m := range regexp.MustCompile(`;\s*([^=;]*)=\s*("(?:\\.|[^"\\])*"|[^;]*)`).FindAllStringSubmatch(v, -1) {
						if strings.EqualFold(strings.TrimSpace(m[1]), "name") {
							name, _ = (&mime.WordDecoder{}).DecodeHeader(strings.Trim(m[2], `"`))
						}
					}
					out[name] = value
				}
			}
		}
		return out
	}
	decode := func(s string) string { return s }
	_, cs, _ := strings.Cut(strings.ToLower(strings.NewReplacer(" ", "", "\t", "", `"`, "").Replace(ct)), "charset=")
	switch {
	case strings.HasPrefix(cs, "ibm037"):
		decode = func(s string) string { d, _ := charmap.CodePage037.NewDecoder().String(s); return d }
	case strings.HasPrefix(cs, "utf-16be"):
		decode = func(s string) string { return strings.ReplaceAll(s, "\x00", "") }
	}
	for _, p := range strings.Split(body, "&") {
		k, v, _ := strings.Cut(p, "=")
		out[decode(formDecode(k))] = decode(formDecode(v))
	}
	return out
}

// FuzzRequest: whatever a scanner sends, what leaves is exactly one request
// that an independent parser reads as the origin's, in scope, and with
// nothing left over that could be taken for a second one. No framework finds
// another method in its parameters.
func FuzzRequest(f *testing.F) {
	const host = "shop.example:8080"
	post := func(ct, body string) string {
		return "POST http://" + host + "/shop HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: " + ct + "\r\nContent-Length: " + itoa(len(body)) + "\r\n\r\n" + body
	}
	part := func(name, value string) string {
		return "--b\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\n" + value + "\r\n"
	}
	for _, s := range []string{
		"GET http://" + host + "/shop/a?b=c HTTP/1.1\r\nHost: " + host + "\r\nX-A: b\r\nConnection: x-a\r\n\r\n",
		"POST http://" + host + "/shop HTTP/1.1\r\nHost: " + host + "\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nGET /\r\n0\r\n\r\n",
		"POST http://" + host + "/shop HTTP/1.1\r\nHost: " + host + "\r\nContent-Length: 40\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nDELETE /shop/admin HTTP/1.1\r\nHost: x\r\n\r\n",
		"GET http://" + host + "/shop/%2e%2e/x%/admin HTTP/1.1\r\nHost: " + host + "\r\nTransfer_Encoding: chunked\r\nX-Original-URL: /shop/admin\r\n\r\n",
		"GET http://" + host + "@evil/ HTTP/1.1\r\nHost: evil\r\n X: y\r\n\r\n",
		"GET /shop HTTP/1.1\r\nHost: " + host + "\r\n\r\n",
		post("application/json", `{"_m\u0065thod":"DELETE"}`),
		post("application/json", `{"_method":"DELETE",}`),
		post("application/x-www-form-urlencoded", "%2Emethod=DELETE"),
		post("application/x-www-form-urlencoded", "a=1&_method%00%zz=DELETE"),
		post("multipart/form-data; boundary=b; y", part("_method", "DELETE")+"--b--\r\n"),
		post("multipart/form-data; xboundary=c; boundary=b", strings.ReplaceAll(part("_method", "DELETE"), "--b", "--c")+part("a", "1")+"--b--\r\n"),
		post("multipart/form-data; boundary=b", part("a", "1")+"--b--\r\n"+part("_method", "DELETE")+"--b--\r\n"),
		post("multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name='_method'; y\r\n\r\nDELETE\r\n--b--\r\n"),
		post("multipart/mixed; boundary=b", "--b\r\nContent-ID: _method\r\n\r\nDELETE\r\n--b--\r\n"),
		post("multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Type: Content-Disposition: x; name=_method\r\n\r\nDELETE\r\n--b--\r\n"),
		post("multipart/form-data; boundary=b", part(`a"; filename="x"; name="_method`, "DELETE")+"--b--\r\n"),
		post("multipart/form-data; boundary=b", part("=?UTF-8?B?X21ldGhvZA==?=", "DELETE")+"--b--\r\n"),
		post(`multipart/form-data; boundary="a\/b"`, "--a/b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n"+strings.ReplaceAll(part("_method", "DELETE"), "--b", `--a\/b`)+"--a\\/b--\r\n\r\n--a/b--\r\n"),
		post("multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name='_method'x\r\n\r\nDELETE\r\n--b--\r\n"),
		post("multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=_method/x\r\n\r\nDELETE\r\n--b--\r\n"),
		post("multipart/form-data; boundary=b", "--b\nContent-Disposition: form-data; name=\"a\"\n\nz; name=_method\r\n\r\nDELETE\r\n--b--\r\n"),
		post("multipart/form-data; boundary=b", "--b\nContent-Disposition: form-data; name=/x\n\nContent-ID: _method\r\n\r\nDELETE\r\n--b--\r\n"),
		strings.Replace(post("multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1&_method=DELETE&x=\r\n--b--"), "Content-Type", "Content_Type", 1),
		post("multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; "+phpCut+"\r\n\r\nDELETE\r\n--b--\r\n"),
		post("application/x-www-form-urlencoded; charset=IBM037", "%6D%94%85%A3%88%96%84=%C4%C5%D3%C5%E3%C5"),
		post("application/x-www-form-urlencoded; charset=UTF-16BE", "%00_%00m%00e%00t%00h%00o%00d=%00D%00E%00L%00E%00T%00E"),
	} {
		f.Add([]byte(s), false)
		f.Add([]byte(s), true)
	}
	o := dast.Origin{Scheme: "http", Host: "shop.example", Port: 8080}
	scope := dast.Scope{Include: []string{"/shop"}, Exclude: []string{"/shop/admin"}, Methods: []string{"GET", "POST"}}
	s := &session{jar: newJar(o.Host), auth: &field{"X-Api-Key", "the-session"}}
	f.Fuzz(func(t *testing.T, in []byte, asActor bool) {
		br := bufio.NewReader(bytes.NewReader(in))
		head, err := readHead(br)
		if err != nil {
			return
		}
		r, connect, err := parseHead(head, false)
		if err != nil || connect || r.scheme != o.Scheme || !sameOrigin(r.authority, o) || r.host != "" && !sameOrigin(r.host, o) ||
			r.readBody(br, always) != nil {
			return
		}
		if why, _ := r.refused(scope); why != "" {
			return
		}
		fields := r.fields
		if asActor {
			fields = s.fields(fields, r.path)
		}
		if _, err := url.ParseRequestURI(r.path + r.query); err != nil {
			return // Go takes no broken escape; what others make of one is FuzzScopePath's
		}
		out := append(r.head(o, testScan, fields), r.body...)
		rd := bufio.NewReader(bytes.NewReader(out))
		q, err := http.ReadRequest(rd)
		if err != nil {
			t.Fatalf("not a request: %v\n%q", err, out)
		}
		if body, err := io.ReadAll(q.Body); err != nil || !bytes.Equal(body, r.body) {
			t.Fatalf("another body: %v\n%q", err, out)
		}
		if rest, _ := io.ReadAll(rd); len(rest) != 0 {
			t.Fatalf("%q follows the request\n%q", rest, out)
		}
		path, _, _ := strings.Cut(q.RequestURI, "?")
		if q.Host != host || !scope.Allows(q.Method, path) || path != r.path || q.Header.Get(dast.ScanHeader) != testScan || len(q.TransferEncoding) != 0 {
			t.Fatalf("checked %s %s, sent %q", r.method, r.path, out)
		}
		if slices.ContainsFunc([]string{q.URL.Path, strings.ToLower(q.URL.Path)}, func(p string) bool { return p == "/shop/admin" || strings.HasPrefix(p, "/shop/admin/") }) {
			t.Fatalf("an excluded path: %q", out)
		}
		_, query, _ := strings.Cut(q.RequestURI, "?")
		read := []map[string]string{phpForm(query)}
		switch ct := q.Header.Get("Content-Type"); {
		case strings.Contains(strings.ToLower(ct), "json"):
			var m map[string]any
			_ = json.Unmarshal(r.body, &m)
			v, _ := m["_method"].(string)
			read = append(read, map[string]string{"_method": v})
		case len(r.body) > 0:
			if _, params, _ := mime.ParseMediaType(ct); strings.HasPrefix(ct, "multipart/") {
				for parts := multipart.NewReader(bytes.NewReader(r.body), params["boundary"]); ; {
					if _, err := parts.NextRawPart(); err == io.EOF {
						break
					} else if err != nil {
						t.Fatalf("not a multipart body: %v %q", err, out)
					}
				}
			}
			read = append(read, phpForm(string(r.body)), phpMultipart(ct, string(r.body)), rackMultipart(ct, string(r.body)), tomcat(ct, string(r.body)))
		}
		for _, m := range read {
			if strings.EqualFold(m["_method"], "DELETE") {
				t.Fatalf("a framework makes a DELETE of %q", out)
			}
		}
		for _, n := range r.names {
			if len(n) > dast.MaxParamName || !utf8.ValidString(n) || strings.ContainsFunc(n, unicode.IsControl) {
				t.Fatalf("the name %q", n)
			}
		}
		keys := 0
		for name, vs := range q.Header {
			switch n := norm(name); {
			case strings.HasPrefix(n, "proxy-"), n == "transfer-encoding", n == "upgrade", n == "range", n == "connection":
				t.Fatalf("%s was sent: %q", name, out)
			case n == "x-api-key":
				keys += len(vs)
			}
		}
		if asActor && (keys != 1 || q.Header.Get("X-Api-Key") != "the-session") {
			t.Fatalf("the session isn't the only one: %q", out)
		}
	})
}

// FuzzScrub: no usual decoder finds a secret in what is left, wherever the
// secret stood and however it was spelled.
func FuzzScrub(f *testing.F) {
	const secret = "Zq9-canary/8+x&y" // made up here, no credential
	esc := url.QueryEscape(secret)
	js, _ := json.Marshal(secret)
	for _, s := range []string{
		secret, esc, url.QueryEscape(esc), string(js), html.EscapeString(secret), "Z&#113;9-can\\u0061ry%2F8%2Bx\\u0026y", "&#x5a&#113;9-canary/8+x&y",
		base64.StdEncoding.EncodeToString([]byte("a" + secret + "b")), hex.EncodeToString([]byte(secret)), strings.Repeat("Z", 20) + secret, "Zq9-Zq9-canary%2",
		"Z\x00q\x009\x00-\x00c\x00a\x00n\x00a\x00r\x00y\x00/\x008\x00+\x00x\x00&\x00y\x00",
	} {
		f.Add([]byte(s), uint8(0), uint8(1))
		f.Add([]byte("x="+s+"&"), uint8(2), uint8(4))
	}
	seen := strings.Repeat("Zq9-seen", 12) + ".end" // longer than seenPrefix
	// Others that begin like the secret, or are its beginning, don't hide it.
	alike := []string{secret, "Zq9-canary", "Zq9-canary/8+x&yy", "Zq9-canary/8+w", "Zq9-c&amp;anary", "Zq9-canary/8+x%26z"}
	for i := range 100 {
		alike = append(alike, "Zq9-canary/8+x"+itoa(i))
	}
	s := newScrubber(alike, []string{seen})
	f.Fuzz(func(t *testing.T, in []byte, at, mode uint8) {
		// The secret itself in one of the spellings, inside the input.
		var sp string
		switch mode % 8 {
		case 1:
			sp = secret
		case 2:
			sp = esc
		case 3:
			sp = string(js[1 : len(js)-1])
		case 4:
			sp = html.EscapeString(secret)
		case 5:
			sp = base64.StdEncoding.EncodeToString([]byte(string(in[:min(len(in), int(at)%5)]) + secret + "zz"))
		case 6:
			sp = url.QueryEscape(esc)
		case 7:
			sp = hex.EncodeToString([]byte(secret))
		}
		i := min(int(at), len(in))
		out, ok := s.clean(slices.Concat(in[:i], []byte(sp), in[i:]), &work{left: 1 << 30})
		if !ok {
			t.Fatal("gave up")
		}
		// A token seen in an answer goes as a whole, and ends the search nowhere early.
		if got, ok := s.clean(slices.Concat(in[:i], []byte(" "+seen+" "+sp)), &work{left: 1 << 30}); !ok || bytes.Contains(got, []byte("Zq9-seen.end")) || mode%8 == 1 && bytes.Contains(got, []byte(secret)) {
			t.Fatalf("%q", got)
		}
		core := base64.StdEncoding.EncodeToString([]byte("abc" + secret))[4:24]
		for name, decode := range map[string]func(string) string{
			"raw":    func(s string) string { return s },
			"url":    formDecode,
			"path":   func(s string) string { d, _ := url.PathUnescape(s); return d },
			"twice":  func(s string) string { return formDecode(formDecode(s)) },
			"html":   html.UnescapeString,
			"json":   func(s string) string { var v string; _ = json.Unmarshal([]byte(`"`+s+`"`), &v); return v },
			"utf-16": func(s string) string { return strings.ReplaceAll(s, "\x00", "") },
			"hex": func(s string) string {
				if s != strings.ToLower(s) && s != strings.ToUpper(s) {
					return "" // no encoder mixes them
				}
				d, _ := hex.DecodeString(s)
				return string(d)
			},
		} {
			if name == "utf-16" && bytes.Contains(out, []byte("\x00\x00")) {
				continue
			}
			if got := decode(string(out)); strings.Contains(got, secret) || mode%8 == 5 && strings.Contains(got, core) {
				t.Fatalf("%s finds the secret in %q", name, out)
			}
		}
	})
}

// FuzzAnswer: whatever a target sends, what a scanner gets is within the caps,
// well formed, and free of the session.
func FuzzAnswer(f *testing.F) {
	const secret = "session-7f3a9c21d0" // made up here
	for _, s := range []string{
		"HTTP/1.1 200 OK\r\nContent-Length: 18\r\nX-S: " + secret + "\r\n\r\n" + secret,
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nsession\r\nb\r\n-7f3a9c21d0\r\n0\r\n\r\n",
		"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.0 200 OK\r\nSet-Cookie: sid=" + secret + "\r\n\r\n" + secret,
		"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n" + string(compress(f, "gzip", []byte(secret))),
		"HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\n\r\n" + string(compress(f, "zlib", []byte(secret))),
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!",
		"HTTP/1.1 200 OK\r\nX-" + secret + ": a\r\nConnection: x-b\r\nX-B: c\r\nX-Warden-Error: scope\r\n\r\n",
	} {
		f.Add([]byte(s))
	}
	p := &proxy{fixed: []string{secret}}
	p.rebuild()
	f.Fuzz(func(t *testing.T, in []byte) {
		here, there := net.Pipe()
		go func() {
			_, _ = there.Read(make([]byte, 100))
			_, _ = there.Write(in)
			_ = there.Close()
		}()
		lr := &limited{r: here}
		u := &upstream{slots: make(chan struct{}, 1), open: 1}
		a, _, err := u.exchange(t.Context(), &upConn{Conn: here, raw: here, lr: lr, br: bufio.NewReader(lr), u: u}, "GET", []byte("x"), nil, always)
		u.shut()
		if err != nil {
			return
		}
		p.sanitize(a)
		if a.status < 200 || a.status > 599 || len(a.body) > maxAnswer {
			t.Fatalf("%d, %d bytes", a.status, len(a.body))
		}
		if bytes.Contains(a.body, []byte(secret)) {
			t.Fatalf("the session is in %q", a.body)
		}
		for n, vs := range a.header {
			if !httpguts.ValidHeaderFieldName(n) || strings.Contains(strings.ToLower(n), secret) || strings.HasPrefix(norm(n), "x-warden-") || norm(n) == "connection" {
				t.Fatalf("header %q", n)
			}
			for _, v := range vs {
				if !httpguts.ValidHeaderFieldValue(v) || strings.Contains(v, secret) {
					t.Fatalf("%s: %q", n, v)
				}
			}
		}
	})
}

// FuzzCookies: a scanner can't put another session next to the actor's,
// however a target spells its cookies.
func FuzzCookies(f *testing.F) {
	f.Add("sid=evil; a=b", "sid=new; Path=/", "/a")
	f.Add(`x="; SID=evil; %73id=evil`, "a=b; Max-Age=1", "/")
	f.Add("a=b;;=;sid", "sid=; Max-Age=0", "/a/b")
	f.Fuzz(func(t *testing.T, sent, set, path string) {
		if !strings.HasPrefix(path, "/") || !httpguts.ValidHeaderFieldValue(sent) {
			return
		}
		now := time.Now()
		j := newJar("shop.example")
		j.set("sid=the-actors-session-1; Path=/; HttpOnly", "/", true, now)
		if hidden, _ := j.set(set, path, false, now); !hidden && strings.Contains(strings.ToLower(set), "sid=") && strings.HasPrefix(strings.ToLower(set), "sid=") {
			t.Fatalf("%q would be shown", set)
		}
		own := map[string]bool{}
		for _, c := range j.cookies {
			own[c.value] = true
		}
		got := j.header([]string{sent}, path, now)
		if !httpguts.ValidHeaderFieldValue(got) {
			t.Fatalf("%q", got)
		}
		q := &http.Request{Header: http.Header{"Cookie": {got}}}
		for _, c := range q.Cookies() {
			if n, _ := url.PathUnescape(c.Name); strings.EqualFold(n, "sid") && !own[c.Value] && !own[`"`+c.Value+`"`] {
				t.Fatalf("%q sends %s=%s", got, c.Name, c.Value)
			}
		}
	})
}

// FuzzTarget: the policy's canonical origin is the only one a request may name,
// in any spelling an authority has.
func FuzzTarget(f *testing.F) {
	f.Add("http://shop.example/", "shop.example")
	f.Add("http://shop.example:80@evil/", "evil")
	f.Add("http://shop.example\\@evil/", "shop.example")
	o := dast.Origin{Scheme: "http", Host: "shop.example", Port: 80}
	f.Fuzz(func(t *testing.T, target, host string) {
		r, connect, err := parseHead([]byte("GET "+target+" HTTP/1.1\r\nHost: "+host+"\r\n\r\n"), false)
		if err != nil || connect || r.scheme != "http" || !sameOrigin(r.authority, o) || !sameOrigin(r.host, o) {
			return
		}
		u, err := url.Parse(target)
		if err != nil {
			return // no other parser takes it; ours sends only the path
		}
		if ip, err := netip.ParseAddr(u.Hostname()); err == nil || !strings.EqualFold(u.Hostname(), o.Host) || u.User != nil || u.Port() != "" && u.Port() != "80" || u.Fragment != "" {
			t.Fatalf("%q was taken for %v (%v)", target, o, ip)
		}
		// Not EscapedPath: that spells a path its own way when a character should have been escaped.
		if p, err := url.PathUnescape(r.path); err != nil || p != u.Path && u.Path != "" {
			t.Fatalf("path %q, not %q (%v)", r.path, u.Path, err)
		}
	})
}

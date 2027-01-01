package egress

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aupv9/warden/backend/internal/dast"
)

func TestForwardAndReport(t *testing.T) {
	target := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/away":
			http.Redirect(w, r, "http://other.example/x", http.StatusFound)
		case r.URL.Path == "/none":
			w.WriteHeader(http.StatusNotFound)
		default:
			b, _ := io.ReadAll(r.Body)
			w.Header().Set("X-Warden-Error", "scope")
			w.Header().Set("Connection", "X-Hop")
			w.Header().Set("X-Hop", "1")
			w.Header().Set("Set-Cookie", "sid=anonymous1234567890")
			fmt.Fprintf(w, "%s %s %s", r.Method, r.RequestURI, b)
		}
	})
	r := startRig(t, testPolicy(t, target.URL), hooks{}).ready()
	c := r.client("zap")
	got := do(t, c, "POST", target.URL+"/users/7?q=%2e%2e/<>", "a=b", "Proxy-X", "1", "X-Warden-Scan", "forged", "X_Warden_Scan", "forged", "Range", "bytes=0-1", "X-Custom", "kept")
	if got.status != 200 || got.body != "POST /users/7?q=%2e%2e/<> a=b" || got.why() != "" || got.header.Get("X-Hop") != "" || got.header.Get("Set-Cookie") == "" {
		t.Errorf("%+v", got)
	}
	h := target.requests()[0].Header
	if h.Get(dast.ScanHeader) != testScan || len(h.Values(dast.ScanHeader)) != 1 || h.Get("X_Warden_Scan") != "" || h.Get("Range") != "" || h.Get("X-Custom") != "kept" {
		t.Errorf("headers sent: %v", h)
	}
	for k := range h {
		if strings.HasPrefix(k, "Proxy-") {
			t.Errorf("%s went to the target", k)
		}
	}
	if got := get(t, c, target.URL+"/away"); got.status != 302 || got.header.Get("Location") != "http://other.example/x" {
		t.Errorf("a redirect must come back as it is: %+v", got)
	}
	get(t, c, target.URL+"/users/8")
	get(t, c, target.URL+"/none")
	if n := len(target.requests()); n != 4 {
		t.Errorf("%d requests, want 4", n)
	}
	rep := r.report()
	want := []dast.Endpoint{
		{Client: "zap", Method: "GET", Path: "/away", Requests: 1, Last: 302, Normal: true, Params: []string{}},
		{Client: "zap", Method: "GET", Path: "/none", Requests: 1, Last: 404, Params: []string{}},
		{Client: "zap", Method: "GET", Path: "/users/{id}", Requests: 1, Last: 200, Normal: true, Params: []string{}},
		{Client: "zap", Method: "POST", Path: "/users/{id}", Requests: 1, Last: 200, Normal: true, Params: []string{"q"}},
	}
	if fmt.Sprint(rep.Endpoints) != fmt.Sprint(want) || rep.Requests != 4 || rep.Halted != "" || rep.TLS != nil {
		t.Errorf("%+v", rep)
	}
	if code := <-r.exit; code != 0 {
		t.Errorf("exit %d", code)
	}
}

// Everything here must be refused, under the right reason, and nothing may
// reach the target.
func TestRefused(t *testing.T) {
	target := newRecorder(t, nil)
	r := startRig(t, testPolicy(t, target.URL), hooks{}).ready()
	host, auth := target.host(), proxyAuth("zap")
	req := func(line, headers string) string {
		return line + " HTTP/1.1\r\nHost: " + host + "\r\n" + auth + headers + "\r\n"
	}
	plain := "GET http://" + host + "/"
	post := "POST http://" + host + "/"
	typed := func(ct, body string) string {
		return req(post, "Content-Type: "+ct+"\r\nContent-Length: "+itoa(len(body))+"\r\n") + body
	}
	form := func(body string) string { return typed("application/x-www-form-urlencoded", body) }
	const multi = "multipart/form-data; boundary=b"
	part := func(params string) string {
		return "--b\r\nContent-Disposition: form-data; " + params + "\r\n\r\nDELETE\r\n"
	}
	want := map[string]int64{dast.BlockClient: -1} // the first only gets the challenge
	for _, c := range []struct {
		name, msg string
		status    int
		why       string
	}{
		{"no token", plain + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n", 407, dast.BlockClient},
		{"another client's token", plain + " HTTP/1.1\r\nHost: " + host + "\r\nProxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("zap:"+token("scenario"))) + "\r\n\r\n", 407, dast.BlockClient},
		{"actor not allowed", plain + " HTTP/1.1\r\nHost: " + host + "\r\n" + proxyAuth("zap+anonymous") + "\r\n", 407, dast.BlockClient},
		{"unknown actor", plain + " HTTP/1.1\r\nHost: " + host + "\r\n" + proxyAuth("scenario+root") + "\r\n", 407, dast.BlockClient},
		{"two proxy credentials", req(plain, auth), 400, dast.BlockRequest},

		{"another host", "GET http://other.example/ HTTP/1.1\r\nHost: other.example\r\n" + auth + "\r\n", 403, dast.BlockOrigin},
		{"another port", "GET http://127.0.0.1:1/ HTTP/1.1\r\nHost: 127.0.0.1:1\r\n" + auth + "\r\n", 403, dast.BlockOrigin},
		{"another scheme", req("GET https://"+host+"/", ""), 403, dast.BlockOrigin},
		{"another Host header", plain + " HTTP/1.1\r\nHost: other.example\r\n" + auth + "\r\n", 403, dast.BlockOrigin},
		{"CONNECT elsewhere", "CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n" + auth + "\r\n", 403, dast.BlockOrigin},
		{"CONNECT to a plain target", "CONNECT " + host + " HTTP/1.1\r\nHost: " + host + "\r\n" + auth + "\r\n", 403, dast.BlockOrigin},

		{"method", req("DELETE http://"+host+"/", ""), 403, dast.BlockScope},
		{"lower case method", req("delete http://"+host+"/", ""), 403, dast.BlockScope},
		{"TRACE", req("TRACE http://"+host+"/", ""), 403, dast.BlockScope},
		{"excluded", req(plain+"admin/x", ""), 403, dast.BlockScope},
		{"excluded, escaped", req(plain+"%2561dmin", ""), 403, dast.BlockScope},
		{"excluded, traversal", req(plain+"x%/%2e%2e/admin", ""), 403, dast.BlockScope},
		{"method override", req(post, "X-HTTP-Method-Override: DELETE\r\nContent-Length: 0\r\n"), 403, dast.BlockScope},
		{"method override, underscores", req(post, "x_http_method: delete\r\nContent-Length: 0\r\n"), 403, dast.BlockScope},
		{"path override", req(plain, "X-Original-URL: /admin\r\n"), 403, dast.BlockScope},
		{"path override by URL", req(plain, "X-Rewrite-Url: http://a/%61dmin?x\r\n"), 403, dast.BlockScope},
		{"_method in the query", req(post+"?a=1&%5fmethod=DELETE", "Content-Length: 0\r\n"), 403, dast.BlockScope},
		{"_method in a form", req(post, "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 18\r\n") + "a=1&_method=delete", 403, dast.BlockScope},
		{"_method in JSON", req(post, "Content-Type: application/json\r\nContent-Length: 20\r\n") + `{"_method":"DELETE"}`, 403, dast.BlockScope},
		{"_method in a multipart form", req(post, "Content-Type: multipart/form-data; boundary=b\r\nTransfer-Encoding: chunked\r\n") +
			"4b\r\n--b\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nDELETE\r\n--b--\r\n     \r\n0\r\n\r\n", 403, dast.BlockScope},
		{"_method in a form, as PHP names it", form("%2Emethod=DELETE"), 403, dast.BlockScope},
		{"_method in a form, with a space", form("+_method=DELETE"), 403, dast.BlockScope},
		{"_method in a form, cut at NUL", form("a=1&_method%00%zz=DELETE"), 403, dast.BlockScope},
		{"_method in a form, as Rack names it", form("[_method]=DELETE"), 403, dast.BlockScope},
		{"_method in a form, for IIS", form("%u005fmethod=DELETE"), 403, dast.BlockScope},
		{"the header's name in a form", form("X-HTTP-Method-Override=DELETE"), 403, dast.BlockScope},
		{".method in the query", req(post+"?.method=DELETE", "Content-Length: 0\r\n"), 403, dast.BlockScope},
		{"_method in JSON, escaped", typed("application/json", `{"_m\u0065thod":"DELETE"}`), 403, dast.BlockScope},
		{"_method in JSON, twice", typed("application/json", `{"_method":"DELETE","_method":"POST"}`), 403, dast.BlockScope},
		{"_method in JSON called text", typed("text/plain", ` {"_method":"DELETE"}`), 403, dast.BlockScope},
		{"_method in loose JSON", typed("application/json", `{"_m\u0065thod":"DELETE",}`), 400, dast.BlockRequest},
		{"_method in UTF-16", typed("application/json", "{\x00\"\x00_\x00m\x00e\x00t\x00h\x00o\x00d\x00\"\x00:\x00\"\x00D\x00E\x00L\x00E\x00T\x00E\x00\"\x00}\x00"), 400, dast.BlockRequest},
		{"compressed body", req(post, "Content-Encoding: gzip\r\nContent-Length: 5\r\n") + "hello", 400, dast.BlockRequest},
		{"multipart .method", typed(multi, part("name=\".method\"")+"--b--\r\n"), 403, dast.BlockScope},
		{"multipart with a backslash", typed(multi, part(`name="_me\thod"`)+"--b--\r\n"), 400, dast.BlockRequest},
		{"multipart, for Jetty", typed(multi, part(`name="\u005fmethod"`)+"--b--\r\n"), 400, dast.BlockRequest},
		{"an encoded word, B", typed(multi, part(`name="=?UTF-8?B?X21ldGhvZA==?="`)+"--b--\r\n"), 400, dast.BlockRequest},
		{"an encoded word, Q", typed(multi, part(`name="=?utf-8?q?=5Fmethod?="`)+"--b--\r\n"), 400, dast.BlockRequest},
		{"Content-ID", typed("multipart/mixed; boundary=b", "--b\r\nContent-ID: _method\r\n\r\nDELETE\r\n--b--\r\n"), 400, dast.BlockRequest},
		{"Content-ID in a form", typed(multi, "--b\r\nContent-Disposition: form-data\r\nContent-ID: _method\r\n\r\nDELETE\r\n--b--\r\n"), 400, dast.BlockRequest},
		{"an empty name", typed(multi, part(`name=""; filename="_method"`)+"--b--\r\n"), 400, dast.BlockRequest},
		{"only a filename", typed(multi, part(`filename="_method"`)+"--b--\r\n"), 400, dast.BlockRequest},
		{"a name in quotes", typed(multi, part(`name="a"; x="; name=_method"`)+"--b--\r\n"), 400, dast.BlockRequest},
		{"a name in the name", typed(multi, part(`name="a; name=_method"`)+"--b--\r\n"), 400, dast.BlockRequest},
		{"a name in the filename", typed(multi, part(`name="a"; filename="; name=_method"`)+"--b--\r\n"), 400, dast.BlockRequest},
		{"a name after the filename", typed(multi, part(`name="a"; filename="x"; name=".method"`)+"--b--\r\n"), 400, dast.BlockRequest},
		{"a name after an odd filename", typed(multi, part(`name="a"; filename="x\"; name="_me\thod"`)+"--b--\r\n"), 400, dast.BlockRequest},
		{"an encoded name after the filename", typed(multi, part(`name="a"; filename="x"; name="=?UTF-8?B?X21ldGhvZA==?="`)+"--b--\r\n"), 400, dast.BlockRequest},
		{"a name in pieces after the filename", typed(multi, part(`name="a"; filename="x"; name*0="_me"; name*1="thod"`)+"--b--\r\n"), 400, dast.BlockRequest},
		{"a name in another header", typed(multi, part("name=\"a\"\r\nX-A: Content-Disposition: x; name=_method")+"--b--\r\n"), 400, dast.BlockRequest},
		{"a name in the part's type", typed(multi, part("name=\"a\"\r\nContent-Type: Content-Disposition: x; name=_method")+"--b--\r\n"), 400, dast.BlockRequest},
		{"a folded header", typed(multi, part("name=\"a\"; filename=\"x\";\r\n name=\"_method\"")+"--b--\r\n"), 400, dast.BlockRequest},
		{"two dispositions", typed(multi, part("name=\"a\"\r\ncontent-disposition: form-data; name=\"_method\"")+"--b--\r\n"), 400, dast.BlockRequest},
		{"a request in a part", typed("multipart/mixed; boundary=b", "--b\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Type: application/http\r\n\r\nDELETE /1 HTTP/1.1\r\n\r\n\r\n--b--\r\n"), 400, dast.BlockRequest},
		{"a multipart form in EBCDIC", typed(multi+"; charset=IBM037", part(`name="a"`)+"--b--\r\n"), 400, dast.BlockRequest},
		{"a form in EBCDIC", typed("application/x-www-form-urlencoded; charset=IBM037", "%6D%94%85%A3%88%96%84=%C4%C5%D3%C5%E3%C5"), 400, dast.BlockRequest},
		{"a form in UTF-16", typed("application/x-www-form-urlencoded; charset=\"UTF-16BE\"", "%00_%00m%00e%00t%00h%00o%00d=%00D%00E%00L%00E%00T%00E"), 400, dast.BlockRequest},
		{"a form in two charsets", typed("application/x-www-form-urlencoded; charset=utf-8; charset=IBM037", "%6D%94%85%A3%88%96%84=%C4%C5%D3%C5%E3%C5"), 400, dast.BlockRequest},
		{"a query in EBCDIC", req(plain+"?%6D%94%85%A3%88%96%84=%C4%C5%D3%C5%E3%C5", "Content-Type: text/plain;charset=IBM037\r\n"), 400, dast.BlockRequest},
		{"a form in EBCDIC, for ASP.NET", req(post, "User-Agent: UP\r\nX-Up-Devcap-Post-Charset: IBM037\r\nContent-Length: 0\r\n"), 400, dast.BlockRequest},
		{"path override by a proxy's header", req(plain, "X-Forwarded-Uri: /admin\r\n"), 403, dast.BlockScope},
		{"multipart in single quotes", typed(multi, part("name='_method'")+"--b--\r\n"), 403, dast.BlockScope},
		{"multipart, not form-data", typed(multi, "--b\r\nContent-Disposition: attachment; name=_method\r\n\r\nDELETE\r\n--b--\r\n"), 403, dast.BlockScope},
		{"multipart with a stray parameter", typed(multi+"; y", part(`name="_method"`)+"--b--\r\n"), 400, dast.BlockRequest},
		{"a type only for CGI", strings.Replace(typed(multi, "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1&_method=DELETE&x=\r\n--b--"), "Content-Type", "Content_Type", 1), 400, dast.BlockRequest},
		{"a part's header that PHP cuts", typed(multi, part(phpCut)+"--b--\r\n"), 400, dast.BlockRequest},
		{"a file's name that PHP cuts", typed(multi, part(`name="a"; filename="`+strings.Repeat("x", 5071)+`Content-Disposition: x; name=_method"`)+"--b--\r\n"), 400, dast.BlockRequest},
		{"multipart after a comma", typed("multipart/form-data, x; boundary=b", part(`name="_method"`)+"--b--\r\n"), 400, dast.BlockRequest},
		{"multipart with two boundaries", typed("multipart/form-data; xboundary=c; boundary=b", strings.ReplaceAll(part(`name="_method"`), "--b", "--c")+"--c--\r\n"+part(`name="a"`)+"--b--\r\n"), 400, dast.BlockRequest},
		{"multipart without a boundary", typed("multipart/form-data", part(`name="a"`)+"--b--\r\n"), 400, dast.BlockRequest},
		{"part with a stray parameter", typed(multi, part(`name="_method"; y`)+"--b--\r\n"), 400, dast.BlockRequest},
		{"part with two names", typed(multi, part(`name="_method"; name*=utf-8''x`)+"--b--\r\n"), 400, dast.BlockRequest},
		{"part without a name", typed(multi, "--b\r\nX: y\r\n\r\nDELETE\r\n--b--\r\n"), 400, dast.BlockRequest},
		{"part after the end", typed(multi, part(`name="a"`)+"--b--\r\n"+part(`name="_method"`)+"--b--\r\n"), 400, dast.BlockRequest},
		{"part after a bare newline", typed(multi, "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\n--b\nContent-Disposition: form-data; name=\"_method\"\n\nDELETE\r\n--b--\r\n"), 400, dast.BlockRequest},
		{"multipart that doesn't end", typed(multi, part(`name="_method"`)), 400, dast.BlockRequest},

		{"CL and TE", req(post, "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n") + "0\r\n\r\n", 400, dast.BlockRequest},
		{"two CLs", req(post, "Content-Length: 5\r\nContent-Length: 5\r\n") + "hello", 400, dast.BlockRequest},
		{"CL list", req(post, "Content-Length: 5, 5\r\n") + "hello", 400, dast.BlockRequest},
		{"signed CL", req(post, "Content-Length: +5\r\n") + "hello", 400, dast.BlockRequest},
		{"odd TE", req(post, "Transfer-Encoding: xchunked\r\n") + "0\r\n\r\n", 400, dast.BlockRequest},
		{"TE list", req(post, "Transfer-Encoding: gzip, chunked\r\n") + "0\r\n\r\n", 400, dast.BlockRequest},
		{"trailer", req(post, "Transfer-Encoding: chunked\r\n") + "0\r\nX-A: b\r\n\r\n", 400, dast.BlockRequest},
		{"bad chunk", req(post, "Transfer-Encoding: chunked\r\n") + "zz\r\n\r\n", 400, dast.BlockRequest},
		{"obs-fold", req(plain, "X-A: b\r\n Transfer-Encoding: chunked\r\n"), 400, dast.BlockRequest},
		{"space before the colon", req(post, "Content-Length : 5\r\n") + "hello", 400, dast.BlockRequest},
		{"bare LF", plain + " HTTP/1.1\nHost: " + host + "\n\n", 400, dast.BlockRequest},
		{"NUL", req(plain, "X-A: \x00\r\n"), 400, dast.BlockRequest},
		{"no Host", plain + " HTTP/1.1\r\n" + auth + "\r\n", 400, dast.BlockRequest},
		{"two Hosts", req(plain, "Host: "+host+"\r\n"), 400, dast.BlockRequest},
		{"user info", req("GET http://"+host+"@other.example/", ""), 400, dast.BlockRequest},
		{"backslash in the authority", req("GET http://other.example\\@"+host+"/", ""), 400, dast.BlockRequest},
		{"fragment", req(plain+"#/admin", ""), 400, dast.BlockRequest},
		{"origin-form", req("GET /", ""), 400, dast.BlockRequest},
		{"raw bytes in the path", req(plain+"\xff", ""), 400, dast.BlockRequest},
		{"WebSocket", req(plain, "Connection: Upgrade\r\nUpgrade: websocket\r\n"), 400, dast.BlockRequest},
		{"HTTP/2", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 400, dast.BlockRequest},
		{"HTTP/1.2", plain + " HTTP/1.2\r\n\r\n", 400, dast.BlockRequest},
		{"giant header", req(plain, "X-A: "+strings.Repeat("a", maxHead)+"\r\n"), 400, dast.BlockRequest},
		{"many headers", req(plain, strings.Repeat("X-A: b\r\n", maxHeaders+1)), 400, dast.BlockRequest},
		{"giant body", req(post, "Content-Length: "+itoa(maxReqBody+1)+"\r\n"), 400, dast.BlockRequest},
	} {
		want[c.why]++
		t.Run(c.name, func(t *testing.T) {
			if got := r.raw(c.msg); got.status != c.status || got.why() != c.why {
				t.Errorf("%d %q, want %d %q", got.status, got.why(), c.status, c.why)
			}
		})
	}
	if s := target.requests(); len(s) != 0 {
		t.Errorf("reached the target: %s %s %v", s[0].Method, s[0].RequestURI, s[0].Header)
	}
	rep := r.report()
	if len(rep.Endpoints) != 0 || rep.Requests != 0 || !maps.Equal(rep.Blocked, want) {
		t.Errorf("%+v, want %v", rep, want)
	}
}

// Requests libraries send that look odd but are fine.
func TestAccepted(t *testing.T) {
	target := newRecorder(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.Copy(w, r.Body) })
	r := startRig(t, testPolicy(t, target.URL), hooks{}).ready()
	host, auth := target.host(), proxyAuth("zap")
	typed := func(ct, body string) string {
		return "POST http://" + host + "/?payment_method=DELETE HTTP/1.1\r\nHost: " + host + "\r\n" + auth + "Content-Type: " + ct + "\r\nContent-Length: " + itoa(len(body)) + "\r\n\r\n" + body
	}
	for name, msg := range map[string]string{
		"offers h2c":              "GET http://" + host + " HTTP/1.1\r\nHost: " + host + "\r\n" + auth + "Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n\r\n",
		"HTTP/1.0":                "GET http://" + host + "/?x HTTP/1.0\r\n" + auth + "\r\n",
		"chunked":                 "POST http://" + host + "/ HTTP/1.1\r\nHost: " + host + "\r\n" + auth + "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",
		"other methods":           typed("application/json", `{"payment_method":"DELETE","x":{"_method":"DELETE"}}`),
		"broken JSON":             typed("application/json", `{"payment_method":"DELETE",}`),
		"_method that is allowed": typed("application/json", `{"_method":"post"}`),
		"a browser's upload": typed("multipart/form-data; boundary=----WebKitFormBoundaryX1",
			"------WebKitFormBoundaryX1\r\nContent-Disposition: form-data; name=\"f\"; filename=\"\xc3\xa9.txt\"\r\nContent-Type: text/plain\r\n\r\n--b _method=DELETE\r\n--x\r\n------WebKitFormBoundaryX1--\r\n"),
		"curl's upload": typed("multipart/form-data; boundary=b",
			"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a \\\"method\\\".txt\"\r\nContent-Type: application/octet-stream\r\n\r\n1\r\n--b\r\nContent-Disposition: form-data; filename=\"\"; name=payment_method\r\nContent-Transfer-Encoding: binary\r\nContent-Length: 0\r\n\r\n\r\n--b--"),
		"an upload with bare newlines": typed("multipart/form-data; boundary=b", "--b\nContent-Disposition: form-data; name=\"_method\"\n\nPOST\n--b\nContent-Disposition: form-data; name=\"b\"; filename*=UTF-8''%C3%A9\n\n1\n\n2\n--b--\n"),
		"an empty upload":              typed("multipart/form-data; boundary=b", "--b--\r\n"),
		"a form in UTF-8":              typed("application/x-www-form-urlencoded; charset=UTF-8", "a=%C3%A9"),
		"a form in ISO-8859-1":         typed("application/x-www-form-urlencoded;charset=\"iso-8859-1\"", "a=%E9"),
		"an empty _method":             typed("application/x-www-form-urlencoded", "a=1&_method="),
		"leading newline":              "\r\nGET http://" + host + "/ HTTP/1.1\r\nHost: " + strings.ToUpper(host) + "\r\n" + auth + "\r\n",
	} {
		if got := r.raw(msg); got.status != 200 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	for _, q := range target.requests() {
		if q.Header.Get("Upgrade") != "" || q.Header.Get("Http2-Settings") != "" || len(q.TransferEncoding) > 0 || q.ProtoMinor != 1 {
			t.Errorf("%v %v", q.Header, q.TransferEncoding)
		}
	}
	// 100-continue, and two requests on one connection.
	c, err := net.Dial("tcp", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	for range 2 {
		fmt.Fprintf(c, "POST http://%s/ HTTP/1.1\r\nHost: %s\r\n%sExpect: 100-continue\r\nContent-Length: 2\r\n\r\n", host, host, auth)
		if l, _ := br.ReadString('\n'); l != "HTTP/1.1 100 Continue\r\n" {
			t.Fatal(l)
		}
		_, _ = br.ReadString('\n')
		_, _ = io.WriteString(c, "hi")
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		if b, _ := io.ReadAll(resp.Body); string(b) != "hi" {
			t.Errorf("%q", b)
		}
	}
}

func TestTunnel(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, r.RequestURI)
	}))
	defer target.Close()
	base := "https://shop.example:" + port(t, target.URL)
	dns := fakeDNS(func(string) []netip.Addr { return []netip.Addr{netip.MustParseAddr("127.0.0.1")} })

	// httptest's certificate isn't for shop.example.
	r := startRig(t, testPolicy(t, base), hooks{resolver: dns, roots: target.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs})
	if e := r.event(dast.EventHalted); e.Reason != dast.ErrTargetTLS {
		t.Errorf("%+v", e)
	}
	if rep := r.event(dast.EventReport).Report; rep.TLS == nil || rep.TLS.VerifyError != "name_mismatch" || hits.Load() != 0 {
		t.Errorf("%+v", rep)
	}

	p := testPolicy(t, base)
	p.InsecureTLS = true
	r = startRig(t, p, hooks{resolver: dns, roots: target.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}).ready()
	if got := get(t, r.client("zap"), base+"/a?b"); got.status != 200 || got.body != "/a?b" {
		t.Errorf("%+v", got)
	}
	if got := get(t, r.client("zap"), base+"/admin"); got.why() != dast.BlockScope {
		t.Errorf("%+v", got)
	}

	host := strings.TrimPrefix(base, "https://")
	tunnel := func() net.Conn {
		c, err := net.Dial("tcp", r.addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", host, host, proxyAuth("zap"))
		if resp, err := http.ReadResponse(bufio.NewReaderSize(io.LimitReader(c, int64(len("HTTP/1.1 200 Connection established\r\n\r\n"))), 16), &http.Request{Method: "CONNECT"}); err != nil || resp.StatusCode != 200 {
			t.Fatal(resp, err)
		}
		return c
	}
	c := tunnel()
	if err := tls.Client(c, &tls.Config{ServerName: "other.example", RootCAs: r.ca}).Handshake(); err == nil {
		t.Error("another SNI was accepted")
	}
	c.Close()
	c = tunnel()
	if err := tls.Client(c, &tls.Config{ServerName: "shop.example", RootCAs: r.ca, NextProtos: []string{"h2"}}).Handshake(); err == nil {
		t.Error("HTTP/2 was accepted")
	}
	c.Close()
	c = tunnel()
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", host) // plain text in a tunnel
	if b, _ := io.ReadAll(c); len(b) != 0 {
		t.Errorf("%q", b)
	}
	c.Close()
	for _, msg := range []string{
		"GET / HTTP/1.1\r\nHost: other.example\r\n\r\n",
		"GET https://" + host + "/ HTTP/1.1\r\nHost: " + host + "\r\n\r\n",
		"CONNECT " + host + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n",
	} {
		c := tunnel()
		s := tls.Client(c, &tls.Config{ServerName: "shop.example", RootCAs: r.ca})
		_, _ = io.WriteString(s, msg)
		if resp, err := http.ReadResponse(bufio.NewReader(s), nil); err != nil || resp.StatusCode < 400 || resp.Header.Get(dast.ProxyErrorHeader) == "" {
			t.Errorf("%q: %v %v", msg, resp, err)
		}
		c.Close()
	}
	if hits.Load() != 1 {
		t.Errorf("%d requests reached the target", hits.Load())
	}
	rep := r.report()
	if rep.TLS == nil || rep.TLS.VerifyError != "name_mismatch" || !strings.HasPrefix(rep.TLS.Version, "TLS 1.") || rep.TLS.KeyBits < 256 || rep.TLS.Subject == "" ||
		rep.Blocked[dast.BlockOrigin] != 2 || rep.Blocked[dast.BlockRequest] != 4 || rep.Blocked[dast.BlockScope] != 1 {
		t.Errorf("%+v %+v", rep, rep.TLS)
	}
}

// resetting closes the connections of a listener that drop picks, by their
// number, without a word of TLS.
type resetting struct {
	net.Listener
	n    atomic.Int32
	drop func(n int32) bool
}

func (l *resetting) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil && l.drop(l.n.Add(1)) {
		_ = c.(*net.TCPConn).SetLinger(0)
		_ = c.Close()
		return l.Accept()
	}
	return c, err
}

// versions drops, or answers with what is given, hellos whose version isn't
// at least TLS 1.2, like a server that has the old ones turned off.
type versions struct {
	net.Listener
	answer string
	flaky  bool // drops the others sometimes too
	n      atomic.Int32
}

func (l *versions) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return c, err
	}
	hello := make([]byte, 11) // record header, type, length, version
	if _, err := io.ReadFull(c, hello); err == nil && hello[10] >= 3 && (!l.flaky || l.n.Add(1)%3 != 2) {
		return buffered{c, bufio.NewReader(io.MultiReader(bytes.NewReader(hello), c))}, nil
	}
	_, _ = io.WriteString(c, l.answer)
	_ = c.(*net.TCPConn).SetLinger(0)
	if l.answer != "" {
		_ = c.(*net.TCPConn).CloseWrite()
		_, _ = io.Copy(io.Discard, c)
	}
	_ = c.Close()
	return l.Accept()
}

// Not every server that refuses an old version says so in TLS's words.
func TestOldTLSIsRefusedSilently(t *testing.T) {
	for name, c := range map[string]struct {
		answer  string
		flaky   bool
		checked bool
	}{
		"reset":             {"", false, true},
		"internal error":    {"\x15\x03\x01\x00\x02\x02\x50", false, true},
		"not TLS":           {"HTTP/1.1 400 Bad Request\r\n\r\n", false, true},
		"drops others also": {"", true, false},
	} {
		target := httptest.NewUnstartedServer(http.NotFoundHandler())
		ln := &versions{Listener: target.Listener, answer: c.answer, flaky: c.flaky}
		target.Listener = ln
		target.StartTLS()
		u := &upstream{origin: origin(t, target.URL), slots: make(chan struct{}, 1), allowed: func(netip.Addr) bool { return true }, info: &dast.TLSInfo{}}
		u.oldVersions(t.Context(), time.Millisecond)
		if i := u.tlsInfo(); len(i.OldVersions) != 0 || i.OldChecked != c.checked {
			t.Errorf("%s: %+v", name, i)
		}
		target.Close()
	}
}

func TestOldTLSIsReported(t *testing.T) {
	for name, c := range map[string]struct {
		min     uint16
		drop    func(n int32) bool
		old     string
		checked bool
		conns   int32 // the first, up to six probes, and a handshake after each that was reset
	}{
		"old":              {tls.VersionTLS10, func(int32) bool { return false }, "[TLS 1.0 TLS 1.1]", true, 3},
		"new":              {tls.VersionTLS12, func(int32) bool { return false }, "[]", true, 3},
		"only 1.1":         {tls.VersionTLS11, func(int32) bool { return false }, "[TLS 1.1]", true, 3},
		"old, reset once":  {tls.VersionTLS10, func(n int32) bool { return n == 2 }, "[TLS 1.0 TLS 1.1]", true, 5},
		"old, reset":       {tls.VersionTLS10, func(n int32) bool { return n > 1 }, "[]", false, 13},
		"old, 1.0 dropped": {tls.VersionTLS10, func(n int32) bool { return n > 1 && n < 8 }, "[TLS 1.1]", false, 8},
	} {
		target := httptest.NewUnstartedServer(http.NotFoundHandler())
		ln := &resetting{Listener: target.Listener, drop: c.drop}
		target.Listener = ln
		target.TLS = &tls.Config{MinVersion: c.min}
		target.StartTLS()
		var p *proxy
		r := startRig(t, testPolicy(t, target.URL), hooks{roots: target.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs, tune: func(q *proxy) { p = q }}).ready()
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end) && !p.up.tlsInfo().OldChecked && ln.n.Load() < c.conns; {
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond)
		if rep := r.report(); rep.TLS == nil || rep.TLS.VerifyError != "" || fmt.Sprint(rep.TLS.OldVersions) != c.old || rep.TLS.OldChecked != c.checked {
			t.Errorf("%s: %+v", name, rep.TLS)
		}
		target.Close()
	}
}

// The addresses here are judged by the real policy.
func TestAddresses(t *testing.T) {
	target := newRecorder(t, nil)
	pt := port(t, target.URL)
	lookups := atomic.Int32{}
	policy := dast.AddressPolicy{AllowPrivate: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}}
	for name, ips := range map[string][]string{
		"loopback": {"127.0.0.1"}, "mapped": {"::ffff:127.0.0.1"}, "v6 loopback": {"::1"}, "metadata": {"169.254.169.254"}, "mapped metadata": {"::ffff:169.254.169.254"},
		"unspecified": {"0.0.0.0", "::"}, "nat64": {"64:ff9b::7f00:1"}, "6to4": {"2002:7f00:1::1"},
	} {
		dns := fakeDNS(func(string) []netip.Addr {
			lookups.Add(1)
			var out []netip.Addr
			for _, s := range ips {
				out = append(out, netip.MustParseAddr(s))
			}
			return out
		})
		r := startRig(t, testPolicy(t, "http://shop.example:"+pt), hooks{resolver: dns, allow: policy.Allows})
		if e := r.event(dast.EventHalted); e.Reason != dast.ErrTargetBlocked {
			t.Errorf("%s: %+v", name, e)
		}
	}
	if lookups.Load() == 0 {
		t.Error("the resolver wasn't asked")
	}
	r := startRig(t, testPolicy(t, target.URL), hooks{allow: policy.Allows})
	if e := r.event(dast.EventHalted); e.Reason != dast.ErrTargetBlocked {
		t.Errorf("an address as the origin: %+v", e)
	}
	r = startRig(t, testPolicy(t, "http://gone.example"), hooks{resolver: fakeDNS(func(string) []netip.Addr { return nil })})
	if e := r.event(dast.EventHalted); e.Reason != dast.ErrUnreachable {
		t.Errorf("%+v", e)
	}
	if n := len(target.requests()); n != 0 {
		t.Errorf("%d requests", n)
	}
}

// The name answers with the target first and with something internal later.
func TestRebinding(t *testing.T) {
	target := newRecorder(t, func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Connection", "close") })
	inside := newRecorder(t, nil)
	var moved atomic.Bool
	dns := fakeDNS(func(string) []netip.Addr {
		if moved.Load() {
			return []netip.Addr{netip.MustParseAddr("127.0.0.2")}
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	})
	ln, err := net.Listen("tcp", "127.0.0.2:"+port(t, target.URL))
	if err != nil {
		t.Skip(err)
	}
	go func() { _ = http.Serve(ln, inside.Config.Handler) }()
	defer ln.Close()
	base := "http://shop.example:" + port(t, target.URL)
	r := startRig(t, testPolicy(t, base), hooks{resolver: dns, allow: func(ip netip.Addr) bool { return ip.Unmap() == netip.MustParseAddr("127.0.0.1") }}).ready()
	if got := get(t, r.client("zap"), base+"/"); got.status != 200 {
		t.Fatalf("%+v", got)
	}
	moved.Store(true)
	if got := get(t, r.client("zap"), base+"/"); got.why() != dast.BlockAddress {
		t.Errorf("%+v", got)
	}
	if len(inside.requests()) != 0 {
		t.Error("the internal host was reached")
	}
	if rep := r.report(); rep.Blocked[dast.BlockAddress] != 1 {
		t.Errorf("%+v", rep)
	}
}

// The socket's own check holds even if the first one were wrong.
func TestDialChecksTheSocket(t *testing.T) {
	target := newRecorder(t, nil)
	calls := 0
	u := &upstream{origin: origin(t, target.URL), slots: make(chan struct{}, 1), allowed: func(netip.Addr) bool { calls++; return calls == 1 }}
	if _, err := u.dial(t.Context()); err != errAddress || calls != 2 {
		t.Error(err, calls)
	}
}

func TestNoOwnAddress(t *testing.T) {
	for ip := range ownAddresses() {
		p, err := newProxy(ptr(testPolicy(t, "http://shop.example")), nil, nil, hooks{})
		if err != nil {
			t.Fatal(err)
		}
		if p.up.allowed(ip) {
			t.Errorf("%v allowed", ip)
		}
	}
}

func ptr[T any](v T) *T { return &v }

func compress(t testing.TB, kind string, b []byte) []byte {
	var out bytes.Buffer
	var w io.WriteCloser
	switch kind {
	case "gzip":
		w = gzip.NewWriter(&out)
	case "zlib":
		w = zlib.NewWriter(&out)
	case "flate":
		w, _ = flate.NewWriter(&out, 9)
	}
	if _, err := w.Write(b); err != nil || w.Close() != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestHostileAnswers(t *testing.T) {
	bomb := compress(t, "gzip", make([]byte, 64<<20))
	target := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		raw := func(s string) {
			c, _, _ := w.(http.Hijacker).Hijack()
			_, _ = io.WriteString(c, s)
			_ = c.Close()
		}
		switch r.URL.Path {
		case "/bomb":
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(bomb)
		case "/nested":
			w.Header().Set("Content-Encoding", "gzip, gzip")
			_, _ = w.Write(compress(t, "gzip", bomb))
		case "/endless":
			for {
				if _, err := w.Write(make([]byte, 1<<20)); err != nil {
					return
				}
			}
		case "/head":
			raw("HTTP/1.1 200 OK\r\nX-A: " + strings.Repeat("a", 10<<20) + "\r\n\r\n")
		case "/junk":
			raw("SSH-2.0-x\r\n")
		case "/switch":
			raw("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")
		case "/hundreds":
			raw(strings.Repeat("HTTP/1.1 100 Continue\r\n\r\n", 1000))
		case "/split":
			raw("HTTP/1.1 200 OK\r\nX-A: a\rInjected: b\r\nBad Name: x\r\nContent-Length: 2\r\n\r\nokHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nother")
		case "/brotli":
			w.Header().Set("Content-Encoding", "br")
			_, _ = io.WriteString(w, "whatever")
		default:
			_, _ = io.WriteString(w, "fine")
		}
	})
	r := startRig(t, testPolicy(t, target.URL), hooks{}).ready()
	c := r.client("zap")
	for _, p := range []string{"/bomb", "/nested", "/endless"} {
		if got := get(t, c, target.URL+p); got.status != 200 || len(got.body) == 0 || len(got.body) > maxAnswer {
			t.Errorf("%s: %d, %d bytes", p, got.status, len(got.body))
		}
	}
	for _, p := range []string{"/head", "/junk", "/switch", "/hundreds"} {
		if got := get(t, c, target.URL+p); got.status != 502 || got.why() != dast.ProxyErrorTarget {
			t.Errorf("%s: %d %s", p, got.status, got.why())
		}
	}
	if got := get(t, c, target.URL+"/split"); got.header.Get("Injected") != "" || strings.Contains(got.body, "other") {
		t.Errorf("%+v", got)
	}
	if got := get(t, c, target.URL+"/brotli"); got.status != 200 || got.body != "" || got.header.Get("Content-Encoding") != "" {
		t.Errorf("an encoding that can't be searched must not pass: %+v", got)
	}
	if got := get(t, c, target.URL+"/"); got.body != "fine" {
		t.Errorf("%+v", got)
	}
}

// An endpoint whose answers never came whole wasn't looked at.
func TestHalfAnAnswerIsNotNormal(t *testing.T) {
	page := bytes.Repeat([]byte("0123456789abcdef"), 4<<10)
	var asked atomic.Int32
	target := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/br":
			w.Header().Set("Content-Encoding", "br")
			_, _ = w.Write(page)
		case "/gz":
			w.Header().Set("Content-Encoding", "gzip")
			b := compress(t, "gzip", page)
			_, _ = w.Write(b[:len(b)/2])
		case "/later":
			if asked.Add(1) > 1 {
				_, _ = w.Write(page)
				return
			}
			fallthrough
		case "/reset":
			w.Header().Set("Content-Length", itoa(len(page)))
			_, _ = w.Write(page[:6])
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		case "/long":
			for range maxAnswer/len(page) + 1 {
				_, _ = w.Write(page)
			}
		default:
			_, _ = w.Write(page)
		}
	})
	target.Config.ErrorLog = log.New(io.Discard, "", 0)
	r := startRig(t, testPolicy(t, target.URL), hooks{}).ready()
	c := r.client("zap")
	for _, p := range []string{"/br", "/gz", "/reset", "/long", "/later", "/later", "/later-not", "/whole"} {
		if got := get(t, c, target.URL+p+"?x=1"); got.status != 200 {
			t.Errorf("%s: %+v", p, got)
		}
	}
	if got := do(t, c, "HEAD", target.URL+"/head", ""); got.status != 200 {
		t.Errorf("%+v", got)
	}
	got := map[string]bool{}
	for _, e := range r.report().Endpoints {
		got[e.Path] = e.Normal
		if (len(e.Params) > 0) != (e.Normal && e.Method == "GET") {
			t.Errorf("%+v", e)
		}
	}
	if want := map[string]bool{"/br": false, "/gz": false, "/reset": false, "/long": false, "/later": true, "/later-not": true, "/whole": true, "/head": true}; !maps.Equal(got, want) {
		t.Errorf("%v", got)
	}
}

func TestClientLimits(t *testing.T) {
	target := newRecorder(t, nil)
	r := startRig(t, testPolicy(t, target.URL), hooks{}).ready()
	var conns []net.Conn
	for range maxConnsPeer + 20 {
		c, err := net.Dial("tcp", r.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		conns = append(conns, c)
	}
	_ = conns[len(conns)-1].SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conns[len(conns)-1].Read(make([]byte, 1)); err != io.EOF && !strings.Contains(fmt.Sprint(err), "reset") {
		t.Errorf("a connection over the limit stays open: %v", err)
	}
}

func TestBudgets(t *testing.T) {
	var active, most atomic.Int32
	var mu sync.Mutex
	var at []time.Time
	target := newRecorder(t, func(http.ResponseWriter, *http.Request) {
		mu.Lock()
		at = append(at, time.Now())
		mu.Unlock()
		n := active.Add(1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		time.Sleep(150 * time.Millisecond)
		active.Add(-1)
	})
	p := testPolicy(t, target.URL)
	p.MaxRPS, p.MaxConnections, p.MaxRequests = 10, 3, 25
	r := startRig(t, p, hooks{}).ready()
	c := r.client("scenario") // may burst
	var wg sync.WaitGroup
	var halted atomic.Int32
	for range 40 {
		wg.Go(func() {
			if got := get(t, c, target.URL+"/"); got.why() == dast.ProxyErrorHalted {
				halted.Add(1)
			}
		})
	}
	wg.Wait()
	if e := r.event(dast.EventHalted); e.Reason != dast.CutRequests {
		t.Errorf("%+v", e)
	}
	rep := r.event(dast.EventReport).Report
	// The request over the budget cuts those on their way, two at most: they
	// were counted, but on a busy machine they may not have arrived.
	if n := len(target.requests()); rep.Requests != 25 || n > 25 || n < 23 || rep.Halted != dast.CutRequests || rep.Blocked[dast.BlockBudget] == 0 || halted.Load() < 15 {
		t.Errorf("%+v, %d arrived, %d refused", rep, len(target.requests()), halted.Load())
	}
	if most.Load() > 3 {
		t.Errorf("%d at a time", most.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	for i := 10; i < len(at); i++ {
		if d := at[i].Sub(at[i-10]); d < 900*time.Millisecond {
			t.Errorf("11 requests within %v", d)
		}
	}
}

func TestDeadline(t *testing.T) {
	target := newRecorder(t, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	p := testPolicy(t, target.URL)
	p.Deadline = time.Now().Add(1500 * time.Millisecond)
	r := startRig(t, p, hooks{}).ready()
	if got := get(t, r.client("zap"), target.URL+"/"); got.why() != dast.ProxyErrorHalted {
		t.Errorf("%+v", got)
	}
	if e := r.event(dast.EventHalted); e.Reason != dast.CutTime {
		t.Errorf("%+v", e)
	}
}

// slow is a target whose connections show when they are cut.
func slow(t *testing.T) (*recorder, chan time.Time) {
	cut := make(chan time.Time, 10)
	return newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			cut <- time.Now()
		}
	}), cut
}

func TestKill(t *testing.T) {
	for name, kill := range map[string]func(*rig){
		"stdin closed": func(r *rig) { _ = r.in.Close() },
		"nonsense":     func(r *rig) { _, _ = io.WriteString(r.in, "{\n") },
		"no ping": func(r *rig) {
			r.mu.Lock()
			r.quiet = true
			r.mu.Unlock()
		},
	} {
		t.Run(name, func(t *testing.T) {
			target, cut := slow(t)
			var wait time.Duration
			h := hooks{}
			if name == "no ping" {
				wait = 2 * time.Second
				h.tune = func(p *proxy) { p.pingTimeout = wait - 500*time.Millisecond }
			}
			r := startRig(t, testPolicy(t, target.URL), h).ready()
			get(t, r.client("zap"), target.URL+"/") // leaves an idle connection
			go func() { _, _ = r.client("zap").Get(target.URL + "/slow") }()
			for len(target.requests()) < 2 {
				time.Sleep(5 * time.Millisecond)
			}
			start := time.Now()
			kill(r)
			select {
			case at := <-cut:
				if d := at.Sub(start); d > wait+time.Second {
					t.Errorf("the connection lasted %v", d)
				}
			case <-time.After(wait + 3*time.Second):
				t.Fatal("the connection stays open")
			}
			if code := <-r.exit; code != 1 || time.Since(start) > wait+time.Second {
				t.Errorf("exit %d after %v", code, time.Since(start))
			}
			if c, err := net.Dial("tcp", r.addr); err == nil {
				c.Close()
				t.Error("still listening")
			}
		})
	}
}

// A dead worker must stop the traffic during a stop as well.
func TestKillWhileStopping(t *testing.T) {
	target, cut := slow(t)
	r := startRig(t, testPolicy(t, target.URL), hooks{}).ready()
	go func() { _, _ = r.client("zap").Get(target.URL + "/slow") }()
	for len(target.requests()) < 1 {
		time.Sleep(5 * time.Millisecond)
	}
	r.send(dast.Command{Type: dast.CmdStop})
	start := time.Now()
	_ = r.in.Close()
	select {
	case <-cut:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection stays open")
	}
	if d := time.Since(start); d > time.Second {
		t.Error(d)
	}
}

// A worker that no longer reads must not keep the traffic alive either.
func TestKillWithBlockedStdout(t *testing.T) {
	target := newRecorder(t, nil)
	inR, inW := io.Pipe()
	_, outW := io.Pipe() // nobody reads
	exit := make(chan int)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() {
		exit <- run(inR, outW, io.Discard, hooks{allow: netip.Addr.IsLoopback, listen: func() (net.Listener, error) { return ln, nil }})
	}()
	b, _ := json.Marshal(dast.Command{Type: dast.CmdPolicy, Policy: ptr(testPolicy(t, target.URL))})
	_, _ = inW.Write(append(b, '\n'))
	time.Sleep(200 * time.Millisecond)
	_ = inW.Close()
	select {
	case <-exit:
	case <-time.After(time.Second):
		t.Error("still running")
	}
}

func TestStopDrains(t *testing.T) {
	var began atomic.Bool
	target := newRecorder(t, func(w http.ResponseWriter, _ *http.Request) {
		began.Store(true)
		time.Sleep(300 * time.Millisecond)
		_, _ = io.WriteString(w, "done")
	})
	r := startRig(t, testPolicy(t, target.URL), hooks{}).ready()
	got := make(chan reply)
	go func() { got <- get(t, r.client("zap"), target.URL+"/") }()
	for !began.Load() {
		time.Sleep(5 * time.Millisecond)
	}
	rep := r.report()
	if g := <-got; g.body != "done" || len(rep.Endpoints) != 1 || !rep.Endpoints[0].Normal {
		t.Errorf("%+v %+v", g, rep)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if last := r.events[len(r.events)-1]; last.Type != dast.EventReport {
		t.Errorf("%+v came last", last)
	}
}

func TestSlowsDown(t *testing.T) {
	l := newLimiter(8)
	l.slower("")
	l.slower("") // at the same time: one step
	if l.factor != 0.5 {
		t.Error(l.factor)
	}
	for range 20 {
		l.slowed = time.Time{}
		l.slower("999999999")
	}
	if l.factor*l.rate != slowestRate || time.Until(l.pause) > maxPause {
		t.Error(l.factor, time.Until(l.pause))
	}
	for range 400 {
		l.fine()
	}
	if l.factor != 1 {
		t.Error(l.factor)
	}
	target := newRecorder(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	r := startRig(t, testPolicy(t, target.URL), hooks{}).ready()
	start := time.Now()
	c := r.client("zap")
	get(t, c, target.URL+"/")
	get(t, c, target.URL+"/")
	if d := time.Since(start); d < 900*time.Millisecond || d > 5*time.Second {
		t.Errorf("Retry-After took %v", d)
	}
}

// A page that always fails, and an attack that makes one fail, don't end a scan.
// A target that fell over does.
func TestTargetErrors(t *testing.T) {
	var down atomic.Bool
	target := newRecorder(t, func(w http.ResponseWriter, r *http.Request) {
		if down.Load() || r.URL.Path == "/broken" || strings.Contains(r.URL.RawQuery, "'") {
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
	r := startRig(t, testPolicy(t, target.URL), hooks{}).ready()
	c := r.client("zap")
	get(t, c, target.URL+"/item?id=1")
	for range 40 {
		get(t, c, target.URL+"/broken")
		get(t, c, target.URL+"/item?id='")
	}
	if got := get(t, c, target.URL+"/item?id=1"); got.status != 200 {
		t.Fatalf("%+v", got)
	}
	down.Store(true)
	for range 100 {
		if get(t, c, target.URL+"/item?id=1").why() == dast.ProxyErrorHalted {
			break
		}
	}
	if e := r.event(dast.EventHalted); e.Reason != dast.CutTargetErrors {
		t.Errorf("%+v", e)
	}
}

func TestTargetGone(t *testing.T) {
	target := newRecorder(t, nil)
	r := startRig(t, testPolicy(t, target.URL), hooks{}).ready()
	c := r.client("zap")
	get(t, c, target.URL+"/")
	target.Close()
	for range firstProbe + 5 {
		get(t, c, target.URL+"/new"+itoa(time.Now().Nanosecond()))
	}
	if e := r.event(dast.EventHalted); e.Reason != dast.CutTargetErrors {
		t.Errorf("%+v", e)
	}
}

// A server closing kept connections must cost no request.
func TestStaleConnections(t *testing.T) {
	target := newRecorder(t, nil)
	r := startRig(t, testPolicy(t, target.URL), hooks{}).ready()
	c := r.client("zap")
	for i := range 20 {
		if got := do(t, c, []string{"GET", "POST"}[i%2], target.URL+"/", ""); got.status != 200 {
			t.Fatalf("%d: %+v", i, got)
		}
		target.CloseClientConnections()
	}
	if rep := r.report(); rep.Requests != 20 {
		t.Errorf("%d requests", rep.Requests)
	}
}

func TestCoverageCap(t *testing.T) {
	c := newCoverage()
	for i := range dast.MaxEndpoints + 10 {
		for range 2 {
			c.add(endpointKey{"zap", "GET", "/p" + itoa(i)}, 200, true, nil)
		}
	}
	if es, dropped := c.report(); len(es) != dast.MaxEndpoints || dropped != 10 {
		t.Error(len(es), dropped)
	}
	c = newCoverage()
	for i := range dast.MaxEndpoints {
		c.add(endpointKey{"zap", "GET", "/" + strings.Repeat(`"`, 1000) + itoa(i)}, 200, true, nil)
	}
	es, dropped := c.report()
	if b, _ := json.Marshal(es); dropped == 0 || len(b) > dast.MaxMessage/2+1<<20 {
		t.Error(dropped, len(b))
	}
}

func headerActor(name, value string) dast.EgressActor {
	return dast.EgressActor{Name: "alice", Kind: dast.CredHeader, Config: dast.CredentialConfig{HeaderName: name}, Secret: dast.CredentialSecret{Value: value}}
}

// Nothing in a policy opens what the hooks open, and nothing unknown is ignored.
func TestPolicyRefused(t *testing.T) {
	good := testPolicy(t, "http://127.0.0.1:1")
	line := func(change func(m map[string]any)) string {
		b, _ := json.Marshal(good)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		change(m)
		b, _ = json.Marshal(map[string]any{"type": "policy", "policy": m})
		return string(b) + "\n"
	}
	for name, in := range map[string]string{
		"empty":         "",
		"ping first":    `{"type":"ping"}` + "\n",
		"no policy":     `{"type":"policy"}` + "\n",
		"hook":          line(func(m map[string]any) { m["allow"] = "all" }),
		"listen":        line(func(m map[string]any) { m["listen"] = ":1" }),
		"origin":        line(func(m map[string]any) { m["origin"].(map[string]any)["host"] = "2130706433" }),
		"method":        line(func(m map[string]any) { m["scope"].(map[string]any)["methods"] = []string{"CONNECT"} }),
		"no scope":      line(func(m map[string]any) { m["scope"].(map[string]any)["include"] = nil }),
		"no limits":     line(func(m map[string]any) { m["max_rps"] = 0 }),
		"past deadline": line(func(m map[string]any) { m["deadline"] = "2020-01-01T00:00:00Z" }),
		"weak token":    line(func(m map[string]any) { m["clients"].([]any)[0].(map[string]any)["token"] = "x" }),
		"unknown actor": line(func(m map[string]any) { m["clients"].([]any)[0].(map[string]any)["actor"] = "x" }),
		"excluded login": line(func(m map[string]any) {
			act := loginActor("alice", "alice", secret())
			act.Config.Login.Path = "/Admin/purge"
			m["actors"] = []any{act}
		}),
		"excluded form": line(func(m map[string]any) {
			act := loginActor("alice", "alice", secret())
			act.Config.Login.CSRFPath, act.Config.Login.CSRFField = "/admin", "t"
			m["actors"] = []any{act}
		}),
		"excluded token path": line(func(m map[string]any) {
			m["actors"] = []any{dast.EgressActor{Name: "a", Kind: dast.CredOAuth2, Config: dast.CredentialConfig{TokenPath: "/admin/token"}, Secret: dast.CredentialSecret{ClientID: "x"}}}
		}),
		"override as a header": line(func(m map[string]any) { m["actors"] = []any{headerActor("X_HTTP_Method-Override", "DELETE")} }),
		"header not ASCII":     line(func(m map[string]any) { m["actors"] = []any{headerActor("X-Ap\u0130-Key", secret())} }),
		"path as a header":     line(func(m map[string]any) { m["actors"] = []any{headerActor("X-Original-URL", "/admin/purge")} }),
		"type as a header": line(func(m map[string]any) {
			m["actors"] = []any{headerActor("Content-Type", "application/x-www-form-urlencoded; charset=IBM037")}
		}),
		"charset as a header": line(func(m map[string]any) { m["actors"] = []any{headerActor("X-Up-Devcap-Post-Charset", "IBM037")} }),
		"override as a login field": line(func(m map[string]any) {
			act := loginActor("alice", "alice", secret())
			act.Config.Login.Fields[".method"] = "DELETE"
			m["actors"] = []any{act}
		}),
		"override as the CSRF field": line(func(m map[string]any) {
			act := loginActor("alice", "alice", secret())
			act.Config.Login.CSRFPath, act.Config.Login.CSRFField = "/form", "_method"
			m["actors"] = []any{act}
		}),
		"scan id": line(func(m map[string]any) { m["scan_id"] = "x\r\nY: z" }),
	} {
		var out, errs bytes.Buffer
		if code := Main(strings.NewReader(in), &out, &errs); code != 1 || !strings.Contains(out.String(), `"type":"error"`) || strings.Contains(out.String(), "DELETE") {
			t.Errorf("%s: %d %s", name, code, out.String())
		}
	}
	// A loopback target, with everything the policy can say in its favour.
	in := line(func(m map[string]any) {
		m["address"] = map[string]any{"allow_private": []string{"0.0.0.0/0", "::/0", "127.0.0.0/8"}, "deny": nil}
	})
	pr, pw := io.Pipe()
	go func() { _, _ = io.WriteString(pw, in); time.Sleep(time.Second); _ = pw.Close() }()
	var out syncBuffer
	Main(pr, &out, io.Discard)
	if !strings.Contains(out.String(), dast.ErrTargetBlocked) {
		t.Errorf("%s", out.String())
	}
}

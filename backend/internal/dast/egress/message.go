package egress

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net/http/httputil"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/http/httpguts"

	"github.com/aupv9/warden/backend/internal/dast"
)

const (
	maxHead    = 64 << 10 // request line and headers
	maxHeaders = 200
	maxReqBody = 4 << 20
)

var (
	errRequest = errors.New("malformed or ambiguous request")
	errTooBig  = errors.New("request too large")
)

type field struct{ name, value string }

// request is a client's request taken apart. Requests are never forwarded as
// bytes: head() writes a new one from these parts, after they were checked.
type request struct {
	method string
	// scheme and authority of an absolute-form target, lower case; "" in a tunnel.
	scheme, authority string
	path              string // escaped, as sent; starts with "/"
	query             string // with its "?", or ""
	host              string // the Host header, lower case; "" when absent (HTTP/1.0)
	fields            []field
	http10            bool
	close             bool
	expect            bool
	chunked           bool
	length            int64 // -1: no Content-Length
	auth              []string
	body              []byte
	names             []string // of its parameters, after readParams
	damaged           []string // parts whose header can't go out, if nothing else is wrong
}

func visible(s string) bool {
	for i := range len(s) {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

// readHead returns the bytes up to and including the empty line, or those before
// what is wrong.
func readHead(br *bufio.Reader) ([]byte, error) {
	var head []byte
	for {
		line, err := br.ReadSlice('\n')
		if len(head)+len(line) > maxHead {
			return head, errTooBig
		}
		head = append(head, line...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if len(line) < 2 || line[len(line)-2] != '\r' {
			return head, errRequest
		}
		if len(line) == 2 {
			if len(head) == 2 { // one empty line may precede a request (RFC 9112 2.2)
				head = head[:0]
				if b, err := br.Peek(1); err != nil || b[0] == '\r' {
					return nil, errRequest
				}
				continue
			}
			return head, nil
		}
	}
}

// parseHead reads a request strictly: whatever two parsers might take
// differently is an error, so that nothing the proxy checked can mean
// something else to the target or to a proxy in front of it. connect is set for
// a CONNECT request, whose authority is then in authority; tunnel for a
// request inside one.
func parseHead(head []byte, tunnel bool) (r *request, connect bool, err error) {
	text, ok := strings.CutSuffix(string(head), "\r\n\r\n")
	if !ok {
		return nil, false, errRequest
	}
	lines := strings.Split(text, "\r\n")
	if len(lines) > maxHeaders+1 {
		return nil, false, errTooBig
	}
	parts := strings.Split(lines[0], " ")
	if len(parts) != 3 || !httpguts.ValidHeaderFieldName(parts[0]) || !visible(parts[1]) || (parts[2] != "HTTP/1.1" && parts[2] != "HTTP/1.0") {
		return nil, false, errRequest
	}
	r = &request{method: parts[0], http10: parts[2] == "HTTP/1.0", length: -1}
	r.close = r.http10
	target := parts[1]
	switch {
	case r.method == "CONNECT":
		if tunnel {
			return nil, false, errRequest
		}
		connect = true
		r.authority = strings.ToLower(target)
	case tunnel:
		// Only origin-form: a second authority here could name another host.
	default:
		scheme, rest, found := strings.Cut(target, "://")
		r.scheme = strings.ToLower(scheme)
		if !found || (r.scheme != "http" && r.scheme != "https") {
			return nil, false, errRequest
		}
		i := strings.IndexAny(rest, "/?")
		if i < 0 {
			i = len(rest)
		}
		r.authority, target = strings.ToLower(rest[:i]), rest[i:]
		if target == "" || target[0] == '?' {
			target = "/" + target
		}
	}
	if !tunnel && (r.authority == "" || strings.ContainsAny(r.authority, "@\\/?#%,")) {
		return nil, false, errRequest
	}
	if !connect {
		if target[0] != '/' || strings.Contains(target, "#") {
			return nil, false, errRequest
		}
		r.path = target
		if i := strings.IndexByte(target, '?'); i >= 0 {
			r.path, r.query = target[:i], target[i:]
		}
	}
	return r, connect, r.parseFields(lines[1:])
}

func (r *request) parseFields(lines []string) error {
	hosts, tes, types := 0, 0, 0
	var conn []string
	for _, l := range lines {
		// A line starting with a space continues the last one (obs-fold); a
		// name with a space before ":" is read in two ways. Both have an
		// invalid name here.
		name, value, ok := strings.Cut(l, ":")
		value = strings.Trim(value, " \t")
		if !ok || !httpguts.ValidHeaderFieldName(name) || !httpguts.ValidHeaderFieldValue(value) {
			return errRequest
		}
		switch strings.ToLower(name) {
		case "host":
			hosts++
			r.host = strings.ToLower(value)
			if value == "" {
				return errRequest
			}
		case "content-length":
			n, err := strconv.ParseUint(value, 10, 62)
			if err != nil || r.length >= 0 || value != strconv.FormatUint(n, 10) {
				return errRequest // a list, a sign, a leading zero, a second one
			}
			r.length = int64(n)
		case "transfer-encoding":
			tes++
			if !strings.EqualFold(value, "chunked") {
				return errRequest
			}
			r.chunked = true
		case "connection", "proxy-connection":
			for _, t := range strings.Split(value, ",") {
				t = strings.ToLower(strings.Trim(t, " \t"))
				r.close = r.close || t == "close"
				conn = append(conn, t)
			}
		case "upgrade":
			// h2c and TLS are offers a server may ignore, which some HTTP
			// libraries always make: dropped. A WebSocket is a demand.
			for _, t := range strings.Split(value, ",") {
				t = strings.ToLower(strings.Trim(t, " \t"))
				if t != "h2c" && !strings.HasPrefix(t, "tls/") {
					return errRequest
				}
			}
		case "expect":
			if !strings.EqualFold(value, "100-continue") {
				return errRequest
			}
			r.expect = true
		case "proxy-authorization":
			r.auth = append(r.auth, value)
		default:
			if norm(name) == "content-type" { // readParams reads the body by it
				if !strings.EqualFold(name, "Content-Type") {
					return errRequest // a type for some servers only
				}
				types++
			}
			if !dropped(name) {
				r.fields = append(r.fields, field{name, value})
			}
		}
	}
	if hosts > 1 || hosts == 0 && !r.http10 || tes > 1 || types > 1 || r.chunked && (r.length >= 0 || r.http10) || len(r.auth) > 1 {
		return errRequest
	}
	r.fields = slices.DeleteFunc(r.fields, func(f field) bool { return slices.Contains(conn, strings.ToLower(f.name)) })
	return nil
}

// norm: CGI, WSGI and their kin can't tell "X-A" from "X_A", so a header is
// recognised in both spellings.
func norm(name string) string { return strings.ReplaceAll(strings.ToLower(name), "_", "-") }

// dropped headers never go on: they concern one connection, are the proxy's to
// write, or would cut an answer into pieces (Range) too small to find an
// echoed secret in.
func dropped(name string) bool {
	switch n := norm(name); n {
	case "host", "content-length", "transfer-encoding", "connection", "keep-alive", "te", "trailer", "upgrade", "expect",
		"http2-settings", "accept-encoding", "range", "if-range", "request-range":
		return true
	default:
		return strings.HasPrefix(n, "proxy-") || strings.HasPrefix(n, "x-warden-")
	}
}

// readBody reads the body the head announced. grow is asked before it takes
// much memory.
func (r *request) readBody(br *bufio.Reader, grow func() bool) (err error) {
	switch {
	case r.chunked:
		var more bool
		r.body, more, err = readCapped(httputil.NewChunkedReader(br), maxReqBody, grow)
		if err != nil {
			return errRequest
		}
		if more {
			return errTooBig
		}
		// Trailers are refused: they are headers after the check.
		if end, err := br.Peek(2); err != nil || string(end) != "\r\n" {
			return errRequest
		}
		_, _ = br.Discard(2)
	case r.length > maxReqBody:
		return errTooBig
	case r.length > 0:
		r.body, _, err = readCapped(io.LimitReader(br, r.length), maxReqBody, grow)
		if err == nil && int64(len(r.body)) != r.length {
			err = io.ErrUnexpectedEOF
		}
	}
	return err
}

const smallBody = 256 << 10

// readCapped reads up to limit bytes; more says that there were others. What
// was read before an error comes with it.
func readCapped(r io.Reader, limit int, grow func() bool) (_ []byte, more bool, err error) {
	var buf bytes.Buffer
	if _, err = io.CopyN(&buf, r, smallBody); err != nil {
		if err == io.EOF {
			err = nil
		}
		return buf.Bytes(), false, err
	}
	if !grow() {
		return buf.Bytes(), true, nil
	}
	n, err := io.CopyN(&buf, r, int64(limit-smallBody+1))
	if err == io.EOF {
		err = nil
	}
	b := buf.Bytes()
	if n > int64(limit-smallBody) {
		return b[:limit], true, err
	}
	return b, false, err
}

// refused says why a request may not go out (a Block* reason), or "". It
// checks method and path, and every other place a framework takes them from: a
// POST with X-HTTP-Method-Override: DELETE is a DELETE.
//
// lost: the method and path were fine, so a scanner may have meant to attack a
// parameter there, and that attack never arrived.
func (r *request) refused(s dast.Scope) (why string, lost loss) {
	if !s.Allows(r.method, r.path) {
		return dast.BlockScope, loss{}
	}
	params, err := r.readParams()
	if err != nil {
		// An attack on a file's name breaks the header of its own part.
		return dast.BlockRequest, loss{all: len(r.damaged) == 0, names: r.damaged}
	}
	for _, f := range r.fields {
		if dast.OverrideName(f.name) && !urlAllowed(s, f.value) && !methodAllowed(s, f.value) {
			return dast.BlockScope, loss{all: true}
		}
	}
	for _, v := range params {
		if !methodAllowed(s, v) {
			why = dast.BlockScope
			// In Rails and Laravel, forms have a _method, which scanners attack
			// like the rest. Who writes nonsense there tests only that.
			lost.all = lost.all || slices.Contains(httpMethods, strings.ToUpper(strings.TrimSpace(v)))
		}
	}
	return why, lost
}

var httpMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT"}

func methodAllowed(s dast.Scope, v string) bool {
	v = strings.ToUpper(strings.TrimSpace(v))
	return v == "" || slices.Contains(s.Methods, v)
}

// urlAllowed: v is a path in scope, or a URL with one.
func urlAllowed(s dast.Scope, v string) bool {
	v = strings.TrimSpace(v)
	if _, rest, ok := strings.Cut(v, "://"); ok {
		i := strings.IndexByte(rest, '/')
		if i < 0 {
			return false
		}
		v = rest[i:]
	}
	v, _, _ = strings.Cut(v, "?")
	return s.Path(v)
}

// head writes the request for the target. fields are the client's after the
// session was added; nothing here depends on what the client sent otherwise.
func (r *request) head(o dast.Origin, scanID string, fields []field) []byte {
	var b bytes.Buffer
	line := func(name, value string) { b.WriteString(name + ": " + value + "\r\n") }
	b.WriteString(r.method + " " + r.path + r.query + " HTTP/1.1\r\n")
	line("Host", o.Authority())
	line(dast.ScanHeader, scanID)
	line("Accept-Encoding", "gzip")
	for _, f := range fields {
		line(f.name, f.value)
	}
	if len(r.body) > 0 || r.length == 0 || r.method == "POST" || r.method == "PUT" || r.method == "PATCH" {
		line("Content-Length", strconv.Itoa(len(r.body)))
	}
	b.WriteString("\r\n")
	return b.Bytes()
}

// sameOrigin: authority is the origin's, with or without the default port.
func sameOrigin(authority string, o dast.Origin) bool {
	return authority == o.Authority() || authority == o.HostPort()
}

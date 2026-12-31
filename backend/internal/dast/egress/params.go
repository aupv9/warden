package egress

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"mime"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/aupv9/warden/backend/internal/dast"
)

// The parameters of a request matter twice: with _method, Rails, Laravel and
// Symfony let a form send another method than the one that was checked, and
// their names are the proof of what a scanner tested (dast.Endpoint.Params).
//
// For the first, the proxy must see a parameter wherever a framework might.
// Bodies that parsers read differently are refused.

// readParams collects r.names, writes a multipart body anew and returns the values of all parameters that
// may override the method.
func (r *request) readParams() (overrides []string, err error) {
	r.names, r.damaged = nil, nil
	override := func(name, value string) {
		if dast.OverrideName(name) {
			overrides = append(overrides, value)
		}
	}
	ct := ""
	for _, f := range r.fields {
		switch norm(f.name) {
		case "content-type":
			ct = f.value
			if n := strings.Count(strings.ToLower(ct), "charset"); n > 1 || n == 1 && !typeCharset.MatchString(ct) {
				return nil, errRequest
			}
		case "x-up-devcap-post-charset": // ASP.NET takes it from there too
			if !charset.MatchString(f.value) {
				return nil, errRequest
			}
		case "content-encoding":
			if f.value != "" && !strings.EqualFold(f.value, "identity") {
				return nil, errRequest // a body nobody checked
			}
		}
	}
	query := strings.TrimPrefix(r.query, "?")
	pairs(query, override)
	r.formNames(query)
	if len(r.body) == 0 {
		return overrides, nil
	}
	mt, params, err := mime.ParseMediaType(ct)
	if strings.Contains(strings.ToLower(ct), "multipart") {
		if err != nil {
			return nil, errRequest
		}
		err = r.multipart(ct, mt, params, override)
		return overrides, err
	}
	// Some frameworks don't insist on the type, so for the method the body is
	// read as a form and as JSON.
	body := string(r.body)
	pairs(body, override)
	switch isJSON := strings.HasSuffix(mt, "json"); {
	case json.Valid(r.body):
		w := jsonWalk{b: r.body, member: func(key, value string) {
			if json.Unmarshal([]byte(`"`+key+`"`), &key) == nil && dast.OverrideName(key) {
				_ = json.Unmarshal([]byte(value), &value) // what isn't a string stays as it is, and is no method
				overrides = append(overrides, value)
			}
		}}
		if isJSON {
			w.name = r.addName
		}
		w.value("", 0)
	case mt == "application/x-www-form-urlencoded":
		r.formNames(body)
	case isJSON || strings.HasPrefix(strings.TrimSpace(body), "{") || strings.Contains(strings.ToLower(ct), "json"):
		// Lenient parsers take comments, a trailing comma, UTF-16.
		if looseOverride(body) {
			return nil, errRequest
		}
	}
	return overrides, nil
}

// pairs splits at ";" too, as some servers do.
func pairs(s string, f func(name, value string)) {
	for s != "" {
		p := s
		if i := strings.IndexAny(s, "&;"); i >= 0 {
			p, s = s[:i], s[i+1:]
		} else {
			s = ""
		}
		name, value, _ := strings.Cut(p, "=")
		f(name, lenient(value))
	}
}

// lenient decodes the valid escapes and keeps the others, as PHP does; %uXXXX
// is what IIS reads.
func lenient(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '+':
			b = append(b, ' ')
			continue
		case s[i] == '%' && i+2 < len(s):
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b = append(b, byte(v))
				i += 2
				continue
			}
			if (s[i+1] == 'u' || s[i+1] == 'U') && i+5 < len(s) {
				if v, err := strconv.ParseUint(s[i+2:i+6], 16, 16); err == nil {
					b = utf8.AppendRune(b, rune(v))
					i += 5
					continue
				}
			}
		}
		b = append(b, s[i])
	}
	return string(b)
}

// charsets are those in which ASCII is ASCII. In others, such as IBM037 or
// UTF-16, a form's names don't look like themselves; some servers decode the
// body, and even the query, with the charset the request names.
const charsets = `(?:utf-?8|us-ascii|iso-8859-[0-9]{1,2}|windows-125[0-9])`

var (
	charset     = regexp.MustCompile(`(?i)^` + charsets + `$`)
	typeCharset = regexp.MustCompile(`(?i);\s*charset\s*=\s*"?` + charsets + `"?\s*(?:;|$)`)
)

var (
	escapedUnit = regexp.MustCompile(`\\u[0-9a-fA-F]{4}`)
	looseMethod = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])_method`)

	plainBoundary = regexp.MustCompile(`^[0-9A-Za-z'()+_./:=?-]{1,70}$`)
)

// looseOverride looks for the parameter in JSON that only lenient parsers take.
func looseOverride(body string) bool {
	return looseMethod.MatchString(strings.ReplaceAll(unescapeUnits(strings.ReplaceAll(body, "\x00", "")), `\`, ""))
}

func unescapeUnits(s string) string {
	return escapedUnit.ReplaceAllStringFunc(s, func(e string) string {
		v, _ := strconv.ParseUint(e[2:], 16, 16)
		return string(rune(v))
	})
}

// multipart reads a multipart body and writes it again. Parsers disagree about
// nearly everything around the parts: quotes and escapes in the boundary, bare
// newlines, what follows the closing one, where a part's header ends. So the
// target gets none of that as the client wrote it, but the parts found here,
// between boundaries nobody could know before, under headers in one form.
func (r *request) multipart(ct, mt string, params map[string]string, override func(name, value string)) error {
	boundary := params["boundary"]
	if !multipartType.MatchString(mt) || !plainBoundary.MatchString(boundary) || strings.Contains(ct, "*") {
		return errRequest
	}
	parts := strings.Split(string(r.body), "--"+boundary)
	last := len(parts) - 1
	if end, ok := strings.CutPrefix(parts[last], "--"); !ok || last == 0 || strings.Trim(end, " \r\n") != "" || strings.Trim(parts[0], "\r\n") != "" {
		return errRequest
	}
	nl := "\r\n"
	if strings.HasPrefix(parts[1], "\n") {
		nl = "\n" // written by hand
	}
	fresh := rand.Text()
	var out bytes.Buffer
	var damaged []string
	for _, p := range parts[1:last] {
		p, begins := strings.CutPrefix(p, nl)
		p, ends := strings.CutSuffix(p, nl)
		head, value, ok := strings.Cut(p, nl+nl)
		if !begins || !ends || !ok {
			return errRequest
		}
		h, name, ok := partHead(strings.Split(head, nl))
		switch {
		case ok:
		case name != "" && len(damaged) <= dast.MaxParams: // more are as good as all
			damaged = append(damaged, name)
			continue
		default:
			return errRequest
		}
		override(name, value)
		if mt == "multipart/form-data" {
			r.addName(name)
		}
		out.WriteString("--" + fresh + "\r\n" + h + "\r\n" + value + "\r\n")
	}
	if len(damaged) > 0 {
		r.damaged = damaged
		return errRequest
	}
	out.WriteString("--" + fresh + "--\r\n")
	r.body = out.Bytes()
	for i, f := range r.fields {
		if norm(f.name) == "content-type" {
			r.fields[i].value = mt + "; boundary=" + fresh
		}
	}
	return nil
}

var (
	multipartType = regexp.MustCompile(`^multipart/[a-z-]+$`)
	// disposition: ZAP writes its attacks on a file's name between the quotes
	// as they are, so what follows filename= after a plain name may be
	// anything. (partHead looks at it once more.)
	disposition = func() *regexp.Regexp {
		const value = `("[^"\\]*"|[^\s"\\;,=]+)`
		return regexp.MustCompile(`(?is)^[a-z-]+ *; *(?:(?:(filename\*?=)` + value + ` *; *)?name=` + value + `|name=` + value + ` *; *(filename\*?=.*))$`)
	}()
	// otherName is a second name=, with an override in it or encoded.
	otherName = regexp.MustCompile(`(?is)(?:^|[^a-z0-9])name\s*(?:\*|=.*(?:method|=\?))`)
	// A request within a part is another method for sure (OData's $batch).
	partInPart = regexp.MustCompile(`(?i)^(?:multipart/|application/http)`)
)

// maxPartLine: PHP reads a line of more than 5120 bytes in pieces, and a piece
// can be a header of its own.
const maxPartLine = 4096

// partHead returns a part's header as it goes out, and its name. Without a name,
// Rack takes the Content-ID or the file's name; its older versions find ";name="
// anywhere in the header, also in quotes and after another header's name; Tomcat
// decodes the encoded words of mail in a name, and Jetty \u005f. So only
// the headers browsers and scanners send may be there, and one plain name, which
// goes out in quotes: unquoted, it ends elsewhere for each of them.
//
// If the header can't go out but its part has a plain name, that comes with !ok.
func partHead(header []string) (out, name string, ok bool) {
	var seen []string
	ok = true
	rest, file, more := "", "", ""
	for _, l := range header {
		k, v, found := strings.Cut(l, ":")
		k, v = strings.ToLower(k), strings.TrimLeft(v, " ")
		ok = ok && found && !slices.Contains(seen, k) && !strings.ContainsFunc(l, func(c rune) bool { return c < ' ' || c == 0x7f })
		seen = append(seen, k)
		switch k {
		case "content-disposition":
			m := disposition.FindStringSubmatch(v)
			if m == nil || name != "" {
				return "", "", false
			}
			name, file = strings.Trim(m[3]+m[4], `"`), m[1]+m[2]+m[5]
			v = file + "\n" + name
		case "content-type":
			ok = ok && !partInPart.MatchString(v)
			more += "Content-Type: " + v + "\r\n"
		case "content-transfer-encoding":
			more += "Content-Transfer-Encoding: " + v + "\r\n"
		case "content-length": // says nothing the boundary doesn't
		default:
			ok = false
		}
		rest += v + "\n"
	}
	rest = strings.NewReplacer(`\`, "", `"`, "", "'", "").Replace(unescapeUnits(lenient(rest)))
	if file != "" {
		file = "; " + file
	}
	disp := `Content-Disposition: form-data; name="` + name + `"` + file + "\r\n"
	for l := range strings.Lines(disp + more) {
		ok = ok && len(l) <= maxPartLine
	}
	if name == "" || strings.Contains(name, "=?") || strings.ContainsFunc(name, unicode.IsControl) || otherName.MatchString(rest) {
		return "", "", false
	}
	return disp + more, name, ok
}

// addName records a parameter's name if it is fit for the report. An attack on
// one that overrides the method is always refused, so it is never tested.
func (r *request) addName(n string) {
	if n == "" || dast.OverrideName(n) || len(n) > dast.MaxParamName || len(r.names) >= dast.MaxParams || !utf8.ValidString(n) ||
		strings.ContainsFunc(n, unicode.IsControl) || slices.Contains(r.names, n) {
		return
	}
	r.names = append(r.names, n)
}

// formNames adds the names of a query or a form. ZAP counts those that end in
// "[]", so the second "id[]" is "id[1]" in an alert.
func (r *request) formNames(s string) {
	arrays := map[string]int{}
	for s != "" && len(r.names) < dast.MaxParams {
		var p string
		p, s, _ = strings.Cut(s, "&")
		n, _, _ := strings.Cut(p, "=")
		n, err := url.QueryUnescape(n)
		if err != nil {
			continue
		}
		r.addName(n)
		if base, ok := strings.CutSuffix(n, "[]"); ok && len(n) <= dast.MaxParamName {
			r.addName(base + "[" + strconv.Itoa(arrays[n]) + "]")
			arrays[n]++
		}
	}
}

// jsonWalk goes through valid JSON the way ZAP 2.17.1 does (JsonParamParser), so
// that names are those of its alerts: the key as it is written, without the
// keys around it; "[0]" for each array right around the value; "@items" where
// there is no key. ZAP attacks strings and numbers only, so true, false and
// null are not reported as tested.
type jsonWalk struct {
	b      []byte
	i      int
	name   func(string)            // of a string or number; may be nil
	member func(key, value string) // of the outermost object, as written
}

func (w *jsonWalk) space() {
	for w.i < len(w.b) && strings.IndexByte(" \t\r\n", w.b[w.i]) >= 0 {
		w.i++
	}
}

// text returns a string as it is written, without its quotes.
func (w *jsonWalk) text() string {
	w.i++
	from := w.i
	for w.b[w.i] != '"' {
		if w.b[w.i] == '\\' {
			w.i++
		}
		w.i++
	}
	w.i++
	return string(w.b[from : w.i-1])
}

func (w *jsonWalk) value(name string, depth int) {
	if len(name) > dast.MaxParamName {
		name = "" // too long to report, and deep arrays would make it ever longer
	}
	w.space()
	report := func() {
		if w.name != nil {
			w.name(name)
		}
	}
	switch c := w.b[w.i]; {
	case c == '"':
		w.text()
		if depth == 0 {
			name = "@items"
		}
		report()
	case c == '{':
		for w.b[w.i] != '}' { // at "{" or ","
			w.i++
			if w.space(); w.b[w.i] == '}' {
				break
			}
			key := w.text()
			w.space()
			w.i++ // ":"
			w.space()
			from := w.i
			w.value(key, depth+1)
			if depth == 0 {
				w.member(key, string(w.b[from:w.i]))
			}
			w.space()
		}
		w.i++
	case c == '[':
		if depth == 0 {
			name = "@items"
		}
		for n := 0; w.b[w.i] != ']'; n++ { // at "[" or ","
			w.i++
			if w.space(); w.b[w.i] == ']' {
				break
			}
			item := ""
			if name != "" {
				item = name + "[" + strconv.Itoa(n) + "]"
			}
			w.value(item, depth+1)
			w.space()
		}
		w.i++
	default:
		for w.i < len(w.b) && strings.IndexByte(" \t\r\n,]}", w.b[w.i]) < 0 {
			w.i++
		}
		if c == '-' || c >= '0' && c <= '9' {
			report() // a number alone has no name, like in ZAP
		}
	}
}

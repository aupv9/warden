package egress

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/textproto"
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

// readParams collects r.names and returns the values of all parameters that
// may override the method.
func (r *request) readParams() (methods []string, err error) {
	r.names = nil
	override := func(name, value string) {
		if overrides(name) {
			methods = append(methods, value)
		}
	}
	query := strings.TrimPrefix(r.query, "?")
	pairs(query, override)
	r.formNames(query)
	if len(r.body) == 0 {
		return methods, nil
	}
	ct := ""
	for _, f := range r.fields {
		switch norm(f.name) {
		case "content-type":
			ct = f.value
		case "content-encoding":
			if f.value != "" && !strings.EqualFold(f.value, "identity") {
				return nil, errRequest // a body nobody checked
			}
		}
	}
	mt, params, err := mime.ParseMediaType(ct)
	if strings.Contains(strings.ToLower(ct), "multipart") {
		if err != nil {
			return nil, errRequest
		}
		err = r.multipart(ct, mt, params, override)
		return methods, err
	}
	// Some frameworks don't insist on the type, so for the method the body is
	// read as a form and as JSON.
	body := string(r.body)
	pairs(body, override)
	switch isJSON := strings.HasSuffix(mt, "json"); {
	case json.Valid(r.body):
		w := jsonWalk{b: r.body, member: func(key, value string) {
			if json.Unmarshal([]byte(`"`+key+`"`), &key) == nil && overrides(key) {
				_ = json.Unmarshal([]byte(value), &value) // what isn't a string stays as it is, and is no method
				methods = append(methods, value)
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
	return methods, nil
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

var (
	unquoted = strings.NewReplacer(`\`, "", `"`, "", "'", "")
	mangled  = strings.NewReplacer(".", "_", " ", "_", "[", "_", "-", "_")
)

// overrides: frameworks take the parameter for the request's method. PHP ends
// a name at a NUL, drops spaces before it and makes "_" of ".", " " and an open
// "["; Rack drops brackets around it and any backslash.
func overrides(name string) bool {
	name, _, _ = strings.Cut(lenient(name), "\x00")
	name = unquoted.Replace(name)
	name = strings.ToLower(mangled.Replace(strings.Trim(name, " \t\r\n[]")))
	return slices.Contains([]string{"_method", "x_http_method_override", "x_http_method", "x_method_override"}, name)
}

var (
	escapedUnit = regexp.MustCompile(`\\u[0-9a-fA-F]{4}`)
	looseMethod = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])_method`)

	plainBoundary = regexp.MustCompile(`^[0-9A-Za-z'()+_./:=?-]{1,70}$`)
	extendedName  = regexp.MustCompile(`(?i)(?:^|[;\s])name\*`)
)

// looseOverride looks for the parameter in JSON that only lenient parsers take.
func looseOverride(body string) bool {
	s := escapedUnit.ReplaceAllStringFunc(strings.ReplaceAll(body, "\x00", ""), func(e string) string {
		v, _ := strconv.ParseUint(e[2:], 16, 16)
		return string(rune(v))
	})
	return looseMethod.MatchString(strings.ReplaceAll(s, `\`, ""))
}

// multipart reads a multipart body and refuses one that isn't strictly what
// it says: PHP finds parts after the closing boundary, takes a boundary line
// that ends in a bare newline, and the first thing called boundary in the
// Content-Type.
func (r *request) multipart(ct, mt string, params map[string]string, override func(name, value string)) error {
	boundary := params["boundary"]
	if !strings.HasPrefix(mt, "multipart/") || !plainBoundary.MatchString(boundary) || strings.Contains(ct, "*") {
		return errRequest
	}
	for k, v := range params {
		if k != "boundary" && strings.Contains(strings.ToLower(k+v), "boundary") {
			return errRequest
		}
	}
	mr := multipart.NewReader(bytes.NewReader(r.body), boundary)
	marks := 1 // the closing one
	for {
		p, err := mr.NextRawPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return errRequest
		}
		marks++
		name, err := partName(p.Header, mt == "multipart/form-data")
		if err != nil {
			return errRequest
		}
		if overrides(name) {
			v, err := io.ReadAll(p)
			if err != nil {
				return errRequest
			}
			override(name, string(v))
		}
		if mt == "multipart/form-data" {
			r.addName(name)
		}
	}
	if bytes.Count(r.body, []byte("--"+boundary)) != marks {
		return errRequest
	}
	return nil
}

func partName(h textproto.MIMEHeader, needed bool) (string, error) {
	ds := h["Content-Disposition"]
	if len(ds) == 0 && !needed {
		return "", nil
	}
	if len(ds) != 1 || extendedName.MatchString(ds[0]) { // name* is another name to some
		return "", errRequest
	}
	_, params, err := mime.ParseMediaType(ds[0])
	return params["name"], err
}

// addName records a parameter's name if it is fit for the report.
func (r *request) addName(n string) {
	if n == "" || len(n) > dast.MaxParamName || len(r.names) >= dast.MaxParams || !utf8.ValidString(n) ||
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

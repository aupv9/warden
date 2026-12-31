package egress

import (
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// jar holds one actor's cookies. net/http/cookiejar can't tell which cookies
// it has, nor forget one, and there is only one origin here. The actor's lock
// guards it.
type jar struct {
	host    string
	cookies []cookie
	// session are the names (cookieKey) of cookies that carry the session.
	session map[string]bool
	// old are the session's last values that were replaced: requests sent with
	// them may still be answered, and echoed.
	old []string
}

type cookie struct {
	name, value, path string
	expires           time.Time // zero: with the session
}

const (
	maxCookies     = 100
	maxCookieValue = 8 << 10
	maxCookieBytes = 32 << 10 // together; more wouldn't fit a request
	maxOldValues   = 64
	maxOldBytes    = 64 << 10
)

func newJar(host string) *jar { return &jar{host: host, session: map[string]bool{}} }

// cookieKey: frameworks read "SID", "%73id" and, in PHP, "s.id" as names of the
// same cookie.
func cookieKey(name string) string {
	if d, err := url.PathUnescape(name); err == nil {
		name = d
	}
	return strings.NewReplacer(".", "_", " ", "_", "[", "_").Replace(strings.ToLower(strings.TrimSpace(name)))
}

var (
	sessionName = regexp.MustCompile(`(?i)sess|sid$|^sid|auth|token|jwt|remember|login|identity|sso`)
	csrfName    = regexp.MustCompile(`(?i)csrf|xsrf`)
	tokenValue  = regexp.MustCompile(`^[A-Za-z0-9%+/=_.~:|-]{16,}$`)
)

// carriesSession: a cookie signing in set, or one that looks like a session. A
// CSRF token is worth nothing without the session, and forms need it.
func (j *jar) carriesSession(c *http.Cookie, signingIn bool) bool {
	if csrfName.MatchString(c.Name) {
		return false
	}
	return signingIn || j.session[cookieKey(c.Name)] || c.HttpOnly || sessionName.MatchString(c.Name) ||
		tokenValue.MatchString(c.Value) && strings.ContainsAny(c.Value, "0123456789")
}

// set takes in one Set-Cookie line. hidden: the line isn't for the scanner;
// changed: the session's cookie got another value or went away.
func (j *jar) set(line, reqPath string, signingIn bool, now time.Time) (hidden, changed bool) {
	c, err := http.ParseSetCookie(line)
	if err != nil {
		return true, false // someone else might still read a cookie in it
	}
	key := cookieKey(c.Name)
	hidden = j.carriesSession(c, signingIn)
	if hidden {
		j.session[key] = true
	}
	d := strings.ToLower(strings.TrimPrefix(c.Domain, "."))
	if d != "" && d != j.host && !strings.HasSuffix(j.host, "."+d) || len(c.Value) > maxCookieValue {
		return hidden, false
	}
	n := cookie{name: c.Name, value: c.Value, path: c.Path}
	if c.Quoted {
		n.value = `"` + n.value + `"`
	}
	if !strings.HasPrefix(n.path, "/") {
		n.path = reqPath[:max(1, strings.LastIndexByte(reqPath, '/'))]
	}
	gone := c.Value == "" || c.MaxAge < 0
	switch {
	case c.MaxAge > 0:
		n.expires = now.Add(time.Duration(min(c.MaxAge, 1<<30)) * time.Second)
	case c.MaxAge == 0 && !c.Expires.IsZero():
		n.expires = c.Expires
		gone = gone || !c.Expires.After(now)
	}
	i := slices.IndexFunc(j.cookies, func(o cookie) bool { return o.name == n.name && o.path == n.path })
	old := ""
	if i >= 0 {
		old = j.cookies[i].value
		j.cookies = slices.Delete(j.cookies, i, i+1)
	}
	changed = hidden && old != "" && (gone || old != n.value)
	if changed {
		j.retire(old)
	}
	if !gone {
		j.cookies = append(j.cookies, n)
		j.trim()
	}
	return hidden, changed
}

func (j *jar) retire(v string) {
	if v = strings.Trim(v, `"`); !worthHiding(v) {
		return
	}
	j.old = append(slices.DeleteFunc(j.old, func(o string) bool { return o == v }), v)
	size := 0
	for i := len(j.old) - 1; i >= 0; i-- {
		if size += len(j.old[i]); size > maxOldBytes || len(j.old)-i > maxOldValues {
			j.old = slices.Clone(j.old[i+1:])
			return
		}
	}
}

// trim forgets the oldest cookies over the limits, those of the session last.
func (j *jar) trim() {
	for {
		size, victim := 0, -1
		for i, c := range j.cookies {
			size += len(c.name) + len(c.value) + 3
			if victim < 0 && !j.session[cookieKey(c.name)] {
				victim = i
			}
		}
		if len(j.cookies) <= maxCookies && size <= maxCookieBytes {
			return
		}
		j.cookies = slices.Delete(j.cookies, max(victim, 0), max(victim, 0)+1)
	}
}

func (j *jar) match(path string, now time.Time) []cookie {
	var out []cookie
	for _, c := range j.cookies {
		p := strings.TrimSuffix(c.path, "/")
		if (path == p || strings.HasPrefix(path, p+"/")) && (c.expires.IsZero() || c.expires.After(now)) {
			out = append(out, c)
		}
	}
	slices.SortStableFunc(out, func(a, b cookie) int { return len(b.path) - len(a.path) })
	return out
}

// header merges the jar into a client's Cookie values. The session comes from
// the jar only and stands first; of the rest the client's own wins, so a
// scanner can still test them.
func (j *jar) header(client []string, path string, now time.Time) string {
	var own []string
	names := map[string]bool{}
	for _, v := range client {
		for _, p := range strings.Split(v, ";") {
			name, _, ok := strings.Cut(p, "=")
			k := cookieKey(name)
			if !ok || k == "" || j.session[k] {
				continue
			}
			names[k] = true
			own = append(own, strings.TrimSpace(p))
		}
	}
	var out []string
	for _, c := range j.match(path, now) {
		if k := cookieKey(c.name); j.session[k] || !names[k] {
			out = append(out, c.name+"="+c.value)
		}
	}
	return strings.Join(append(out, own...), "; ")
}

// worthHiding: "1" or "en" are no session.
func worthHiding(v string) bool {
	return len(v) >= 16 || len(v) >= shortSecret && strings.ContainsAny(v, "0123456789")
}

// secrets are the session's values now.
func (j *jar) secrets() (out []string) {
	for _, c := range j.cookies {
		v := strings.Trim(c.value, `"`)
		if j.session[cookieKey(c.name)] && worthHiding(v) {
			out = append(out, v)
		}
	}
	return out
}

// value of the cookie named name, as a server would decode it.
func (j *jar) value(name string) string {
	for _, c := range j.cookies {
		if c.name == name {
			if d, err := url.PathUnescape(c.value); err == nil {
				return strings.Trim(d, `"`)
			}
			return c.value
		}
	}
	return ""
}

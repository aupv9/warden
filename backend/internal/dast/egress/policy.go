package egress

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/http/httpguts"

	"github.com/aupv9/warden/backend/internal/dast"
)

var (
	scanID     = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	clientName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	actorName  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
)

const minToken = 16

// checkPolicy refuses a policy that is incomplete or says nothing clear. The
// worker built it from validated settings, so this is a second look, at the
// place that enforces it. Errors go to the worker's log: they never quote a
// value.
func checkPolicy(p *dast.EgressPolicy, now time.Time) error {
	if !scanID.MatchString(p.ScanID) {
		return errors.New("scan_id is malformed")
	}
	if o, err := dast.ParseBaseURL(p.Origin.String()); err != nil || o != p.Origin {
		return errors.New("origin isn't in its canonical form")
	}
	if len(p.Scope.Include) == 0 || len(p.Scope.Methods) == 0 {
		return errors.New("scope allows nothing")
	}
	for _, s := range slices.Concat(p.Scope.Include, p.Scope.Exclude) {
		if !dast.ValidPath(s) {
			return errors.New("scope has a malformed path")
		}
	}
	for _, m := range p.Scope.Methods {
		if !slices.Contains(dast.ActiveMethods, m) {
			return errors.New("scope has an unknown method")
		}
	}
	for _, r := range p.Resolvers {
		if a, err := netip.ParseAddrPort(r); err != nil || a.Port() == 0 {
			return errors.New("a resolver isn't ip:port")
		}
	}
	if p.MaxRPS < 1 || p.MaxConnections < 1 || p.MaxRequests < 1 {
		return errors.New("max_rps, max_connections and max_requests must be positive")
	}
	if !p.Deadline.After(now) {
		return errors.New("deadline has passed")
	}
	if a := p.AuthCheck; a != nil && (!dast.ValidPath(a.Path) || a.Status < 200 || a.Status > 299) {
		return errors.New("auth_check is malformed")
	}
	actors := map[string]bool{}
	for i := range p.Actors {
		a := &p.Actors[i]
		if !actorName.MatchString(a.Name) || a.Name == dast.Anonymous || actors[a.Name] {
			return errors.New("an actor's name is malformed or not unique")
		}
		actors[a.Name] = true
		if err := checkActor(a, p.Scope.Exclude); err != nil {
			return fmt.Errorf("actor %s: %w", a.Name, err)
		}
	}
	// No clients is fine: nobody can use the proxy then. It still looks at the
	// target's TLS and signs actors in, which is all that the retest of a TLS
	// issue and the test of a credential need.
	for i, c := range p.Clients {
		same := func(o dast.EgressClient) bool { return o.Name == c.Name || o.Token == c.Token }
		if !clientName.MatchString(c.Name) || len(c.Token) < minToken || slices.ContainsFunc(p.Clients[:i], same) {
			return errors.New("a client's name or token is malformed or not unique")
		}
		if c.Actor != "" && !actors[c.Actor] {
			return fmt.Errorf("client %s: unknown actor", c.Name)
		}
	}
	return nil
}

func value(s string) bool { return s != "" && httpguts.ValidHeaderFieldValue(s) }

// checkActor: exclude also holds for signing in, unlike methods and the
// included paths, which a login is often outside of.
func checkActor(a *dast.EgressActor, exclude []string) error {
	c, s := a.Config, a.Secret
	paths := []string{c.TokenPath}
	if c.Login != nil {
		paths = append(paths, c.Login.Path, c.Login.CSRFPath)
	}
	for _, p := range paths {
		if p != "" && dast.ExcludedPath(exclude, p) {
			return errors.New("signing in would request an excluded path")
		}
	}
	switch a.Kind {
	case dast.CredHeader:
		// The session's fields are added after the request was checked, so none
		// may say how to read the rest of it.
		if n := norm(c.HeaderName); !httpguts.ValidHeaderFieldName(c.HeaderName) || dropped(n) || n == "cookie" || strings.HasPrefix(n, "content-") ||
			n == "x-up-devcap-post-charset" || dast.OverrideName(n) {
			return errors.New("header_name is malformed or reserved")
		}
		if !value(s.Value) {
			return errors.New("needs a value")
		}
	case dast.CredBearer:
		if !value(s.Value) {
			return errors.New("needs a value")
		}
	case dast.CredBasic:
		if s.Username == "" && s.Password == "" || strings.Contains(s.Username, ":") {
			return errors.New("needs a username, without a colon, and a password")
		}
	case dast.CredCookie:
		if !httpguts.ValidHeaderFieldName(c.CookieName) || !value(s.Value) || strings.ContainsAny(s.Value, "; ,") {
			return errors.New("needs a cookie_name and a cookie's value")
		}
	case dast.CredOAuth2:
		if !dast.ValidPath(c.TokenPath) || s.ClientID == "" {
			return errors.New("needs token_path and client_id")
		}
	case dast.CredLogin:
		l := c.Login
		if l == nil || !dast.ValidPath(l.Path) || l.CSRFPath != "" && !dast.ValidPath(l.CSRFPath) || (l.CSRFPath == "") != (l.CSRFField == "") ||
			(l.Format != "form" && l.Format != "json") || l.TokenPointer != "" && l.TokenPointer[0] != '/' {
			return errors.New("login is malformed")
		}
		for f := range l.Fields {
			if dast.OverrideName(f) {
				return errors.New("a login field would override the method or URL")
			}
		}
		if dast.OverrideName(l.CSRFField) {
			return errors.New("csrf_field would override the method or URL")
		}
		if s.TOTPSecret != "" {
			if _, err := totpKey(s.TOTPSecret); err != nil {
				return err
			}
		}
	default:
		return errors.New("unknown kind")
	}
	return nil
}

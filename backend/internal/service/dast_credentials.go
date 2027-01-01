package service

import (
	"context"
	"encoding/base32"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	apperrors "github.com/aupv9/common-go/errors"
	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/launch"
	"github.com/aupv9/warden/backend/internal/domain/rbac"
	"github.com/aupv9/warden/backend/internal/ids"
)

const (
	maxDASTCredentials      = 20 // per target
	dastTestsPerHour        = 10
	maxDASTCredentialConfig = 16 << 10 // dast_credential.config
	maxLoginFields          = 20
	// Every version of the target repeats the names, and a page holds many.
	maxLoginFieldName   = 128 // bytes
	maxLoginFieldNames  = 512 // bytes, together
	minTOTPSecret       = 10  // bytes: 80 bits, the least authenticator apps are given
	auditDASTCredTested = "dast.credential_tested"
	dastCredentialRef   = "dast_credential"
)

var (
	dastActor = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	// httpToken is RFC 9110's token: a header's or cookie's name.
	httpToken = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$")
	// oauthScope is RFC 6749's scope.
	oauthScope = regexp.MustCompile(`^[\x21\x23-\x5b\x5d-\x7e]+( [\x21\x23-\x5b\x5d-\x7e]+)*$`)
	jsonPtr    = regexp.MustCompile(`^(/([^~/]|~[01])*)+$`)
)

// reservedHeaders frame the message, belong to the connection or to a kind of
// its own: a credential in one of them could smuggle a request or name another
// host or charset. Content-*, Proxy-* and X-Warden-* are refused by prefix.
var reservedHeaders = []string{"host", "content-length", "transfer-encoding", "connection", "keep-alive", "te", "trailer", "upgrade", "expect", "cookie",
	"x-up-devcap-post-charset"} // ASP.NET reads the body's charset from it

// DASTCredential is an actor as the API shows it: never its secret.
type DASTCredential struct {
	ID          uuid.UUID             `json:"id"`
	Actor       string                `json:"actor"`
	IsDefault   bool                  `json:"is_default"`
	Kind        string                `json:"kind"`
	Config      dast.CredentialConfig `json:"config"`
	Identity    *string               `json:"identity"` // credentialIdentity
	SecretSetAt Time                  `json:"secret_set_at"`
	CreatedBy   UserRef               `json:"created_by"`
	CreatedAt   Time                  `json:"created_at"`
	UpdatedAt   Time                  `json:"updated_at"`
	LastUsedAt  *Time                 `json:"last_used_at"`
	LastError   *string               `json:"last_error"`
}

// DASTCredentialRecord is a row with its sealed secret (dast.OpenCredential).
type DASTCredentialRecord struct {
	DASTCredential
	OrgID     uuid.UUID `json:"-"`
	TargetID  uuid.UUID `json:"-"`
	SecretEnc []byte    `json:"-"`
	KeyID     string    `json:"-"`
}

// DASTCredentialRepo: writers hold the target's lock (LockDASTTarget).
type DASTCredentialRepo interface {
	// DASTCredentials lists oldest first.
	DASTCredentials(ctx context.Context, targetID uuid.UUID) ([]DASTCredential, error)
	// InsertDASTCredential returns an error wrapping ErrConflict when the target has the actor.
	InsertDASTCredential(ctx context.Context, c DASTCredentialRecord) error
	// UpdateDASTCredential writes is_default, kind, config and updated_at, and,
	// with a new secret, it, its key id, identity and secret_set_at (updated_at).
	// That clears last_error.
	UpdateDASTCredential(ctx context.Context, c DASTCredentialRecord) error
	DeleteDASTCredential(ctx context.Context, id uuid.UUID) error
	// ClearDefaultDASTCredential leaves the target without a default for the
	// rest of the transaction.
	ClearDefaultDASTCredential(ctx context.Context, targetID uuid.UUID) error
	// EnqueueDASTCredentialTest enqueues worker.TestDASTCredentialArgs in the
	// current transaction.
	EnqueueDASTCredentialTest(ctx context.Context, orgID, id uuid.UUID) error
}

type CreateDASTCredentialInput struct {
	Actor     string                `json:"actor"`
	IsDefault bool                  `json:"is_default"`
	Kind      string                `json:"kind"`
	Config    dast.CredentialConfig `json:"config"`
	Secret    dast.CredentialSecret `json:"secret"`
}

type UpdateDASTCredentialInput struct {
	IsDefault *bool                  `json:"is_default"`
	Kind      *string                `json:"kind"`
	Config    *dast.CredentialConfig `json:"config"`
	Secret    *dast.CredentialSecret `json:"secret"`
}

func errDASTKeyMissing() error {
	return apperrors.Conflict("SECRETS_KEY_MISSING", "credentials are unavailable: the server has no secrets.key (ask your operator)")
}

// credentialChecker collects a credential's problems. Messages never echo a value.
type credentialChecker struct{ fe fieldErrors }

// secret checks a required part of the secret: a header can't hold a control
// character, and spaces around a value are a paste accident that would be
// dropped on the way.
func (c credentialChecker) secret(field, v string, limit int) {
	if v == "" || utf8.RuneCountInString(v) > limit || !validText(v) || strings.ContainsFunc(v, isControl) || strings.TrimSpace(v) != v {
		c.fe.add("secret."+field, fmt.Sprintf("must be 1-%d characters, without control characters, line breaks or spaces around it", limit))
	}
}

func (c credentialChecker) path(field, p string) {
	if !dast.ValidPath(p) || !validText(p) {
		c.fe.add("config."+field, "must be a plain path starting with /, on the target")
	}
}

// onlySet refuses what the kind doesn't use: a secret stored for nothing, or a
// config that looks as if it did something. v is a struct; allowed are JSON names.
func (c credentialChecker) onlySet(prefix string, v any, allowed ...string) {
	rv := reflect.ValueOf(v)
	for i := range rv.NumField() {
		name, _, _ := strings.Cut(rv.Type().Field(i).Tag.Get("json"), ",")
		if !rv.Field(i).IsZero() && !slices.Contains(allowed, name) {
			c.fe.add(prefix+name, "is not used by this kind")
		}
	}
}

// validDASTCredential checks a kind with its config and secret, and normalizes
// the TOTP secret.
func validDASTCredential(fe fieldErrors, kind string, cfg dast.CredentialConfig, sec *dast.CredentialSecret) {
	c := credentialChecker{fe}
	switch kind {
	case dast.CredHeader:
		c.onlySet("config.", cfg, "header_name")
		c.onlySet("secret.", *sec, "value")
		h := strings.ToLower(cfg.HeaderName)
		// The name is checked as it is sent: lower-casing can make a token of one that isn't (İ).
		if !httpToken.MatchString(cfg.HeaderName) || slices.Contains(reservedHeaders, h) || strings.HasPrefix(h, "proxy-") || strings.HasPrefix(h, "x-warden-") || strings.HasPrefix(h, "content-") || dast.OverrideName(h) {
			fe.add("config.header_name", "must be a header name; Host, Cookie, Content-*, Proxy-*, X-Warden-*, those about the connection or the message's length and those that override the method or URL can't be used")
		}
		c.secret("value", sec.Value, 8192)
	case dast.CredBearer:
		c.onlySet("config.", cfg)
		c.onlySet("secret.", *sec, "value")
		if c.secret("value", sec.Value, 8192); strings.Contains(sec.Value, " ") {
			fe.add("secret.value", "must be the token alone, without \"Bearer\" or spaces")
		}
	case dast.CredBasic:
		c.onlySet("config.", cfg)
		c.onlySet("secret.", *sec, "username", "password")
		if c.secret("username", sec.Username, 512); strings.Contains(sec.Username, ":") {
			fe.add("secret.username", "can't contain a colon with this kind")
		}
		c.secret("password", sec.Password, 4096)
	case dast.CredCookie:
		c.onlySet("config.", cfg, "cookie_name")
		c.onlySet("secret.", *sec, "value")
		if !httpToken.MatchString(cfg.CookieName) {
			fe.add("config.cookie_name", "must be a cookie name")
		}
		if c.secret("value", sec.Value, 8192); strings.ContainsAny(sec.Value, "; ") {
			fe.add("secret.value", "must be the cookie's value alone, without ; or spaces")
		}
	case dast.CredOAuth2:
		c.onlySet("config.", cfg, "token_path", "scope")
		c.onlySet("secret.", *sec, "client_id", "client_secret")
		c.path("token_path", cfg.TokenPath)
		if cfg.Scope != "" && (len(cfg.Scope) > 512 || !oauthScope.MatchString(cfg.Scope)) {
			fe.add("config.scope", "must be scopes separated by single spaces, at most 512 characters")
		}
		c.secret("client_id", sec.ClientID, 512)
		c.secret("client_secret", sec.ClientSecret, 4096)
	case dast.CredLogin:
		c.onlySet("config.", cfg, "login")
		c.onlySet("secret.", *sec, "username", "password", "totp_secret")
		if cfg.Login == nil {
			fe.add("config.login", "is required")
			return
		}
		c.login(*cfg.Login, sec)
	default:
		fe.add("kind", "must be one of "+strings.Join(dast.CredentialKinds, ", "))
	}
}

func (c credentialChecker) login(l dast.Login, sec *dast.CredentialSecret) {
	c.path("login.path", l.Path)
	if l.Format != "form" && l.Format != "json" {
		c.fe.add("config.login.format", "must be form or json")
	}
	if len(l.Fields) == 0 || len(l.Fields) > maxLoginFields {
		c.fe.add("config.login.fields", fmt.Sprintf("must have 1-%d fields", maxLoginFields))
	}
	used, names := map[string]bool{}, len(l.CSRFField)
	for name, v := range l.Fields {
		names += len(name)
		if name == "" || len(name) > maxLoginFieldName || !validText(name) || strings.ContainsFunc(name, isControl) {
			c.fe.add("config.login.fields", fmt.Sprintf("names must be 1-%d bytes, without control characters", maxLoginFieldName))
			continue
		}
		if dast.OverrideName(name) {
			c.fe.add("config.login.fields", "a field's name would override the request's method or URL")
			continue
		}
		if utf8.RuneCountInString(v) > 1024 || !validText(v) || strings.ContainsFunc(v, isControl) {
			c.fe.add("config.login.fields", "values must be at most 1024 characters, without control characters")
			continue
		}
		whole := false
		for _, p := range []string{"{username}", "{password}", "{totp}"} {
			if v == p {
				used[p], whole = true, true
			} else if strings.Contains(v, p) {
				c.fe.add("config.login.fields", p+" must be a field's whole value")
			}
		}
		// The config is shown to everyone who manages targets.
		if n := strings.ToLower(name); !whole && v != "" && (strings.Contains(n, "passw") || strings.Contains(n, "secret")) {
			c.fe.add("config.login.fields", "a password belongs in secret: use {password} here")
		}
	}
	if names > maxLoginFieldNames {
		c.fe.add("config.login.fields", fmt.Sprintf("names must be at most %d bytes together, csrf_field included", maxLoginFieldNames))
	}
	if !used["{password}"] {
		c.fe.add("config.login.fields", "one field must be {password}")
	}
	c.secret("password", sec.Password, 4096)
	if used["{username}"] {
		c.secret("username", sec.Username, 512)
	} else if sec.Username != "" {
		c.fe.add("secret.username", "no login field uses {username}")
	}
	if used["{totp}"] {
		sec.TOTPSecret = strings.TrimRight(strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(sec.TOTPSecret)), "=")
		raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(sec.TOTPSecret)
		if err != nil || len(raw) < minTOTPSecret || len(sec.TOTPSecret) > 256 {
			c.fe.add("secret.totp_secret", "must be a base32 secret of at least 80 bits")
		}
	} else if sec.TOTPSecret != "" {
		c.fe.add("secret.totp_secret", "no login field uses {totp}")
	}
	if (l.CSRFPath == "") != (l.CSRFField == "") {
		c.fe.add("config.login.csrf_field", "csrf_path and csrf_field go together")
	}
	if l.CSRFPath != "" {
		c.path("login.csrf_path", l.CSRFPath)
	}
	if l.CSRFField != "" {
		if _, dup := l.Fields[l.CSRFField]; dup || len(l.CSRFField) > maxLoginFieldName || !validText(l.CSRFField) || strings.ContainsFunc(l.CSRFField, isControl) || dast.OverrideName(l.CSRFField) {
			c.fe.add("config.login.csrf_field", fmt.Sprintf("must be 1-%d bytes, not one of fields, and not a name that overrides the request's method or URL", maxLoginFieldName))
		}
	}
	if p := l.TokenPointer; p != "" && (utf8.RuneCountInString(p) > 256 || !jsonPtr.MatchString(p) || !validText(p) || strings.ContainsFunc(p, isControl)) {
		c.fe.add("config.login.token_pointer", "must be a JSON pointer such as /access_token")
	}
}

const accountWord = `[A-Z]?[a-z]+(?:[A-Z][a-z]+)?[0-9]*`

var (
	// accountName: words of letters, with digits only at a word's end. Capitals
	// alone are more often a key's; a Windows domain before the name isn't.
	accountName = regexp.MustCompile(`^(?:[A-Z]+\\)?` + accountWord + `(?:[._+ \\-]` + accountWord + `){0,2}$`)
	mailDomain  = regexp.MustCompile(`^[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,8}$`)
	keyLength   = regexp.MustCompile(`[A-Za-z0-9]{16}`)
	keyLabel    = regexp.MustCompile(`[a-z]*[0-9][a-z0-9]{11}|[a-z0-9]{11}[0-9]`) // in a mail domain
)

// credentialIdentity is the user name or client id, for approvers to read; nil
// when there is none or it isn't plainly a name. It decides nothing: whose a
// password or token is, only the target knows. Several APIs take their key as
// the user name, and what is returned here is stored in plain text for good, so
// a name that looks odd is left out. A short key of small letters can't be told
// from a name.
func credentialIdentity(kind string, cfg dast.CredentialConfig, sec dast.CredentialSecret) *string {
	id, secret := "", ""
	switch kind {
	case dast.CredBasic:
		id, secret = sec.Username, sec.Password
	case dast.CredOAuth2:
		id, secret = sec.ClientID, sec.ClientSecret
	case dast.CredLogin:
		n := 0
		for _, v := range cfg.Login.Fields {
			if v == "{username}" {
				n++
			}
		}
		if n == 1 {
			id, secret = sec.Username, sec.Password
		}
	}
	name, domain, mail := strings.Cut(id, "@")
	switch {
	case !accountName.MatchString(name) || keyLength.MatchString(name) || mail && (!mailDomain.MatchString(domain) || keyLabel.MatchString(domain)) || secretIn(id) != "":
		return nil
	case id == secret || len(secret) < 4: // the password is a stand-in: the user name is the key
		return nil
	}
	return &id
}

// DASTActors is who scans can sign in as with creds, for a version of their target.
func DASTActors(creds []DASTCredential) []DASTActor {
	out := make([]DASTActor, 0, len(creds))
	for _, c := range creds {
		out = append(out, DASTActor{Name: c.Actor, Kind: c.Kind, IsDefault: c.IsDefault, Identity: c.Identity, Login: actorLogin(c.Config.Login), SecretSetAt: c.SecretSetAt})
	}
	slices.SortFunc(out, func(a, b DASTActor) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func actorLogin(l *dast.Login) *DASTActorLogin {
	if l == nil {
		return nil
	}
	out := &DASTActorLogin{Path: l.Path, Fields: []DASTLoginField{}}
	for _, name := range slices.Sorted(maps.Keys(l.Fields)) {
		value := "fixed"
		switch v := l.Fields[name]; v {
		case "{username}", "{password}", "{totp}":
			value = strings.Trim(v, "{}")
		}
		out.Fields = append(out.Fields, DASTLoginField{Name: name, Value: value})
	}
	if l.CSRFField != "" {
		out.Fields = append(out.Fields, DASTLoginField{Name: l.CSRFField, Value: "csrf"})
	}
	return out
}

type signInPath struct{ field, path string }

// signInPaths are where the credential's requests go.
func signInPaths(c dast.CredentialConfig) []signInPath {
	var out []signInPath
	if c.TokenPath != "" {
		out = append(out, signInPath{"config.token_path", c.TokenPath})
	}
	if l := c.Login; l != nil {
		out = append(out, signInPath{"config.login.path", l.Path})
		if l.CSRFPath != "" {
			out = append(out, signInPath{"config.login.csrf_path", l.CSRFPath})
		}
	}
	return out
}

// signInExcluded: a sign-in is a POST with fields its author chose, sent
// without an approval, so it may not go where the target says nothing may. The
// other limits don't apply: a login is often outside include_paths, and always
// a POST. Changing exclude_paths checks the same (UpdateDASTTarget).
func signInExcluded(fe fieldErrors, c dast.CredentialConfig, exclude []string) {
	for _, p := range signInPaths(c) {
		if dast.ExcludedPath(exclude, p.path) {
			fe.add(p.field, "is under one of the target's exclude_paths")
		}
	}
}

func validCredentialConfig(fe fieldErrors, cfg dast.CredentialConfig) {
	if _, ok := storable(cfg, maxDASTCredentialConfig); !ok {
		fe.add("config", "is too large")
	}
}

func findDASTCredential(list []DASTCredential, id uuid.UUID) (DASTCredential, error) {
	i := slices.IndexFunc(list, func(c DASTCredential) bool { return c.ID == id })
	if i < 0 {
		return DASTCredential{}, errNotFound()
	}
	return list[i], nil
}

func reloadDASTCredential(ctx context.Context, r Repo, targetID, id uuid.UUID) (DASTCredential, error) {
	list, err := r.DASTCredentials(ctx, targetID)
	if err != nil {
		return DASTCredential{}, err
	}
	return findDASTCredential(list, id)
}

func (s *Service) DASTCredentials(ctx context.Context, a *Actor, projectID, targetID uuid.UUID) (Items[DASTCredential], error) {
	out := Items[DASTCredential]{Items: []DASTCredential{}}
	err := s.inOrg(ctx, a, func(r Repo) error {
		if _, err := s.dastTarget(ctx, r, a, projectID, targetID, rbac.ManageDASTTargets, false); err != nil {
			return err
		}
		list, err := r.DASTCredentials(ctx, targetID)
		out.Items = append(out.Items, list...)
		return err
	})
	return out, err
}

// CreateDASTCredential adds an actor. A target with credentials always has
// exactly one default, so the first one is it whatever the request says. Like
// every change of a credential, it makes a new version of the target: that voids
// the approval and stops a running scan.
func (s *Service) CreateDASTCredential(ctx context.Context, a *Actor, projectID, targetID uuid.UUID, in CreateDASTCredentialInput) (DASTCredential, error) {
	var out DASTCredential
	if err := s.dastEnabled(); err != nil {
		return out, err
	}
	err := s.inOrg(ctx, a, func(r Repo) error {
		t, err := s.dastTarget(ctx, r, a, projectID, targetID, rbac.ManageDASTTargets, true)
		if err != nil {
			return err
		}
		keys := s.cfg.DAST.Keys
		if !keys.Available() {
			return errDASTKeyMissing()
		}
		fe := fieldErrors{}
		if !dastActor.MatchString(in.Actor) || in.Actor == dast.Anonymous {
			fe.add("actor", "must be 1-32 characters of a-z, 0-9 and _, starting with a letter, and not anonymous")
		}
		validDASTCredential(fe, in.Kind, in.Config, &in.Secret)
		validCredentialConfig(fe, in.Config)
		signInExcluded(fe, in.Config, t.Config.ExcludePaths)
		if err := fe.err(); err != nil {
			return err
		}
		if err := requireActiveTarget(ctx, r, t); err != nil {
			return err
		}
		list, err := r.DASTCredentials(ctx, targetID)
		if err != nil {
			return err
		}
		if len(list) >= maxDASTCredentials {
			return errConflict(fmt.Sprintf("a target can have at most %d credentials", maxDASTCredentials))
		}
		id := ids.New()
		enc, keyID, err := dast.SealCredential(keys, a.OrgID, id, in.Secret)
		if err != nil {
			return err
		}
		isDefault := in.IsDefault || len(list) == 0
		if isDefault {
			if err := r.ClearDefaultDASTCredential(ctx, targetID); err != nil {
				return err
			}
		}
		now := Time(s.now().UTC())
		err = r.InsertDASTCredential(ctx, DASTCredentialRecord{OrgID: a.OrgID, TargetID: targetID, SecretEnc: enc, KeyID: keyID,
			DASTCredential: DASTCredential{ID: id, Actor: in.Actor, IsDefault: isDefault, Kind: in.Kind, Config: in.Config,
				Identity: credentialIdentity(in.Kind, in.Config, in.Secret), SecretSetAt: now, CreatedBy: UserRef{ID: a.UserID}, CreatedAt: now, UpdatedAt: now}})
		if errors.Is(err, ErrConflict) {
			return errConflict("this target already has credentials for the actor " + in.Actor)
		}
		if err != nil {
			return err
		}
		if out, err = reloadDASTCredential(ctx, r, targetID, id); err != nil {
			return err
		}
		version, err := s.bumpDASTVersion(ctx, r, a, t)
		if err != nil {
			return err
		}
		return s.audit(ctx, r, a, "dast.credential_created", dastCredentialRef, id.String(), map[string]any{
			"target_id": targetID.String(), "key": t.Key, "actor": in.Actor, "kind": in.Kind, "is_default": isDefault, "version": version,
		})
	})
	return out, err
}

// UpdateDASTCredential changes how an actor signs in or makes it the default.
// A new kind or config needs the secret again: else someone who can't know it
// could have it sent where they read it, such as to another path as a field of
// their choice. Every change makes a new version, which voids the approval. A
// new secret does whatever its kind, also behind the same user name and even if
// it is the old one: only the target knows whose it is (a service may ignore the
// user name), and saying that it is the same would tell a guesser.
func (s *Service) UpdateDASTCredential(ctx context.Context, a *Actor, projectID, targetID, id uuid.UUID, in UpdateDASTCredentialInput) (DASTCredential, error) {
	var out DASTCredential
	if err := s.dastEnabled(); err != nil {
		return out, err
	}
	err := s.inOrg(ctx, a, func(r Repo) error {
		t, err := s.dastTarget(ctx, r, a, projectID, targetID, rbac.ManageDASTTargets, true)
		if err != nil {
			return err
		}
		c, err := reloadDASTCredential(ctx, r, targetID, id)
		if err != nil {
			return err
		}
		if err := requireActiveTarget(ctx, r, t); err != nil {
			return err
		}
		fe := fieldErrors{}
		if in.IsDefault == nil && in.Kind == nil && in.Config == nil && in.Secret == nil {
			fe.add("body", "must change something")
		}
		var changed []string
		if in.Kind != nil && *in.Kind != c.Kind {
			// The old kind's config never fits another one.
			c.Kind, c.Config, changed = *in.Kind, dast.CredentialConfig{}, append(changed, "kind")
		}
		if in.Config != nil && !reflect.DeepEqual(*in.Config, c.Config) {
			c.Config, changed = *in.Config, append(changed, "config")
		}
		if len(changed) > 0 && in.Secret == nil {
			fe.add("secret", "is required to change kind or config")
		}
		if in.Secret != nil {
			validDASTCredential(fe, c.Kind, c.Config, in.Secret)
			validCredentialConfig(fe, c.Config)
			signInExcluded(fe, c.Config, t.Config.ExcludePaths)
			changed = append(changed, "secret")
		}
		if in.IsDefault != nil && *in.IsDefault != c.IsDefault {
			if !*in.IsDefault {
				fe.add("is_default", "make another credential the default instead")
			}
			c.IsDefault, changed = *in.IsDefault, append(changed, "is_default")
		}
		if err := fe.err(); err != nil {
			return err
		}
		if len(changed) == 0 {
			out = c
			return nil
		}
		if in.Secret != nil {
			c.Identity = credentialIdentity(c.Kind, c.Config, *in.Secret)
		}
		rec := DASTCredentialRecord{DASTCredential: c, OrgID: a.OrgID, TargetID: targetID}
		if in.Secret != nil {
			keys := s.cfg.DAST.Keys
			if !keys.Available() {
				return errDASTKeyMissing()
			}
			if rec.SecretEnc, rec.KeyID, err = dast.SealCredential(keys, a.OrgID, id, *in.Secret); err != nil {
				return err
			}
		}
		if slices.Contains(changed, "is_default") {
			if err := r.ClearDefaultDASTCredential(ctx, targetID); err != nil {
				return err
			}
		}
		rec.UpdatedAt = Time(s.now().UTC())
		if err := r.UpdateDASTCredential(ctx, rec); err != nil {
			return err
		}
		if out, err = reloadDASTCredential(ctx, r, targetID, id); err != nil {
			return err
		}
		version, err := s.bumpDASTVersion(ctx, r, a, t)
		if err != nil {
			return err
		}
		return s.audit(ctx, r, a, "dast.credential_updated", dastCredentialRef, id.String(), map[string]any{
			"target_id": targetID.String(), "key": t.Key, "actor": c.Actor, "kind": c.Kind, "changed": changed, "version": version,
		})
	})
	return out, err
}

// DeleteDASTCredential removes an actor; the oldest one left takes over as the
// default. It works on an archived target too: getting rid of a secret should.
func (s *Service) DeleteDASTCredential(ctx context.Context, a *Actor, projectID, targetID, id uuid.UUID) error {
	if err := s.dastEnabled(); err != nil {
		return err
	}
	return s.inOrg(ctx, a, func(r Repo) error {
		t, err := s.dastTarget(ctx, r, a, projectID, targetID, rbac.ManageDASTTargets, true)
		if err != nil {
			return err
		}
		list, err := r.DASTCredentials(ctx, targetID)
		if err != nil {
			return err
		}
		c, err := findDASTCredential(list, id)
		if err != nil {
			return err
		}
		if err := r.DeleteDASTCredential(ctx, id); err != nil {
			return err
		}
		data := map[string]any{"target_id": targetID.String(), "key": t.Key, "actor": c.Actor, "kind": c.Kind}
		if i := slices.IndexFunc(list, func(o DASTCredential) bool { return o.ID != id }); c.IsDefault && i >= 0 {
			next := list[i]
			next.IsDefault, next.UpdatedAt = true, Time(s.now().UTC())
			if err := r.UpdateDASTCredential(ctx, DASTCredentialRecord{DASTCredential: next, OrgID: a.OrgID, TargetID: targetID}); err != nil {
				return err
			}
			data["default"] = next.Actor
		}
		if data["version"], err = s.bumpDASTVersion(ctx, r, a, t); err != nil {
			return err
		}
		return s.audit(ctx, r, a, "dast.credential_deleted", dastCredentialRef, id.String(), data)
	})
}

// TestDASTCredential queues a sign-in by the egress proxy: the API never uses
// the credential itself. It sends the secret to the host, so the host must be
// verified. It runs no scanner, so it needs no approval; but its path and
// fields are what a manager of the target chose, which is why it is limited per
// hour, audited and never goes under exclude_paths.
func (s *Service) TestDASTCredential(ctx context.Context, a *Actor, projectID, targetID, id uuid.UUID) (DASTCredential, error) {
	var out DASTCredential
	if err := s.dastEnabled(); err != nil {
		return out, err
	}
	err := s.inOrg(ctx, a, func(r Repo) error {
		t, err := s.dastTarget(ctx, r, a, projectID, targetID, rbac.ManageDASTTargets, true)
		if err != nil {
			return err
		}
		if out, err = reloadDASTCredential(ctx, r, targetID, id); err != nil {
			return err
		}
		if err := requireActiveTarget(ctx, r, t); err != nil {
			return err
		}
		paused, err := r.DASTPaused(ctx, a.OrgID)
		if err != nil {
			return err
		}
		switch {
		case paused:
			return errDAST(dast.ErrPaused)
		case !t.Verification.Verified:
			return errDAST(dast.ErrNotVerified)
		case t.Config.AuthCheck == nil:
			return launchError(&launch.Error{Code: launch.ErrNoAuthCheck})
		case !s.cfg.DAST.Keys.Available():
			return errDASTKeyMissing()
		case t.LastScan != nil && (t.LastScan.Status == "queued" || t.LastScan.Status == "running"):
			// Two sessions of one account may end each other.
			return errDAST(launch.ErrRunning)
		}
		if err := s.auditedAtMost(ctx, r, a, auditDASTCredTested, id, dastTestsPerHour,
			"this credential was tested 10 times in the last hour; try again later"); err != nil {
			return err
		}
		if err := r.EnqueueDASTCredentialTest(ctx, a.OrgID, id); err != nil {
			return err
		}
		return s.audit(ctx, r, a, auditDASTCredTested, dastCredentialRef, id.String(), map[string]any{
			"target_id": targetID.String(), "key": t.Key, "actor": out.Actor,
		})
	})
	return out, err
}

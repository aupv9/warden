package service

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/apispec"
	"github.com/aupv9/warden/backend/internal/dast/verify"
	"github.com/aupv9/warden/backend/internal/domain/rbac"
	"github.com/aupv9/warden/backend/internal/ids"
)

const (
	maxDASTTargets = 100 // per project, archived ones not counted
	// maxDASTTargetsEver bounds what archiving and adding again can pile up:
	// scans refer to targets, so none is ever deleted.
	maxDASTTargetsEver   = 2000
	dastVerifiesPerHour  = 20
	maxDASTName          = 100
	maxDASTConfig        = 64 << 10 // dast_target_version.config
	maxSpecProblems      = 20
	auditDASTTargetCheck = "dast.target_checked"
	dastTargetRef        = "dast_target"
	// maxSpecParses: API descriptions read at once by one API process, of
	// different orgs. Reading one takes a core for up to seconds, which other
	// requests need too.
	maxSpecParses = 2
	specWait      = 2 * time.Second
)

// dastTargetKey is dast_target.key.
var dastTargetKey = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$`)

// DASTTarget is a target as the API shows it, with its current version.
type DASTTarget struct {
	ID                uuid.UUID        `json:"id"`
	ProjectID         uuid.UUID        `json:"project_id"`
	Key               string           `json:"key"`
	Name              string           `json:"name"`
	BaseURL           string           `json:"base_url"`
	Environment       dast.Environment `json:"environment"`
	Version           int              `json:"version"`
	Config            dast.Config      `json:"config"`
	APISpec           *DASTAPISpec     `json:"api_spec"`
	Verification      DASTVerification `json:"verification"`
	Approval          string           `json:"approval"` // none, pending, approved or expired
	ApprovalExpiresAt *Time            `json:"approval_expires_at"`
	LastScan          *DASTLastScan    `json:"last_scan"`
	OpenIssues        int              `json:"open_issues"`
	Actors            []string         `json:"actors"`
	Archived          bool             `json:"archived"`
	CreatedBy         UserRef          `json:"created_by"`
	CreatedAt         Time             `json:"created_at"`
	UpdatedAt         Time             `json:"updated_at"`

	OrgID     uuid.UUID `json:"-"`
	VersionID uuid.UUID `json:"-"`
}

// complete fills what is derived from the row.
func (t *DASTTarget) complete() {
	t.Config = normalConfig(t.Config)
	if t.Actors == nil {
		t.Actors = []string{}
	}
	if o, err := dast.ParseBaseURL(t.BaseURL); err == nil {
		t.Verification.DNSName = dast.VerifyDNSLabel + "." + o.Host
		t.Verification.HTTPURL = o.String() + dast.VerifyPath
	}
	t.Verification.DNSValue = dast.VerifyTXTPrefix + t.Verification.Token
}

type DASTAPISpec struct {
	Format     string `json:"format"`
	Title      string `json:"title"`
	Operations int    `json:"operations"`
	SHA256     string `json:"sha256"` // two with the same title and count can differ
}

type DASTVerification struct {
	Verified   bool    `json:"verified"`
	Method     *string `json:"method"`
	VerifiedAt *Time   `json:"verified_at"`
	CheckedAt  *Time   `json:"checked_at"`
	Error      *string `json:"error"`
	Token      string  `json:"token"`
	DNSName    string  `json:"dns_name"`
	DNSValue   string  `json:"dns_value"`
	HTTPURL    string  `json:"http_url"`
}

type DASTLastScan struct {
	ID         uuid.UUID    `json:"id"`
	Status     string       `json:"status"`
	Profile    dast.Profile `json:"profile"`
	CreatedAt  Time         `json:"created_at"`
	FinishedAt *Time        `json:"finished_at"`
}

// DASTActor is who a version's scans sign in as; the default is whom the
// scanners act as.
type DASTActor struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	IsDefault bool   `json:"is_default"`
	// Identity (credentialIdentity) and Login are nil also when the caller may
	// not see them (seesDASTAccounts).
	Identity *string         `json:"identity"`
	Login    *DASTActorLogin `json:"login"`
	// SecretSetAt tells an approver whose secret is new since another version.
	SecretSetAt Time `json:"secret_set_at"`
}

// DASTActorLogin is what a login sends, without the values: one that is always
// the same can name another account than the user name does.
type DASTActorLogin struct {
	Path   string           `json:"path"`
	Fields []DASTLoginField `json:"fields"`
}

type DASTLoginField struct {
	Name  string `json:"name"`
	Value string `json:"value"` // username, password, totp, csrf or fixed
}

type DASTTargetVersion struct {
	Version     int              `json:"version"`
	Environment dast.Environment `json:"environment"`
	Config      dast.Config      `json:"config"`
	APISpec     *DASTAPISpec     `json:"api_spec"`
	Actors      []DASTActor      `json:"actors"`
	CreatedBy   UserRef          `json:"created_by"`
	CreatedAt   Time             `json:"created_at"`
}

type DASTEndpoint struct {
	Method      string    `json:"method"`
	Path        string    `json:"path"`
	LastStatus  int       `json:"last_status"`
	Requests    int64     `json:"requests"`
	Described   bool      `json:"described"`
	LastScanID  uuid.UUID `json:"last_scan_id"`
	FirstSeenAt Time      `json:"first_seen_at"`
	LastSeenAt  Time      `json:"last_seen_at"`
}

type DASTCoverage struct {
	Items          []DASTEndpoint `json:"items"`
	NextCursor     *string        `json:"next_cursor"`
	Total          int            `json:"total"`
	DescribedTotal int            `json:"described_total"`
	DescribedSeen  int            `json:"described_seen"`
}

type CreateDASTTargetInput struct {
	Key         string       `json:"key"`
	Name        string       `json:"name"`
	BaseURL     string       `json:"base_url"`
	Environment string       `json:"environment"`
	Config      *dast.Config `json:"config"`
	APISpec     *string      `json:"api_spec"`
}

type UpdateDASTTargetInput struct {
	Name        *string          `json:"name"`
	Environment *string          `json:"environment"`
	Config      *dast.Config     `json:"config"`
	APISpec     Optional[string] `json:"api_spec"`
	Archived    *bool            `json:"archived"`
	Version     *int             `json:"version"`
}

// NewDASTTarget is a target with its first version.
type NewDASTTarget struct {
	ID, OrgID, ProjectID, CreatedBy uuid.UUID
	Key, Name, BaseURL, Token       string
	Environment                     dast.Environment
	At                              time.Time
}

// NewDASTVersion is a version to append: Config and Spec are JSON as stored.
type NewDASTVersion struct {
	ID, OrgID, TargetID, CreatedBy uuid.UUID
	Version                        int
	Environment                    dast.Environment
	Config                         []byte
	Spec                           []byte // nil: none
	// KeepSpec takes the previous version's description instead of Spec.
	KeepSpec bool
	At       time.Time
}

type DASTVersionCursor struct {
	Version int `json:"v"`
}

type DASTEndpointCursor struct {
	Path   string `json:"p"`
	Method string `json:"m"`
}

type DASTTargetRepo interface {
	// LockDASTProject serializes adding targets to a project, so the cap holds.
	LockDASTProject(ctx context.Context, projectID uuid.UUID) error
	// CountDASTTargets returns the project's targets: not archived, and all.
	CountDASTTargets(ctx context.Context, projectID uuid.UUID) (active, all int, err error)
	// InsertDASTTarget returns an error wrapping ErrConflict when the project has the key.
	InsertDASTTarget(ctx context.Context, t NewDASTTarget) error
	// InsertDASTVersion appends a version with the actors the target has now;
	// making it current is UpdateDASTTarget's.
	InsertDASTVersion(ctx context.Context, v NewDASTVersion) error
	// DASTTargets lists by key those archived, or those not.
	DASTTargets(ctx context.Context, projectID uuid.UUID, archived bool, now time.Time) ([]DASTTarget, error)
	DASTTarget(ctx context.Context, id uuid.UUID, now time.Time) (DASTTarget, error)
	// LockDASTTarget locks the row (ErrNotFound if none).
	LockDASTTarget(ctx context.Context, id uuid.UUID) error
	// UpdateDASTTarget writes name, environment, current_version, archived_at and updated_at.
	UpdateDASTTarget(ctx context.Context, t DASTTarget, at time.Time) error
	// RecordDASTVerification stores a check's outcome; a failed one ends an earlier verification.
	RecordDASTVerification(ctx context.Context, id uuid.UUID, res verify.Result, at time.Time) error
	DASTVersions(ctx context.Context, targetID uuid.UUID, after *DASTVersionCursor, limit int) ([]DASTTargetVersion, error)
	// DASTSpec returns the current version's API description, nil if none.
	DASTSpec(ctx context.Context, targetID uuid.UUID) (*apispec.API, error)
	// DASTEndpoints lists by path and method.
	DASTEndpoints(ctx context.Context, targetID uuid.UUID, after *DASTEndpointCursor, limit int) ([]DASTEndpoint, error)
	// CountDASTEndpoints returns all endpoints, and how many of ops (method, path) are among them.
	CountDASTEndpoints(ctx context.Context, targetID uuid.UUID, ops [][2]string) (total, seen int, err error)
}

// newVerificationToken: 160 random bits, base32.
func newVerificationToken() (string, error) {
	var b [20]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate verification token: %w", err)
	}
	return strings.ToLower(tokenB32.EncodeToString(b[:])), nil
}

func normalConfig(c dast.Config) dast.Config {
	for _, l := range []*[]string{&c.IncludePaths, &c.ExcludePaths, &c.Methods, &c.SeedPaths} {
		if *l == nil {
			*l = []string{}
		}
	}
	return c
}

func validDASTName(fe fieldErrors, name string) string {
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > maxDASTName || !validText(name) || strings.ContainsFunc(name, isControl) {
		fe.add("name", "must be 1-100 characters")
	}
	return name
}

func validDASTEnvironment(fe fieldErrors, env string) dast.Environment {
	if !slices.Contains(dast.Environments, dast.Environment(env)) {
		fe.add("environment", "must be production, staging or ephemeral")
	}
	return dast.Environment(env)
}

// dastConfig validates a config and returns it as stored.
func (s *Service) dastConfig(fe fieldErrors, c dast.Config) []byte {
	c = normalConfig(c)
	bad := c.Validate(s.cfg.DAST.Caps)
	for f, msg := range bad {
		fe.add("config."+f, msg)
	}
	raw, ok := storable(c, maxDASTConfig)
	if !ok && len(bad) == 0 {
		fe.add("config", "must be at most 64 KiB, without NUL characters")
	}
	return raw
}

// defaultDASTConfig is dast.DefaultConfig within the server's ceilings.
func (s *Service) defaultDASTConfig() dast.Config {
	c, m := dast.DefaultConfig(), s.cfg.DAST.Caps
	c.MaxRPS, c.MaxConnections = min(c.MaxRPS, m.RPS), min(c.MaxConnections, m.Connections)
	c.MaxRequests, c.MaxMinutes = min(c.MaxRequests, m.Requests), min(c.MaxMinutes, m.Minutes)
	return c
}

// dastSpec reads an uploaded API description and returns it as stored: what
// Warden rendered, never the text itself. It is the costliest check there is, so
// it is made only for someone allowed to save the result, holds no transaction,
// lock or database connection meanwhile (the caller checks everything again in
// its own transaction), and runs a few at a time, one per org so that no org
// keeps the others out: when those are taken, the caller hears it soon rather
// than waiting in line.
func (s *Service) dastSpec(ctx context.Context, a *Actor, fe fieldErrors, body string, allowed func(Repo) error) ([]byte, error) {
	if err := s.inOrg(ctx, a, allowed); err != nil {
		return nil, err
	}
	if body == "" || len(body) > apispec.MaxBody || !validText(body) {
		fe.add("api_spec", fmt.Sprintf("must be 1 to %d bytes of UTF-8 text", apispec.MaxBody))
		return nil, nil
	}
	wait, cancel := context.WithTimeout(ctx, specWait)
	defer cancel()
	// One small channel stays per org that ever uploaded a description.
	org, _ := s.specOrgs.LoadOrStore(a.OrgID, make(chan struct{}, 1))
	for _, slot := range []chan struct{}{org.(chan struct{}), s.specSlots} { // the org's first: waiting for it takes no other's
		select {
		case slot <- struct{}{}:
			defer func() { <-slot }()
		case <-wait.Done():
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return nil, rateLimited(5*time.Second, "the server is reading other API descriptions; try again in a few seconds")
		}
	}
	parse := s.cfg.DAST.ParseSpec
	if parse == nil {
		parse = apispec.Parse
	}
	api, problems := parse([]byte(body))
	if len(problems) > 0 || api == nil {
		var msgs []string
		for i, p := range problems {
			if i == maxSpecProblems {
				msgs = append(msgs, fmt.Sprintf("and %d more", len(problems)-i))
				break
			}
			if p.Line > 0 {
				msgs = append(msgs, fmt.Sprintf("line %d: %s", p.Line, p.Message))
			} else {
				msgs = append(msgs, p.Message)
			}
		}
		if msgs == nil {
			msgs = []string{"not an API description"}
		}
		fe.add("api_spec", strings.ToValidUTF8(strings.Join(msgs, "; "), ""))
		return nil, nil
	}
	raw, ok := storable(api, apispec.MaxStored)
	if !ok {
		fe.add("api_spec", "is too large once references are resolved")
		return nil, nil
	}
	return raw, nil
}

// DASTTargets lists a project's targets: the archived ones when archived is
// "true", else the others.
func (s *Service) DASTTargets(ctx context.Context, a *Actor, projectID uuid.UUID, archived string) (Items[DASTTarget], error) {
	out := Items[DASTTarget]{Items: []DASTTarget{}}
	if archived != "" && archived != "true" && archived != "false" {
		return out, errField("archived", "must be true or false")
	}
	err := s.inOrg(ctx, a, func(r Repo) error {
		if err := dastProject(ctx, r, a, projectID, rbac.ViewResults); err != nil {
			return err
		}
		list, err := r.DASTTargets(ctx, projectID, archived == "true", s.now())
		for _, t := range list {
			t.complete()
			out.Items = append(out.Items, t)
		}
		return err
	})
	return out, err
}

func (s *Service) DASTTarget(ctx context.Context, a *Actor, projectID, id uuid.UUID) (DASTTarget, error) {
	var out DASTTarget
	err := s.inOrg(ctx, a, func(r Repo) error {
		var err error
		out, err = s.dastTarget(ctx, r, a, projectID, id, rbac.ViewResults, false)
		out.complete()
		return err
	})
	return out, err
}

// reloadDASTTarget is what a change returns.
func (s *Service) reloadDASTTarget(ctx context.Context, r Repo, id uuid.UUID) (DASTTarget, error) {
	t, err := r.DASTTarget(ctx, id, s.now())
	t.complete()
	return t, err
}

// CreateDASTTarget adds a target. Its origin is fixed for good: another host is
// another target, so a verification can't be moved.
func (s *Service) CreateDASTTarget(ctx context.Context, a *Actor, projectID uuid.UUID, in CreateDASTTargetInput) (DASTTarget, error) {
	var out DASTTarget
	if err := s.dastEnabled(); err != nil {
		return out, err
	}
	fe := fieldErrors{}
	if !dastTargetKey.MatchString(in.Key) {
		fe.add("key", "must be 1-40 characters of a-z, 0-9 and -, not starting or ending with -")
	}
	name := validDASTName(fe, in.Name)
	origin, err := dast.ParseBaseURL(in.BaseURL)
	if err != nil {
		fe.add("base_url", err.Error())
	}
	env := validDASTEnvironment(fe, in.Environment)
	config := s.defaultDASTConfig()
	if in.Config != nil {
		config = *in.Config
	}
	var spec []byte
	rawConfig := s.dastConfig(fe, config)
	allowed := func(r Repo) error { return dastProject(ctx, r, a, projectID, rbac.ManageDASTTargets) }
	if in.APISpec != nil {
		if spec, err = s.dastSpec(ctx, a, fe, *in.APISpec, allowed); err != nil {
			return out, err
		}
	}
	err = s.inOrg(ctx, a, func(r Repo) error {
		if err := allowed(r); err != nil {
			return err
		}
		if err := fe.err(); err != nil {
			return err
		}
		if err := requireNotArchived(ctx, r, projectID); err != nil {
			return err
		}
		if err := dastTargetRoom(ctx, r, projectID, true); err != nil {
			return err
		}
		token, err := newVerificationToken()
		if err != nil {
			return err
		}
		id, now := ids.New(), s.now().UTC()
		err = r.InsertDASTTarget(ctx, NewDASTTarget{ID: id, OrgID: a.OrgID, ProjectID: projectID, CreatedBy: a.UserID, Key: in.Key,
			Name: name, BaseURL: origin.String(), Token: token, Environment: env, At: now})
		if errors.Is(err, ErrConflict) {
			return errConflict("this project already has a target with the key " + in.Key)
		}
		if err != nil {
			return err
		}
		if err := r.InsertDASTVersion(ctx, NewDASTVersion{ID: ids.New(), OrgID: a.OrgID, TargetID: id, CreatedBy: a.UserID,
			Version: 1, Environment: env, Config: rawConfig, Spec: spec, At: now}); err != nil {
			return err
		}
		if out, err = s.reloadDASTTarget(ctx, r, id); err != nil {
			return err
		}
		return s.audit(ctx, r, a, "dast.target_created", dastTargetRef, id.String(), map[string]any{
			"project_id": projectID.String(), "key": in.Key, "base_url": out.BaseURL, "environment": string(env),
		})
	})
	return out, err
}

func dastTargetRoom(ctx context.Context, r Repo, projectID uuid.UUID, adding bool) error {
	if err := r.LockDASTProject(ctx, projectID); err != nil {
		return err
	}
	active, all, err := r.CountDASTTargets(ctx, projectID)
	if err != nil {
		return err
	}
	if active >= maxDASTTargets {
		return errConflict(fmt.Sprintf("a project can have at most %d targets; archive one first", maxDASTTargets))
	}
	if adding && all >= maxDASTTargetsEver {
		return errConflict("this project has too many archived targets; use one of them again")
	}
	return nil
}

// bumpDASTVersion makes a version with the same config after any change of a
// credential, which may be a change of who signs in: an approval doesn't cover
// an account its approver wasn't asked about. The caller holds the target's lock.
func (s *Service) bumpDASTVersion(ctx context.Context, r Repo, a *Actor, t DASTTarget) (int, error) {
	config, ok := storable(normalConfig(t.Config), maxDASTConfig)
	if !ok {
		return 0, errors.New("stored target config doesn't encode")
	}
	t.Version++
	now := s.now().UTC()
	if err := r.InsertDASTVersion(ctx, NewDASTVersion{ID: ids.New(), OrgID: a.OrgID, TargetID: t.ID, CreatedBy: a.UserID,
		Version: t.Version, Environment: t.Environment, Config: config, KeepSpec: true, At: now}); err != nil {
		return 0, err
	}
	return t.Version, r.UpdateDASTTarget(ctx, t, now)
}

// UpdateDASTTarget renames or archives a target, or changes what scans of it
// do. The latter makes a new version, which voids the approval, and names the
// version it was made from so that two people can't overwrite each other.
func (s *Service) UpdateDASTTarget(ctx context.Context, a *Actor, projectID, id uuid.UUID, in UpdateDASTTargetInput) (DASTTarget, error) {
	var out DASTTarget
	if err := s.dastEnabled(); err != nil {
		return out, err
	}
	fe := fieldErrors{}
	versioned := in.Environment != nil || in.Config != nil || in.APISpec.Set
	if in.Name == nil && in.Archived == nil && !versioned {
		fe.add("body", "must change something")
	}
	if in.Name != nil {
		*in.Name = validDASTName(fe, *in.Name)
	}
	if in.Environment != nil {
		validDASTEnvironment(fe, *in.Environment)
	}
	if versioned && in.Version == nil {
		fe.add("version", "is required with config, environment or api_spec")
	}
	var rawConfig []byte
	if in.Config != nil {
		*in.Config = normalConfig(*in.Config)
		rawConfig = s.dastConfig(fe, *in.Config)
	}
	var spec []byte
	if in.APISpec.Value != nil {
		var err error
		if spec, err = s.dastSpec(ctx, a, fe, *in.APISpec.Value, func(r Repo) error {
			_, err := s.dastTarget(ctx, r, a, projectID, id, rbac.ManageDASTTargets, false)
			return err
		}); err != nil {
			return out, err
		}
	}
	err := s.inOrg(ctx, a, func(r Repo) error {
		// Before the target's lock: adding a target takes them in this order too.
		if in.Archived != nil && !*in.Archived {
			if err := dastProject(ctx, r, a, projectID, rbac.ManageDASTTargets); err != nil {
				return err
			}
			if err := r.LockDASTProject(ctx, projectID); err != nil {
				return err
			}
		}
		t, err := s.dastTarget(ctx, r, a, projectID, id, rbac.ManageDASTTargets, true)
		if err != nil {
			return err
		}
		if err := fe.err(); err != nil {
			return err
		}
		if in.Version != nil && *in.Version != t.Version {
			return errDASTVersionConflict()
		}
		now := s.now().UTC()
		var changed []string
		data := map[string]any{"key": t.Key}
		if in.Name != nil && *in.Name != t.Name {
			t.Name, changed = *in.Name, append(changed, "name")
		}
		newVersion := false
		if in.Environment != nil && dast.Environment(*in.Environment) != t.Environment {
			data["environment_from"], data["environment"] = string(t.Environment), *in.Environment
			t.Environment, changed, newVersion = dast.Environment(*in.Environment), append(changed, "environment"), true
		}
		if in.Config != nil && !reflect.DeepEqual(*in.Config, normalConfig(t.Config)) {
			creds, err := r.DASTCredentials(ctx, id)
			if err != nil {
				return err
			}
			for _, c := range creds {
				for _, p := range signInPaths(c.Config) {
					if dast.ExcludedPath(in.Config.ExcludePaths, p.path) {
						return errField("config.exclude_paths", "the actor "+c.Actor+" signs in at "+p.path+": change its credential first")
					}
				}
			}
			t.Config, changed, newVersion = *in.Config, append(changed, "config"), true
		}
		if in.APISpec.Value != nil || in.APISpec.Set && t.APISpec != nil {
			changed, newVersion = append(changed, "api_spec"), true
		}
		if newVersion {
			if rawConfig == nil {
				var ok bool
				if rawConfig, ok = storable(normalConfig(t.Config), maxDASTConfig); !ok {
					return errors.New("stored target config doesn't encode")
				}
			}
			t.Version++
			data["version"] = t.Version
			if err := r.InsertDASTVersion(ctx, NewDASTVersion{ID: ids.New(), OrgID: a.OrgID, TargetID: id, CreatedBy: a.UserID,
				Version: t.Version, Environment: t.Environment, Config: rawConfig, Spec: spec, KeepSpec: !in.APISpec.Set, At: now}); err != nil {
				return err
			}
		}
		if in.Archived != nil && *in.Archived != t.Archived {
			if !*in.Archived {
				if err := dastTargetRoom(ctx, r, projectID, false); err != nil {
					return err
				}
			}
			t.Archived, changed = *in.Archived, append(changed, "archived")
			data["archived"] = t.Archived
			if t.Archived {
				n, err := r.CancelDASTScans(ctx, DASTCancel{TargetID: &id, Running: true})
				if err != nil {
					return err
				}
				data["cancelled"] = n
			}
		}
		if len(changed) > 0 {
			data["changed"] = changed
			if err := r.UpdateDASTTarget(ctx, t, now); err != nil {
				return err
			}
			if err := s.audit(ctx, r, a, "dast.target_updated", dastTargetRef, id.String(), data); err != nil {
				return err
			}
		}
		out, err = s.reloadDASTTarget(ctx, r, id)
		return err
	})
	return out, err
}

// VerifyDASTTarget looks for the target's token, at most dastVerifiesPerHour
// times per target per hour: it makes Warden contact a host nobody has proved
// anything about. The attempt is audited (and counted) first; the lookup runs
// outside any transaction.
func (s *Service) VerifyDASTTarget(ctx context.Context, a *Actor, projectID, id uuid.UUID) (DASTTarget, error) {
	var t DASTTarget
	if err := s.dastEnabled(); err != nil {
		return t, err
	}
	err := s.inOrg(ctx, a, func(r Repo) error {
		var err error
		if t, err = s.dastTarget(ctx, r, a, projectID, id, rbac.ManageDASTTargets, true); err != nil {
			return err
		}
		if err := requireActiveTarget(ctx, r, t); err != nil {
			return err
		}
		if err := s.auditedAtMost(ctx, r, a, auditDASTTargetCheck, id, dastVerifiesPerHour,
			"this target was checked 20 times in the last hour; try again later"); err != nil {
			return err
		}
		return s.audit(ctx, r, a, auditDASTTargetCheck, dastTargetRef, id.String(), map[string]any{"key": t.Key, "base_url": t.BaseURL})
	})
	if err != nil {
		return DASTTarget{}, err
	}
	origin, err := dast.ParseBaseURL(t.BaseURL)
	if err != nil {
		return DASTTarget{}, fmt.Errorf("target %s: %w", id, err)
	}
	res := verify.Result{Error: verify.Unreachable}
	if s.cfg.DAST.Verifier != nil {
		if res, err = s.cfg.DAST.Verifier.Check(ctx, origin, t.Verification.Token, t.Config.AllowInvalidTLS); err != nil {
			return DASTTarget{}, fmt.Errorf("verify target %s: %w", id, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return DASTTarget{}, err // cut short: it says nothing about the host
	}
	if res.Method != verify.DNS && res.Method != verify.HTTP {
		res.Method = ""
		if !slices.Contains([]string{verify.NotFound, verify.Mismatch, verify.Blocked}, res.Error) {
			res.Error = verify.Unreachable
		}
	} else {
		res.Error = ""
	}
	var out DASTTarget
	err = s.inOrg(ctx, a, func(r Repo) error {
		if _, err := s.dastTarget(ctx, r, a, projectID, id, rbac.ManageDASTTargets, true); err != nil {
			return err
		}
		if err := r.RecordDASTVerification(ctx, id, res, s.now().UTC()); err != nil {
			return err
		}
		if out, err = s.reloadDASTTarget(ctx, r, id); err != nil {
			return err
		}
		switch {
		case res.Method != "" && !t.Verification.Verified:
			return s.audit(ctx, r, a, "dast.target_verified", dastTargetRef, id.String(), map[string]any{"key": t.Key, "base_url": t.BaseURL, "method": res.Method})
		case res.Method == "" && t.Verification.Verified:
			return s.audit(ctx, r, a, "dast.target_unverified", dastTargetRef, id.String(), map[string]any{"key": t.Key, "base_url": t.BaseURL, "error": res.Error})
		}
		return nil
	})
	return out, err
}

// maxDASTVersionPage: a version is up to a few hundred kilobytes, each with the
// target's whole scope and every actor's login.
const maxDASTVersionPage = 50

func (s *Service) DASTVersions(ctx context.Context, a *Actor, projectID, id uuid.UUID, pp PageParams) (Page[DASTTargetVersion], error) {
	var out Page[DASTTargetVersion]
	limit, err := pp.limit()
	if err != nil {
		return out, err
	}
	limit = min(limit, maxDASTVersionPage)
	var after *DASTVersionCursor
	if pp.Cursor != "" {
		after = &DASTVersionCursor{}
		if err := decodeCursor(pp.Cursor, after); err != nil {
			return out, err
		}
	}
	err = s.inOrg(ctx, a, func(r Repo) error {
		if _, err := s.dastTarget(ctx, r, a, projectID, id, rbac.ViewResults, false); err != nil {
			return err
		}
		role, err := projectAccess(ctx, r, a, projectID)
		if err != nil {
			return err
		}
		rows, err := r.DASTVersions(ctx, id, after, limit+1)
		if err != nil {
			return err
		}
		for i := range rows {
			rows[i].Config = normalConfig(rows[i].Config)
			if !seesDASTAccounts(a, role) {
				rows[i].Actors = withoutAccounts(rows[i].Actors)
			}
		}
		out.Items, out.NextCursor = page(rows, limit, func(v DASTTargetVersion) any { return DASTVersionCursor{Version: v.Version} })
		return nil
	})
	return out, err
}

// DASTEndpoints is the target's coverage: what the egress proxy saw answered,
// beside what the API description lists.
func (s *Service) DASTEndpoints(ctx context.Context, a *Actor, projectID, id uuid.UUID, pp PageParams) (DASTCoverage, error) {
	var out DASTCoverage
	limit, err := pp.limit()
	if err != nil {
		return out, err
	}
	var after *DASTEndpointCursor
	if pp.Cursor != "" {
		after = &DASTEndpointCursor{}
		if err := decodeCursor(pp.Cursor, after); err != nil {
			return out, err
		}
		if !validText(after.Path) || !validText(after.Method) {
			return out, errField("cursor", "invalid cursor")
		}
	}
	err = s.inOrg(ctx, a, func(r Repo) error {
		if _, err := s.dastTarget(ctx, r, a, projectID, id, rbac.ViewResults, false); err != nil {
			return err
		}
		spec, err := r.DASTSpec(ctx, id)
		if err != nil {
			return err
		}
		ops, described := [][2]string{}, map[[2]string]bool{}
		if spec != nil {
			for _, o := range spec.Operations {
				if op := [2]string{o.Method, o.Path}; !described[op] {
					described[op] = true
					ops = append(ops, op)
				}
			}
		}
		out.DescribedTotal = len(ops)
		if out.Total, out.DescribedSeen, err = r.CountDASTEndpoints(ctx, id, ops); err != nil {
			return err
		}
		rows, err := r.DASTEndpoints(ctx, id, after, limit+1)
		if err != nil {
			return err
		}
		for i, e := range rows {
			rows[i].Described = described[[2]string{e.Method, e.Path}]
		}
		out.Items, out.NextCursor = page(rows, limit, func(e DASTEndpoint) any { return DASTEndpointCursor{Path: e.Path, Method: e.Method} })
		return nil
	})
	return out, err
}

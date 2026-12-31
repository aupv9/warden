package servicetest

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/apispec"
	"github.com/aupv9/warden/backend/internal/dast/launch"
	"github.com/aupv9/warden/backend/internal/dast/verify"
	"github.com/aupv9/warden/backend/internal/ids"
	"github.com/aupv9/warden/backend/internal/service"
	"github.com/aupv9/warden/backend/internal/worker"
)

// Dynamic scans (00017_dast.sql). Whether a scan may start is launch's own
// decision on the fake's rows.

type dastState struct {
	paused    map[uuid.UUID]bool
	targets   map[uuid.UUID]dastTargetRow
	versions  map[uuid.UUID][]dastVersionRow // by target, in order
	approvals map[uuid.UUID]dastApprovalRow
	creds     map[uuid.UUID]service.DASTCredentialRecord
	endpoints map[uuid.UUID][]service.DASTEndpoint
	scans     map[uuid.UUID]DASTScanRow
	scenarios map[uuid.UUID][]string // by target: enabled, approved ones
	tests     []worker.TestDASTCredentialArgs
}

type dastTargetRow struct {
	service.NewDASTTarget
	Current    int
	Verified   verify.Result
	VerifiedAt *time.Time
	CheckedAt  *time.Time
	Archived   bool
	UpdatedAt  time.Time
}

type dastVersionRow struct {
	service.NewDASTVersion
	Actors []service.DASTActor
}

type dastApprovalRow struct {
	service.NewDASTApproval
	Status    string
	DecidedBy *uuid.UUID
	Note      *string
	DecidedAt *time.Time
}

// DASTScanRow is a dynamic scan as requested.
type DASTScanRow struct {
	launch.Request
	VersionID uuid.UUID
}

func (d dastState) clone() dastState {
	d.paused, d.targets, d.versions = maps.Clone(d.paused), maps.Clone(d.targets), maps.Clone(d.versions)
	d.approvals, d.creds, d.endpoints = maps.Clone(d.approvals), maps.Clone(d.creds), maps.Clone(d.endpoints)
	d.scans, d.scenarios, d.tests = maps.Clone(d.scans), maps.Clone(d.scenarios), slices.Clone(d.tests)
	return d
}

func put[K comparable, V any](m *map[K]V, k K, v V) {
	if *m == nil {
		*m = map[K]V{}
	}
	(*m)[k] = v
}

// DASTCredentialRow returns a credential as stored (any org).
func (f *Fake) DASTCredentialRow(id uuid.UUID) service.DASTCredentialRecord {
	return f.st.dast.creds[id]
}

// DASTScanRow returns how a dynamic scan was requested.
func (f *Fake) DASTScanRow(id uuid.UUID) DASTScanRow { return f.st.dast.scans[id] }

// DASTCredentialTests are the sign-in jobs enqueued.
func (f *Fake) DASTCredentialTests() []worker.TestDASTCredentialArgs {
	return slices.Clone(f.st.dast.tests)
}

// SetDASTScenarios sets the target's enabled scenarios with an approved version.
func (f *Fake) SetDASTScenarios(target uuid.UUID, keys ...string) {
	put(&f.st.dast.scenarios, target, keys)
}

// SetDASTEndpoints sets the target's coverage.
func (f *Fake) SetDASTEndpoints(target uuid.UUID, e ...service.DASTEndpoint) {
	put(&f.st.dast.endpoints, target, e)
}

// SetDASTVerified records a verification without a Verifier.
func (f *Fake) SetDASTVerified(target uuid.UUID) {
	t := f.st.dast.targets[target]
	now := f.Now
	t.Verified, t.VerifiedAt, t.CheckedAt = verify.Result{Method: verify.DNS}, &now, &now
	f.st.dast.targets[target] = t
}

func (f *Fake) dastTargetRow(id uuid.UUID) (dastTargetRow, bool) {
	t, ok := f.st.dast.targets[id]
	return t, ok && t.OrgID == f.org
}

func (f *Fake) DASTPaused(_ context.Context, orgID uuid.UUID) (bool, error) {
	if _, ok := f.st.Orgs[orgID]; !ok {
		return false, service.ErrNotFound
	}
	return f.st.dast.paused[orgID], f.fail("DASTPaused")
}

func (f *Fake) SetDASTPaused(_ context.Context, orgID uuid.UUID, paused bool) (bool, error) {
	if err := f.fail("SetDASTPaused"); err != nil {
		return false, err
	}
	was := f.st.dast.paused[orgID]
	put(&f.st.dast.paused, orgID, paused)
	return was != paused, nil
}

func (f *Fake) CancelDASTScans(_ context.Context, c service.DASTCancel) (int, error) {
	n := 0
	for id, d := range f.st.dast.scans {
		s := f.st.Scans[id]
		if s.OrgID != f.org || s.Status != "queued" && (!c.Running || s.Status != "running") ||
			c.TargetID != nil && d.TargetID != *c.TargetID || c.ActiveOnly && !d.Profile.Active() {
			continue
		}
		f.setScan(id, func(s *scanRow) {
			t := service.Time(f.Now)
			s.Status, s.FinishedAt = "cancelled", &t
			if c.Code != "" {
				s.ErrorCode = &c.Code
			}
		})
		n++
	}
	return n, f.fail("CancelDASTScans")
}

func (f *Fake) LockDASTProject(context.Context, uuid.UUID) error { return f.fail("LockDASTProject") }

func (f *Fake) CountDASTTargets(_ context.Context, projectID uuid.UUID) (active, all int, err error) {
	for _, t := range f.st.dast.targets {
		if t.OrgID == f.org && t.ProjectID == projectID {
			all++
			if !t.Archived {
				active++
			}
		}
	}
	return active, all, f.fail("CountDASTTargets")
}

func (f *Fake) InsertDASTTarget(_ context.Context, t service.NewDASTTarget) error {
	for _, o := range f.st.dast.targets {
		if o.ProjectID == t.ProjectID && o.Key == t.Key {
			return fmt.Errorf("%w: dast_target_key", service.ErrConflict)
		}
	}
	put(&f.st.dast.targets, t.ID, dastTargetRow{NewDASTTarget: t, Current: 1, UpdatedAt: t.At})
	return f.fail("InsertDASTTarget")
}

func (f *Fake) InsertDASTVersion(_ context.Context, v service.NewDASTVersion) error {
	list := f.st.dast.versions[v.TargetID]
	if v.Version != len(list)+1 {
		return fmt.Errorf("%w: dast_target_version_number", service.ErrConflict)
	}
	if v.KeepSpec && len(list) > 0 {
		v.Spec = list[len(list)-1].Spec
	}
	actors := []service.DASTActor{}
	for _, c := range f.st.dast.creds {
		if c.TargetID == v.TargetID {
			actors = append(actors, service.DASTActor{Name: c.Actor, Kind: c.Kind, IsDefault: c.IsDefault, Identity: c.Identity})
		}
	}
	slices.SortFunc(actors, func(a, b service.DASTActor) int { return strings.Compare(a.Name, b.Name) })
	put(&f.st.dast.versions, v.TargetID, append(slices.Clone(list), dastVersionRow{v, actors}))
	return f.fail("InsertDASTVersion")
}

func dastSpecSummary(raw []byte) (*service.DASTAPISpec, *apispec.API) {
	if raw == nil {
		return nil, nil
	}
	var api apispec.API
	if err := json.Unmarshal(raw, &api); err != nil {
		panic(err)
	}
	return &service.DASTAPISpec{Format: api.Format, Title: api.Title, Operations: len(api.Operations)}, &api
}

func timep(t *time.Time) *service.Time {
	if t == nil {
		return nil
	}
	return new(service.Time(*t))
}

func (f *Fake) DASTTarget(_ context.Context, id uuid.UUID, now time.Time) (service.DASTTarget, error) {
	if err := f.fail("DASTTarget"); err != nil {
		return service.DASTTarget{}, err
	}
	t, ok := f.dastTargetRow(id)
	if !ok {
		return service.DASTTarget{}, service.ErrNotFound
	}
	v := f.st.dast.versions[id][t.Current-1]
	out := service.DASTTarget{ID: id, OrgID: t.OrgID, ProjectID: t.ProjectID, Key: t.Key, Name: t.Name, BaseURL: t.BaseURL,
		Environment: t.Environment, Version: t.Current, VersionID: v.ID, Approval: "none", Archived: t.Archived,
		CreatedBy: f.ref(t.CreatedBy), CreatedAt: service.Time(t.At), UpdatedAt: service.Time(t.UpdatedAt)}
	if err := json.Unmarshal(v.Config, &out.Config); err != nil {
		return out, err
	}
	out.APISpec, _ = dastSpecSummary(v.Spec)
	out.Verification = service.DASTVerification{Verified: t.VerifiedAt != nil, VerifiedAt: timep(t.VerifiedAt), CheckedAt: timep(t.CheckedAt), Token: t.Token}
	if t.Verified.Method != "" {
		out.Verification.Method = &t.Verified.Method
	}
	if t.Verified.Error != "" {
		out.Verification.Error = &t.Verified.Error
	}
	rank := map[string]int{"none": 0, "expired": 1, "pending": 2, "approved": 3}
	for _, a := range f.st.dast.approvals {
		if a.VersionID != v.ID || a.Status != "approved" && a.Status != "pending" {
			continue
		}
		state, until := a.Status, timep(&a.ExpiresAt)
		if !a.ExpiresAt.After(now) {
			state = "expired"
			if a.Status == "pending" {
				continue
			}
		}
		if state == "pending" {
			until = nil
		}
		if rank[state] > rank[out.Approval] || state == out.Approval && until != nil && until.T().After(out.ApprovalExpiresAt.T()) {
			out.Approval, out.ApprovalExpiresAt = state, until
		}
	}
	for sid, d := range f.st.dast.scans {
		s := f.st.Scans[sid]
		if d.TargetID == id && (out.LastScan == nil || s.CreatedAt.T().After(out.LastScan.CreatedAt.T())) {
			out.LastScan = &service.DASTLastScan{ID: sid, Status: s.Status, Profile: d.Profile, CreatedAt: s.CreatedAt, FinishedAt: s.FinishedAt}
		}
	}
	for _, i := range f.st.Issues {
		if i.ProjectID == t.ProjectID && i.Target == dast.TargetName(t.Key) && active(i.Status) {
			out.OpenIssues++
		}
	}
	for _, c := range f.st.dast.creds {
		if c.TargetID == id {
			out.Actors = append(out.Actors, c.Actor)
		}
	}
	slices.Sort(out.Actors)
	return out, nil
}

func (f *Fake) DASTTargets(ctx context.Context, projectID uuid.UUID, archived bool, now time.Time) ([]service.DASTTarget, error) {
	var out []service.DASTTarget
	for id, t := range f.st.dast.targets {
		if t.OrgID == f.org && t.ProjectID == projectID && t.Archived == archived {
			x, err := f.DASTTarget(ctx, id, now)
			if err != nil {
				return nil, err
			}
			out = append(out, x)
		}
	}
	slices.SortFunc(out, func(a, b service.DASTTarget) int { return strings.Compare(a.Key, b.Key) })
	return out, f.fail("DASTTargets")
}

func (f *Fake) LockDASTTarget(_ context.Context, id uuid.UUID) error {
	if _, ok := f.dastTargetRow(id); !ok {
		return service.ErrNotFound
	}
	return f.fail("LockDASTTarget")
}

func (f *Fake) UpdateDASTTarget(_ context.Context, t service.DASTTarget, at time.Time) error {
	row, ok := f.dastTargetRow(t.ID)
	if ok {
		row.Name, row.Environment, row.Current, row.Archived, row.UpdatedAt = t.Name, t.Environment, t.Version, t.Archived, at
		f.st.dast.targets[t.ID] = row
	}
	return f.fail("UpdateDASTTarget")
}

func (f *Fake) RecordDASTVerification(_ context.Context, id uuid.UUID, res verify.Result, at time.Time) error {
	row, ok := f.dastTargetRow(id)
	if ok {
		row.Verified, row.CheckedAt, row.VerifiedAt = res, &at, nil
		if res.Method != "" {
			row.VerifiedAt = &at
		}
		f.st.dast.targets[id] = row
	}
	return f.fail("RecordDASTVerification")
}

func (f *Fake) DASTVersions(_ context.Context, targetID uuid.UUID, after *service.DASTVersionCursor, limit int) ([]service.DASTTargetVersion, error) {
	var out []service.DASTTargetVersion
	for _, v := range slices.Backward(f.st.dast.versions[targetID]) {
		if v.OrgID != f.org || after != nil && v.Version >= after.Version || len(out) == limit {
			continue
		}
		x := service.DASTTargetVersion{Version: v.Version, Actors: v.Actors, CreatedBy: f.ref(v.CreatedBy), CreatedAt: service.Time(v.At)}
		if err := json.Unmarshal(v.Config, &x.Config); err != nil {
			return nil, err
		}
		x.APISpec, _ = dastSpecSummary(v.Spec)
		out = append(out, x)
	}
	return out, f.fail("DASTVersions")
}

func (f *Fake) DASTSpec(_ context.Context, targetID uuid.UUID) (*apispec.API, error) {
	t, ok := f.dastTargetRow(targetID)
	if !ok {
		return nil, service.ErrNotFound
	}
	_, api := dastSpecSummary(f.st.dast.versions[targetID][t.Current-1].Spec)
	return api, f.fail("DASTSpec")
}

func (f *Fake) DASTEndpoints(_ context.Context, targetID uuid.UUID, after *service.DASTEndpointCursor, limit int) ([]service.DASTEndpoint, error) {
	less := func(a, b service.DASTEndpoint) int {
		return cmp.Or(strings.Compare(a.Path, b.Path), strings.Compare(a.Method, b.Method))
	}
	var out []service.DASTEndpoint
	for _, e := range slices.SortedFunc(slices.Values(f.st.dast.endpoints[targetID]), less) {
		if (after == nil || less(e, service.DASTEndpoint{Path: after.Path, Method: after.Method}) > 0) && len(out) < limit {
			out = append(out, e)
		}
	}
	return out, f.fail("DASTEndpoints")
}

func (f *Fake) CountDASTEndpoints(_ context.Context, targetID uuid.UUID, ops [][2]string) (total, seen int, err error) {
	for _, e := range f.st.dast.endpoints[targetID] {
		total++
		if slices.Contains(ops, [2]string{e.Method, e.Path}) {
			seen++
		}
	}
	return total, seen, f.fail("CountDASTEndpoints")
}

func (f *Fake) dastApproval(a dastApprovalRow, now time.Time) service.DASTApproval {
	t := f.st.dast.targets[a.TargetID]
	version, actors := 0, []service.DASTActor(nil)
	for _, v := range f.st.dast.versions[a.TargetID] {
		if v.ID == a.VersionID {
			version, actors = v.Version, v.Actors
		}
	}
	out := service.DASTApproval{ID: a.ID, Version: version, Current: version == t.Current, Actors: actors, Reason: a.Reason, Window: a.Window, Status: a.Status,
		Target:      service.DASTApprovalTarget{ID: t.ID, ProjectID: t.ProjectID, Key: t.Key, Name: t.Name, BaseURL: t.BaseURL, Environment: t.Environment},
		RequestedBy: f.ref(a.RequestedBy), DecidedBy: f.refp(a.DecidedBy), Note: a.Note,
		ExpiresAt: service.Time(a.ExpiresAt), DecidedAt: timep(a.DecidedAt), CreatedAt: service.Time(a.CreatedAt)}
	if (a.Status == "pending" || a.Status == "approved") && !a.ExpiresAt.After(now) {
		out.Status = "expired"
	}
	return out
}

func (f *Fake) CountPendingDASTApprovals(_ context.Context, v service.Visibility, now time.Time) (int, error) {
	n := 0
	for _, a := range f.st.dast.approvals {
		if x := f.dastApproval(a, now); a.OrgID == f.org && x.Status == "pending" && x.Current &&
			!f.st.dast.targets[a.TargetID].Archived && f.visible(v, x.Target.ProjectID) {
			n++
		}
	}
	return n, f.fail("CountPendingDASTApprovals")
}

func (f *Fake) DASTApprovals(_ context.Context, q service.DASTApprovalQuery) ([]service.DASTApproval, error) {
	newest := func(a, b service.DASTApproval) int {
		return cmp.Or(b.CreatedAt.T().Compare(a.CreatedAt.T()), strings.Compare(b.ID.String(), a.ID.String()))
	}
	var out []service.DASTApproval
	for _, a := range f.st.dast.approvals {
		x := f.dastApproval(a, q.Now)
		if a.OrgID != f.org || !f.visibleArchived(q.Vis, x.Target.ProjectID, true) || q.TargetID != nil && a.TargetID != *q.TargetID ||
			q.Status != "" && q.Status != x.Status ||
			q.After != nil && newest(x, service.DASTApproval{ID: q.After.ID, CreatedAt: service.Time(q.After.CreatedAt)}) <= 0 {
			continue
		}
		out = append(out, x)
	}
	slices.SortFunc(out, newest)
	return out[:min(len(out), q.Limit)], f.fail("DASTApprovals")
}

func (f *Fake) DASTApproval(_ context.Context, id uuid.UUID, now time.Time) (service.DASTApproval, error) {
	a, ok := f.st.dast.approvals[id]
	if !ok || a.OrgID != f.org {
		return service.DASTApproval{}, service.ErrNotFound
	}
	return f.dastApproval(a, now), f.fail("DASTApproval")
}

func (f *Fake) InsertDASTApproval(_ context.Context, a service.NewDASTApproval) error {
	put(&f.st.dast.approvals, a.ID, dastApprovalRow{NewDASTApproval: a, Status: "pending"})
	return f.fail("InsertDASTApproval")
}

func (f *Fake) DecideDASTApproval(_ context.Context, d service.DASTDecision) error {
	a := f.st.dast.approvals[d.ID]
	if d.Status != "revoked" && d.DecidedBy == a.RequestedBy {
		return fmt.Errorf("dast_approval_check: decided by the requester")
	}
	a.Status, a.DecidedBy, a.Note, a.DecidedAt = d.Status, &d.DecidedBy, d.Note, &d.At
	f.st.dast.approvals[d.ID] = a
	return f.fail("DecideDASTApproval")
}

func (f *Fake) DASTCredentials(_ context.Context, targetID uuid.UUID) ([]service.DASTCredential, error) {
	var out []service.DASTCredential
	for _, c := range f.st.dast.creds {
		if c.OrgID == f.org && c.TargetID == targetID {
			c.CreatedBy = f.ref(c.CreatedBy.ID)
			out = append(out, c.DASTCredential)
		}
	}
	slices.SortFunc(out, func(a, b service.DASTCredential) int {
		return cmp.Or(a.CreatedAt.T().Compare(b.CreatedAt.T()), strings.Compare(a.ID.String(), b.ID.String()))
	})
	return out, f.fail("DASTCredentials")
}

// oneDefault is the dast_credential_default index.
func (f *Fake) oneDefault(c service.DASTCredentialRecord) error {
	for _, o := range f.st.dast.creds {
		if o.TargetID == c.TargetID && o.ID != c.ID && (o.IsDefault && c.IsDefault || o.Actor == c.Actor) {
			return fmt.Errorf("%w: dast_credential", service.ErrConflict)
		}
	}
	return nil
}

func (f *Fake) InsertDASTCredential(_ context.Context, c service.DASTCredentialRecord) error {
	if err := f.oneDefault(c); err != nil {
		return err
	}
	put(&f.st.dast.creds, c.ID, c)
	return f.fail("InsertDASTCredential")
}

func (f *Fake) UpdateDASTCredential(_ context.Context, c service.DASTCredentialRecord) error {
	old, ok := f.st.dast.creds[c.ID]
	if !ok || old.OrgID != f.org {
		return nil
	}
	old.IsDefault, old.Kind, old.Config, old.UpdatedAt = c.IsDefault, c.Kind, c.Config, c.UpdatedAt
	if c.SecretEnc != nil {
		old.SecretEnc, old.KeyID, old.Identity, old.LastError = c.SecretEnc, c.KeyID, c.Identity, nil
	}
	if err := f.oneDefault(old); err != nil {
		return err
	}
	f.st.dast.creds[c.ID] = old
	return f.fail("UpdateDASTCredential")
}

func (f *Fake) DeleteDASTCredential(_ context.Context, id uuid.UUID) error {
	if f.st.dast.creds[id].OrgID == f.org {
		delete(f.st.dast.creds, id)
	}
	return f.fail("DeleteDASTCredential")
}

func (f *Fake) ClearDefaultDASTCredential(_ context.Context, targetID uuid.UUID) error {
	for id, c := range f.st.dast.creds {
		if c.TargetID == targetID && c.OrgID == f.org {
			c.IsDefault = false
			f.st.dast.creds[id] = c
		}
	}
	return f.fail("ClearDefaultDASTCredential")
}

func (f *Fake) EnqueueDASTCredentialTest(_ context.Context, orgID, id uuid.UUID) error {
	f.st.dast.tests = append(f.st.dast.tests, worker.TestDASTCredentialArgs{OrgID: orgID, CredentialID: id})
	return f.fail("EnqueueDASTCredentialTest")
}

func (f *Fake) CreateDASTScan(ctx context.Context, r launch.Request) (uuid.UUID, error) {
	if err := f.fail("CreateDASTScan"); err != nil {
		return uuid.Nil, err
	}
	t, err := f.DASTTarget(ctx, r.TargetID, r.Now)
	if err != nil {
		return uuid.Nil, &launch.Error{Code: launch.ErrNotFound}
	}
	st := launch.State{Paused: f.st.dast.paused[f.org], ProjectArchived: f.st.Projects[t.ProjectID].Archived, TargetArchived: t.Archived,
		Verified: t.Verification.Verified, Environment: t.Environment, HasSpec: t.APISpec != nil, HasAuthCheck: t.Config.AuthCheck != nil,
		HasCredentials: len(t.Actors) > 0, Scenarios: f.st.dast.scenarios[t.ID]}
	for _, a := range f.st.dast.approvals {
		if a.VersionID == t.VersionID && a.Status == "approved" {
			st.Approvals = append(st.Approvals, launch.Approval{Window: a.Window, ExpiresAt: a.ExpiresAt})
		}
	}
	keys, retest := r.ScenarioKeys, ""
	if r.RetestIssueID != nil {
		i := f.st.Issues[*r.RetestIssueID]
		if retest = i.Tool; retest == dast.ToolScenario {
			keys = []string{strings.TrimPrefix(i.RuleID, dast.ScenarioRulePrefix)}
		}
	}
	if _, err := st.Decide(r.Profile, keys, r.Now); err != nil {
		return uuid.Nil, err
	}
	if t.LastScan != nil && (t.LastScan.Status == "queued" || t.LastScan.Status == "running") {
		return uuid.Nil, &launch.Error{Code: launch.ErrRunning}
	}
	origin, err := dast.ParseBaseURL(t.BaseURL)
	if err != nil {
		return uuid.Nil, err
	}
	id, now := ids.New(), service.Time(f.tick())
	f.st.Scans[id] = scanRow{CreatedByID: r.UserID, ViaToken: r.TokenID, Scan: service.Scan{ID: id, OrgID: f.org, ProjectID: t.ProjectID,
		Status: "queued", FileName: t.Key, Tools: launch.Tools(r.Profile, origin, retest), CreatedAt: now, QueuedAt: &now,
		Kind: dast.Kind, Target: dast.TargetName(t.Key)}}
	put(&f.st.dast.scans, id, DASTScanRow{Request: r, VersionID: t.VersionID})
	return id, nil
}

func (f *Fake) DASTRetest(_ context.Context, issueID uuid.UUID) (service.DASTRetest, error) {
	i := f.st.Issues[issueID]
	for id, t := range f.st.dast.targets {
		if t.OrgID == f.org && t.ProjectID == i.ProjectID && dast.TargetName(t.Key) == i.Target {
			out := service.DASTRetest{TargetID: id, Profile: dast.Passive}
			if i.Tool == dast.ToolScenario {
				out.Profile = dast.Scenario
			}
			return out, f.fail("DASTRetest")
		}
	}
	return service.DASTRetest{}, service.ErrNotFound
}

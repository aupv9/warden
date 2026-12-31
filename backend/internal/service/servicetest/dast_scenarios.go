package servicetest

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/apispec"
	"github.com/aupv9/warden/backend/internal/dast/scenario"
	"github.com/aupv9/warden/backend/internal/domain/severity"
	"github.com/aupv9/warden/backend/internal/ids"
	"github.com/aupv9/warden/backend/internal/service"
)

// ScenarioTargetRow is what scenarios and schedules read of a dast_target.
type ScenarioTargetRow struct {
	service.ScenarioTarget
	OrgID uuid.UUID
	API   *apispec.API
}

type scenarioRow struct {
	service.DASTScenario
	Deleted bool
}

type scenarioVersionRow struct {
	service.DASTScenarioVersion
	ScenarioID uuid.UUID
}

type dastScenarioState struct {
	Targets   map[uuid.UUID]ScenarioTargetRow
	Scenarios map[uuid.UUID]scenarioRow
	Versions  []scenarioVersionRow
	Schedules map[uuid.UUID]service.DASTSchedule
}

func (s dastScenarioState) clone() dastScenarioState {
	return dastScenarioState{Targets: maps.Clone(s.Targets), Scenarios: maps.Clone(s.Scenarios), Versions: slices.Clone(s.Versions),
		Schedules: maps.Clone(s.Schedules)}
}

// AddScenarioTarget adds a staging target with a credential for each of actors.
func (f *Fake) AddScenarioTarget(project uuid.UUID, key string, actors ...string) uuid.UUID {
	id := ids.New()
	if f.st.dastScen.Targets == nil {
		f.st.dastScen.Targets = map[uuid.UUID]ScenarioTargetRow{}
	}
	slices.Sort(actors)
	f.st.dastScen.Targets[id] = ScenarioTargetRow{OrgID: f.st.Projects[project].OrgID,
		ScenarioTarget: service.ScenarioTarget{ID: id, ProjectID: project, Key: key, Environment: dast.Staging, Actors: actors, Config: dast.DefaultConfig()}}
	return id
}

func (f *Fake) SetScenarioTarget(id uuid.UUID, fn func(*ScenarioTargetRow)) {
	t := f.st.dastScen.Targets[id]
	fn(&t)
	f.st.dastScen.Targets[id] = t
}

// AddDASTScan adds a finished scan of target with summary (nil: none).
func (f *Fake) AddDASTScan(target, by uuid.UUID, status string, profile dast.Profile, summary *dast.Summary) uuid.UUID {
	t := f.st.dastScen.Targets[target]
	id := f.AddScan(t.ProjectID, by, status, 0)
	at := service.Time(f.tick())
	f.setScan(id, func(s *scanRow) {
		s.Kind, s.Target, s.Tools, s.FileName, s.ObjectKey, s.SHA256 = service.KindDast, dast.TargetName(t.Key), dast.ProfileTools(profile), "", "", ""
		s.FinishedAt = &at
		s.Dast = &service.ScanDast{TargetID: target, TargetKey: t.Key, TargetName: t.Key, BaseURL: "https://" + t.Key + ".example.com",
			Version: 1, Profile: string(profile), Summary: summary}
	})
	return id
}

func (f *Fake) ScenarioTarget(_ context.Context, projectID, targetID uuid.UUID) (service.ScenarioTarget, error) {
	if err := f.fail("ScenarioTarget"); err != nil {
		return service.ScenarioTarget{}, err
	}
	t, ok := f.st.dastScen.Targets[targetID]
	if !ok || t.OrgID != f.org || t.ProjectID != projectID {
		return service.ScenarioTarget{}, service.ErrNotFound
	}
	return t.ScenarioTarget, nil
}

func (f *Fake) ScenarioAPISpec(_ context.Context, targetID uuid.UUID) (*apispec.API, error) {
	return f.st.dastScen.Targets[targetID].API, f.fail("ScenarioAPISpec")
}

func (f *Fake) LockScenarioTarget(context.Context, uuid.UUID) error {
	return f.fail("LockScenarioTarget")
}

func (f *Fake) scenarioOut(r scenarioRow) service.DASTScenario {
	out := r.DASTScenario
	out.CreatedBy, out.VersionCreatedBy = f.ref(out.CreatedBy.ID), f.ref(out.VersionCreatedBy.ID)
	out.ApprovedBy, out.ApprovedAt = nil, nil
	for _, v := range f.st.dastScen.Versions {
		if v.ScenarioID == r.ID && v.Version == r.Version {
			out.ApprovedAt = v.ApprovedAt
			if v.ApprovedBy != nil {
				out.ApprovedBy = f.refp(&v.ApprovedBy.ID)
			}
		}
	}
	return out
}

func (f *Fake) DASTScenarios(_ context.Context, targetID uuid.UUID) ([]service.DASTScenario, error) {
	if err := f.fail("DASTScenarios"); err != nil {
		return nil, err
	}
	var out []service.DASTScenario
	for _, r := range f.st.dastScen.Scenarios {
		if r.OrgID == f.org && r.TargetID == targetID && !r.Deleted {
			out = append(out, f.scenarioOut(r))
		}
	}
	slices.SortFunc(out, func(a, b service.DASTScenario) int { return cmp.Compare(a.Key, b.Key) })
	return out, nil
}

func (f *Fake) DASTScenario(_ context.Context, targetID, id uuid.UUID) (service.DASTScenario, error) {
	if err := f.fail("DASTScenario"); err != nil {
		return service.DASTScenario{}, err
	}
	r, ok := f.st.dastScen.Scenarios[id]
	if !ok || r.OrgID != f.org || r.TargetID != targetID || r.Deleted {
		return service.DASTScenario{}, service.ErrNotFound
	}
	return f.scenarioOut(r), nil
}

func (f *Fake) appendScenarioVersion(s service.DASTScenario) {
	f.st.dastScen.Versions = append(f.st.dastScen.Versions, scenarioVersionRow{ScenarioID: s.ID, DASTScenarioVersion: service.DASTScenarioVersion{
		Version: s.Version, Body: s.Body, SHA256: s.SHA256, CreatedBy: s.VersionCreatedBy, CreatedAt: s.UpdatedAt}})
}

func (f *Fake) InsertDASTScenario(_ context.Context, s service.DASTScenario) error {
	if err := f.fail("InsertDASTScenario"); err != nil {
		return err
	}
	if s.OrgID != f.org {
		return errRLS
	}
	for _, r := range f.st.dastScen.Scenarios {
		if r.TargetID == s.TargetID && r.Key == s.Key && !r.Deleted {
			return service.ErrConflict
		}
	}
	if f.st.dastScen.Scenarios == nil {
		f.st.dastScen.Scenarios = map[uuid.UUID]scenarioRow{}
	}
	f.st.dastScen.Scenarios[s.ID] = scenarioRow{DASTScenario: s}
	f.appendScenarioVersion(s)
	return nil
}

func (f *Fake) UpdateDASTScenario(_ context.Context, s service.DASTScenario, newVersion bool) error {
	if err := f.fail("UpdateDASTScenario"); err != nil {
		return err
	}
	f.st.dastScen.Scenarios[s.ID] = scenarioRow{DASTScenario: s}
	if newVersion {
		f.appendScenarioVersion(s)
	}
	return nil
}

func (f *Fake) ApproveDASTScenario(_ context.Context, id uuid.UUID, version int, by uuid.UUID, at time.Time) error {
	if err := f.fail("ApproveDASTScenario"); err != nil {
		return err
	}
	for i, v := range f.st.dastScen.Versions {
		if v.ScenarioID == id && v.Version == version {
			t := service.Time(at)
			f.st.dastScen.Versions[i].ApprovedBy, f.st.dastScen.Versions[i].ApprovedAt = &service.UserRef{ID: by}, &t
		}
	}
	return nil
}

func (f *Fake) DeleteDASTScenario(_ context.Context, id uuid.UUID, _ time.Time) error {
	if err := f.fail("DeleteDASTScenario"); err != nil {
		return err
	}
	r := f.st.dastScen.Scenarios[id]
	r.Deleted = true
	f.st.dastScen.Scenarios[id] = r
	return nil
}

func (f *Fake) DASTScenarioVersions(_ context.Context, id uuid.UUID, before, limit int) ([]service.DASTScenarioVersion, error) {
	if err := f.fail("DASTScenarioVersions"); err != nil {
		return nil, err
	}
	var out []service.DASTScenarioVersion
	for i := len(f.st.dastScen.Versions) - 1; i >= 0 && len(out) < limit; i-- {
		v := f.st.dastScen.Versions[i]
		if v.ScenarioID != id || before != 0 && v.Version >= before {
			continue
		}
		x := v.DASTScenarioVersion
		x.CreatedBy = f.ref(x.CreatedBy.ID)
		if x.ApprovedBy != nil {
			x.ApprovedBy = f.refp(&x.ApprovedBy.ID)
		}
		out = append(out, x)
	}
	return out, nil
}

func (f *Fake) DASTScenarioRuns(_ context.Context, _, targetID uuid.UUID) (map[string]service.ScenarioRun, error) {
	if err := f.fail("DASTScenarioRuns"); err != nil {
		return nil, err
	}
	out := map[string]service.ScenarioRun{}
	for _, s := range f.st.Scans {
		if s.Dast == nil || s.Dast.TargetID != targetID || s.FinishedAt == nil || s.Dast.Summary == nil {
			continue
		}
		for _, o := range s.Dast.Summary.Scenarios {
			if prev, ok := out[o.Key]; !ok || prev.At.T().Before(s.FinishedAt.T()) {
				out[o.Key] = service.ScenarioRun{Result: string(o.Result), At: *s.FinishedAt}
			}
		}
	}
	return out, nil
}

// Schedules.

func (f *Fake) DASTSchedules(_ context.Context, targetID uuid.UUID) ([]service.DASTSchedule, error) {
	if err := f.fail("DASTSchedules"); err != nil {
		return nil, err
	}
	var out []service.DASTSchedule
	for _, s := range f.st.dastScen.Schedules {
		if s.OrgID == f.org && s.TargetID == targetID {
			s.CreatedBy = f.ref(s.CreatedBy.ID)
			out = append(out, s)
		}
	}
	slices.SortFunc(out, func(a, b service.DASTSchedule) int { return cmp.Compare(a.ID.String(), b.ID.String()) })
	return out, nil
}

func (f *Fake) DASTSchedule(_ context.Context, targetID, id uuid.UUID) (service.DASTSchedule, error) {
	if err := f.fail("DASTSchedule"); err != nil {
		return service.DASTSchedule{}, err
	}
	s, ok := f.st.dastScen.Schedules[id]
	if !ok || s.OrgID != f.org || s.TargetID != targetID {
		return service.DASTSchedule{}, service.ErrNotFound
	}
	s.CreatedBy = f.ref(s.CreatedBy.ID)
	return s, nil
}

func (f *Fake) InsertDASTSchedule(_ context.Context, s service.DASTSchedule) error {
	if err := f.fail("InsertDASTSchedule"); err != nil {
		return err
	}
	if s.OrgID != f.org {
		return errRLS
	}
	if f.st.dastScen.Schedules == nil {
		f.st.dastScen.Schedules = map[uuid.UUID]service.DASTSchedule{}
	}
	f.st.dastScen.Schedules[s.ID] = s
	return nil
}

func (f *Fake) UpdateDASTSchedule(_ context.Context, s service.DASTSchedule, _ time.Time) error {
	if err := f.fail("UpdateDASTSchedule"); err != nil {
		return err
	}
	f.st.dastScen.Schedules[s.ID] = s
	return nil
}

func (f *Fake) DeleteDASTSchedule(_ context.Context, id uuid.UUID) error {
	if err := f.fail("DeleteDASTSchedule"); err != nil {
		return err
	}
	delete(f.st.dastScen.Schedules, id)
	return nil
}

// RelatedIssues has the store's rules.
func (f *Fake) RelatedIssues(_ context.Context, q service.RelatedQuery) ([]service.RelatedIssue, error) {
	if err := f.fail("RelatedIssues"); err != nil {
		return nil, err
	}
	var out []service.RelatedIssue
	for id, i := range f.st.Issues {
		if i.OrgID != f.org || i.ProjectID != q.ProjectID || dast.IsTool(i.Tool) || !active(i.Status) ||
			!slices.ContainsFunc(i.CWE, func(c string) bool { return slices.Contains(q.CWE, c) }) {
			continue
		}
		s := f.summary(id, f.Now)
		x := service.RelatedIssue{ID: id, Key: s.Key, Title: s.Title, Tool: s.Tool, Severity: s.Severity, Status: s.Status, Reason: service.RelatedCWE}
		for _, r := range q.Routes {
			if i.Snippet != nil && strings.Contains(*i.Snippet, r) || i.FilePath != nil && strings.Contains(*i.FilePath, r) {
				x.Reason = service.RelatedRoute
			}
		}
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b service.RelatedIssue) int {
		return cmp.Or(cmp.Compare(b.Reason, a.Reason), cmp.Compare(sevRank[a.Severity], sevRank[b.Severity]), cmp.Compare(a.Key, b.Key))
	})
	return out[:min(len(out), q.Limit)], nil
}

// ParseScenario stands in for scenario.Parse: "id", "title", "severity",
// "actors", "methods" and "paths" lines, "bad" for a problem, comments dropped.
func ParseScenario(body []byte) (scenario.Info, []scenario.Problem) {
	info := scenario.Info{Severity: severity.High}
	var problems []scenario.Problem
	var lines []string
	for n, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line == "bad" {
			problems = append(problems, scenario.Problem{Line: n + 1, Column: 1, Message: "bad line"})
		}
		if k, v, ok := strings.Cut(line, ":"); ok {
			v = strings.TrimSpace(v)
			switch k {
			case "id":
				info.Key, info.Title = v, cmp.Or(info.Title, v)
			case "title":
				info.Title = v
			case "severity":
				info.Severity = severity.Severity(v)
			case "actors":
				info.Actors = strings.Fields(v)
			case "methods":
				info.Methods = strings.Fields(v)
			case "paths":
				info.Paths = strings.Fields(v)
			}
		}
		lines = append(lines, line)
	}
	if info.Key == "" {
		problems = append(problems, scenario.Problem{Message: "the scenario has no id"})
	}
	if len(problems) > 0 {
		return scenario.Info{}, problems
	}
	info.Canonical = []byte(strings.Join(lines, "\n") + "\n")
	return info, nil
}

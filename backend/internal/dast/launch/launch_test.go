package launch

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/aupv9/warden/backend/internal/dast"
)

var now = time.Date(2026, 10, 26, 12, 0, 0, 0, time.UTC) // a Monday

func code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

func ready() State {
	return State{Verified: true, Environment: dast.Staging, HasSpec: true, HasAuthCheck: true, HasCredentials: true, Scenarios: []string{"a", "b"},
		Approvals: []Approval{{ExpiresAt: now.Add(48 * time.Hour)}}}
}

func TestDecide(t *testing.T) {
	window := func(days []int, start, end string) *dast.Window {
		return &dast.Window{Days: days, Start: start, End: end, Timezone: "UTC"}
	}
	for name, c := range map[string]struct {
		change  func(*State)
		profile dast.Profile
		keys    []string
		code    string
		until   time.Time
	}{
		"passive needs no approval":    {change: func(s *State) { s.Approvals = nil }, profile: dast.Passive},
		"active":                       {profile: dast.Full, until: now.Add(48 * time.Hour)},
		"archived target":              {change: func(s *State) { s.TargetArchived = true }, profile: dast.Passive, code: ErrNotFound},
		"archived project":             {change: func(s *State) { s.ProjectArchived = true }, profile: dast.Passive, code: ErrProjectArchived},
		"paused stops passive too":     {change: func(s *State) { s.Paused = true }, profile: dast.Passive, code: dast.ErrPaused},
		"unverified stops passive too": {change: func(s *State) { s.Verified = false }, profile: dast.Passive, code: dast.ErrNotVerified},
		"no approval":                  {change: func(s *State) { s.Approvals = nil }, profile: dast.API, code: dast.ErrNotApproved},
		"approval ends now":            {change: func(s *State) { s.Approvals[0].ExpiresAt = now }, profile: dast.Full, code: dast.ErrNotApproved},
		"no scenario on production": {change: func(s *State) { s.Environment = dast.Production }, profile: dast.Scenario,
			code: ErrEnvironment},
		"production needs a window": {change: func(s *State) { s.Environment = dast.Production }, profile: dast.Full, code: dast.ErrNotApproved},
		"production in its window": {change: func(s *State) {
			s.Environment, s.Approvals[0].Window = dast.Production, window([]int{1}, "10:00", "14:00")
		}, profile: dast.Full, until: now.Add(2 * time.Hour)},
		"outside the window": {change: func(s *State) { s.Approvals[0].Window = window([]int{2}, "10:00", "14:00") }, profile: dast.Full, code: dast.ErrOutsideWindow},
		"the approval ends before the window": {change: func(s *State) {
			s.Approvals[0] = Approval{Window: window([]int{1}, "10:00", "14:00"), ExpiresAt: now.Add(time.Hour)}
		}, profile: dast.Full, until: now.Add(time.Hour)},
		"the longest of several": {change: func(s *State) {
			s.Approvals = []Approval{{Window: window([]int{2}, "10:00", "14:00"), ExpiresAt: now.Add(99 * time.Hour)}, {ExpiresAt: now.Add(time.Hour)}, {ExpiresAt: now.Add(3 * time.Hour)}}
		}, profile: dast.Full, until: now.Add(3 * time.Hour)},
		"api without a description": {change: func(s *State) { s.HasSpec = false }, profile: dast.API, code: ErrNoSpec},
		"no auth check":             {change: func(s *State) { s.HasAuthCheck = false }, profile: dast.Passive, code: ErrNoAuthCheck},
		"no auth check, no actors":  {change: func(s *State) { s.HasAuthCheck, s.HasCredentials = false, false }, profile: dast.Passive},
		"no scenarios":              {change: func(s *State) { s.Scenarios = nil }, profile: dast.Scenario, code: ErrNoScenario},
		"chosen scenario":           {profile: dast.Scenario, keys: []string{"b"}, until: now.Add(48 * time.Hour)},
		"unknown scenario":          {profile: dast.Scenario, keys: []string{"b", "c"}, code: ErrNoScenario},
	} {
		s := ready()
		if c.change != nil {
			c.change(&s)
		}
		g, err := s.Decide(c.profile, c.keys, now)
		if code(err) != c.code || !g.Until.Equal(c.until) {
			t.Errorf("%s: %v %q", name, g.Until, code(err))
		}
	}
}

func TestTools(t *testing.T) {
	plain, tls := dast.Origin{Scheme: "http", Host: "a.example", Port: 80}, dast.Origin{Scheme: "https", Host: "a.example", Port: 443}
	all := dast.ProfileTools(dast.Full)
	if got := Tools(dast.Full, tls, ""); !slices.Equal(got, all) {
		t.Error(got)
	}
	if got := Tools(dast.Full, plain, ""); slices.Contains(got, dast.ToolTLS) || len(got) != len(all)-1 {
		t.Error(got)
	}
	if got := Tools(dast.Full, tls, dast.ToolZAP); !slices.Equal(got, []string{dast.ToolZAP}) {
		t.Error(got)
	}
	if !slices.Contains(dast.ProfileTools(dast.Full), dast.ToolTLS) {
		t.Error("ProfileTools' slice was changed")
	}
}

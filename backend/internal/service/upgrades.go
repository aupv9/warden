package service

import (
	"context"
	"slices"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/domain/ecosystem"
	"github.com/aupv9/warden/backend/internal/domain/rbac"
	"github.com/aupv9/warden/backend/internal/domain/upgrade"
)

const (
	// maxUpgrades and maxUpgradeIssues bound GET …/upgrades, which has no pagination.
	maxUpgrades      = 200
	maxUpgradeIssues = 50
)

// UpgradeRepo is the upgrade part of Repo.
type UpgradeRepo interface {
	// ProjectUpgrades groups a project's active vulnerability issues by
	// package, most severe first.
	ProjectUpgrades(ctx context.Context, projectID uuid.UUID, limit, issues int) ([]UpgradeGroup, error)
}

// Upgrade is one vulnerable package of a project and the version that fixes
// all of its fixable vulnerabilities.
type Upgrade struct {
	PackageName    string `json:"package_name"`
	PackageVersion string `json:"package_version"`
	FilePath       string `json:"file_path"`
	Target         string `json:"target"`
	// Dependency, DependencyPath and Reachability are the issues' own. For an
	// indirect package, the path's first entry is the dependency to upgrade.
	Dependency     *string  `json:"dependency"`
	DependencyPath []string `json:"dependency_path"`
	Reachability   *string  `json:"reachability"`
	// RecommendedVersion: see upgrade.Recommend; nil when there is no fix or
	// no version is certain. Never one OSV lists as malicious.
	RecommendedVersion *string        `json:"recommended_version"`
	KEV                bool           `json:"kev"`
	Open               SeverityCounts `json:"open"`
	// IssueIDs: the most severe first, at most maxUpgradeIssues.
	IssueIDs []uuid.UUID `json:"issue_ids"`
}

// UpgradeGroup is an Upgrade before its version is chosen.
type UpgradeGroup struct {
	Upgrade
	// Ecosystem is the component inventory's, "" when the package isn't in it.
	Ecosystem string
	// FixedVersions: the distinct fixed versions of the group's issues.
	FixedVersions []string
	// AllMalicious and MaliciousVersions: what OSV's malicious-package
	// advisories say about the package.
	AllMalicious      bool
	MaliciousVersions []string
}

type Upgrades struct {
	Items []Upgrade `json:"items"`
}

// Upgrades lists what to upgrade in a project, for whoever can view its
// issues. It only reads: nothing here changes an issue.
func (s *Service) Upgrades(ctx context.Context, a *Actor, projectID uuid.UUID) (Upgrades, error) {
	out := Upgrades{Items: []Upgrade{}}
	err := s.inOrg(ctx, a, func(r Repo) error {
		role, err := projectAccess(ctx, r, a, projectID)
		if err != nil {
			return err
		}
		if !rbac.Can(rbac.ViewResults, a.OrgRole, role, false) {
			return errForbidden()
		}
		groups, err := r.ProjectUpgrades(ctx, projectID, maxUpgrades, maxUpgradeIssues)
		if err != nil {
			return err
		}
		for _, g := range groups {
			out.Items = append(out.Items, g.resolve())
		}
		return nil
	})
	return out, err
}

func (g UpgradeGroup) resolve() Upgrade {
	u := g.Upgrade
	if u.DependencyPath == nil {
		u.DependencyPath = []string{}
	}
	if u.IssueIDs == nil {
		u.IssueIDs = []uuid.UUID{}
	}
	if g.AllMalicious || g.Ecosystem == "" {
		return u
	}
	malicious := func(v string) bool {
		return slices.ContainsFunc(g.MaliciousVersions, func(m string) bool {
			// Compared as versions too: 1.0 and 1.0.0 may be the same release.
			c, ok := ecosystem.Compare(g.Ecosystem, v, m)
			return (ok && c == 0) || ecosystem.MatchVersion(g.Ecosystem, v) == m
		})
	}
	if v, ok := upgrade.Recommend(g.Ecosystem, g.PackageVersion, g.FixedVersions, malicious); ok {
		u.RecommendedVersion = &v
	}
	return u
}

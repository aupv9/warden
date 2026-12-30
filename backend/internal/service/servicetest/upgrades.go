package servicetest

import (
	"context"
	"slices"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/service"
)

// SetUpgrades sets the groups ProjectUpgrades returns for a project. The
// grouping itself is SQL; the integration tests cover it.
func (f *Fake) SetUpgrades(project uuid.UUID, groups ...service.UpgradeGroup) {
	f.upgrades = map[uuid.UUID][]service.UpgradeGroup{project: groups}
}

func (f *Fake) ProjectUpgrades(_ context.Context, projectID uuid.UUID, limit, _ int) ([]service.UpgradeGroup, error) {
	if err := f.fail("ProjectUpgrades"); err != nil {
		return nil, err
	}
	g := f.upgrades[projectID]
	return slices.Clone(g[:min(len(g), limit)]), nil
}

// matchDependency: the dependency and reachability filters.
func matchDependency(q service.IssueQuery, i IssueRow) bool {
	return (q.Dependency == "" || q.Dependency == i.Dependency) && (q.Reachability == "" || q.Reachability == i.Reachability)
}

package store

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/aupv9/warden/backend/internal/domain/ecosystem"
	"github.com/aupv9/warden/backend/internal/service"
)

// upgradesSQL groups the project's active vulnerability issues by package and
// place, then looks the package up in the inventory for its ecosystem (an
// issue doesn't store it; the same place first, since a scanned image's
// language packages may have another path there) and in OSV's malicious
// packages. direct sorts before indirect and imported before not_imported, so
// min keeps the more urgent value should a group's issues differ.
var upgradesSQL = `WITH g AS (
		SELECT i.project_id, i.package_name, i.package_version, i.file_path, i.target,
			min(i.dependency) AS dependency, min(i.dependency_path) AS dependency_path, min(i.reachability) AS reachability,
			bool_or(` + kevExists + `) AS kev,
			count(*) FILTER (WHERE i.severity = 'critical') AS critical, count(*) FILTER (WHERE i.severity = 'high') AS high,
			count(*) FILTER (WHERE i.severity = 'medium') AS medium, count(*) FILTER (WHERE i.severity = 'low') AS low,
			count(*) FILTER (WHERE i.severity = 'info') AS info,
			(array_agg(i.id ORDER BY i.severity, i.id))[1:$3] AS issue_ids,
			coalesce(array_agg(DISTINCT i.fixed_version) FILTER (WHERE i.fixed_version <> ''), '{}') AS fixed
		FROM issue i
		WHERE i.project_id = $1 AND i.tool = 'trivy' AND i.status IN ` + activeStatuses + ` AND i.package_name <> ''
			AND NOT ` + licenseRule + ` AND NOT ` + maliciousRule + `
		GROUP BY 1, 2, 3, 4, 5
		ORDER BY critical DESC, high DESC, medium DESC, low DESC, info DESC, kev DESC, 2, 3, 4, 5
		LIMIT $2)
	SELECT g.package_name, coalesce(g.package_version, ''), coalesce(g.file_path, ''), g.target,
		g.dependency, coalesce(g.dependency_path, '{}'), g.reachability, g.kev, g.critical, g.high, g.medium, g.low, g.info, g.issue_ids,
		coalesce(c.ecosystem, ''), g.fixed, coalesce(m.all_versions, false), coalesce(m.versions, '{}')
	FROM g
	LEFT JOIN LATERAL (SELECT c.ecosystem, c.match_name FROM component c
		WHERE c.project_id = g.project_id AND c.target = g.target AND c.version = g.package_version
			AND c.match_name = ` + ecosystem.MatchNameSQL(`c.ecosystem`, `g.package_name`) + `
		ORDER BY (c.path = g.file_path) DESC, c.ecosystem LIMIT 1) c ON true
	LEFT JOIN LATERAL (SELECT bool_or(m.all_versions) AS all_versions, array_agg(DISTINCT v) FILTER (WHERE v IS NOT NULL) AS versions
		FROM malicious_package m LEFT JOIN LATERAL unnest(m.versions) v ON true
		WHERE m.ecosystem = c.ecosystem AND m.match_name = c.match_name) m ON true
	ORDER BY g.critical DESC, g.high DESC, g.medium DESC, g.low DESC, g.info DESC, g.kev DESC,
		g.package_name, g.package_version, g.file_path, g.target`

func (r *Repo) ProjectUpgrades(ctx context.Context, projectID uuid.UUID, limit, issues int) ([]service.UpgradeGroup, error) {
	rows, _ := r.tx.Query(ctx, upgradesSQL, projectID, limit, issues)
	return collect(rows, func(row pgx.CollectableRow) (service.UpgradeGroup, error) {
		var g service.UpgradeGroup
		err := row.Scan(&g.PackageName, &g.PackageVersion, &g.FilePath, &g.Target,
			&g.Dependency, &g.DependencyPath, &g.Reachability, &g.KEV, &g.Open.Critical, &g.Open.High, &g.Open.Medium, &g.Open.Low, &g.Open.Info,
			&g.IssueIDs, &g.Ecosystem, &g.FixedVersions, &g.AllMalicious, &g.MaliciousVersions)
		return g, err
	})
}

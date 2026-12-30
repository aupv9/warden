-- Scan quality (v0.8 wave 2): what a scan covered, and how far to trust a finding.
--
-- * scan.coverage: what was scanned and what was left out (domain/coverage's
--   Report), set when the scan finishes. NULL for older scans and for kinds
--   that have none.
-- * issue.confidence: how likely the rule is right, from the rule's metadata.
--   NULL when the tool gives none.
-- * issue.data_flow: the path from source to sink of a taint finding, as
--   [{kind, file_path, line}]. Locations only, never code: nothing outside
--   Gitleaks' sandbox redacts source lines.
-- * issue.dependency and dependency_path: whether the project asks for the
--   vulnerable package itself, and the chain of packages that brings it in.
-- * issue.reachability: whether the project's code imports the package. It
--   only ranks: like KEV and EPSS it never changes severity, status or SLA.

-- +goose Up
ALTER TABLE scan
  ADD COLUMN coverage jsonb CHECK (jsonb_typeof(coverage) = 'object');
ALTER TABLE issue
  ADD COLUMN confidence      text CHECK (confidence IN ('high', 'medium', 'low')),
  ADD COLUMN data_flow       jsonb CHECK (jsonb_typeof(data_flow) = 'array'),
  ADD COLUMN dependency      text CHECK (dependency IN ('direct', 'indirect')),
  ADD COLUMN dependency_path text[] CHECK (cardinality(dependency_path) <= 32),
  ADD COLUMN reachability    text CHECK (reachability IN ('imported', 'not_imported'));

-- +goose Down
ALTER TABLE issue DROP COLUMN reachability, DROP COLUMN dependency_path, DROP COLUMN dependency,
  DROP COLUMN data_flow, DROP COLUMN confidence;
ALTER TABLE scan DROP COLUMN coverage;

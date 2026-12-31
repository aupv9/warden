-- One flaw is one issue, and where its code is.
--
-- * issue.code_context: whether the code is the application's own or a test,
--   somebody else's or generated (domain/codecontext). It labels, filters and
--   ranks; it never changes severity, status or SLA. NULL until the next scan
--   sees the issue, and reads as app.
-- * issue.also_rules: the other rules that report the same flaw (scan/flaw).
-- * issue.rule_fingerprints: {rule: fingerprint} of every finding the issue
--   stands for, rule_id's included; how it is found again. NULL when rule_id
--   and fingerprint say it all.
-- * issue.duplicate_of: set on an issue that was closed because another one
--   stands for its flaw. Its status is fixed, which the previous release knows.

-- +goose Up
ALTER TABLE issue
  ADD COLUMN code_context      text CHECK (code_context IN ('app', 'test', 'vendored', 'generated')),
  ADD COLUMN also_rules        text[],
  ADD COLUMN rule_fingerprints jsonb CHECK (jsonb_typeof(rule_fingerprints) = 'object'),
  ADD COLUMN duplicate_of      uuid REFERENCES issue(id) ON DELETE SET NULL CHECK (duplicate_of <> id);
CREATE INDEX issue_duplicate_of ON issue (duplicate_of) WHERE duplicate_of IS NOT NULL;

-- +goose Down
DROP INDEX issue_duplicate_of;
ALTER TABLE issue DROP COLUMN duplicate_of, DROP COLUMN rule_fingerprints, DROP COLUMN also_rules, DROP COLUMN code_context;

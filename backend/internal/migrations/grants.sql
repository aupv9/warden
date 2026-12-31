-- Applied after every migration run (idempotent), so tables added by later
-- migrations and by River are covered. warden_app gets DML only; it can't touch
-- migration bookkeeping, and audit_log is append-only for it.
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'warden_app') THEN
    GRANT USAGE ON SCHEMA public TO warden_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO warden_app;
    GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO warden_app;
    REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM warden_app;
    REVOKE ALL ON goose_db_version FROM warden_app;
    -- Read-only, for the schema gate: the API and worker compare the version
    -- with the one they embed (migrations.Current).
    GRANT SELECT ON goose_db_version TO warden_app;
    REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON river_migration FROM warden_app;
    -- API tokens are never deleted (scans reference them), and the app may only
    -- revoke them or record their use, not change their hash, scopes or expiry.
    REVOKE UPDATE, DELETE, TRUNCATE ON api_token FROM warden_app;
    GRANT UPDATE (last_used_at, revoked_at) ON api_token TO warden_app;
    -- Token lookup before the org is known (see 00003_api_tokens.sql).
    GRANT EXECUTE ON FUNCTION warden_lookup_token(text) TO warden_app;
    -- The outbox and notifications are only ever appended and marked
    -- (dispatched, read, emailed); the app never deletes them. Old rows are
    -- pruned only through this function (see 00013_notification_retention.sql).
    REVOKE DELETE, TRUNCATE ON outbox_event, notification FROM warden_app;
    GRANT EXECUTE ON FUNCTION warden_prune_notifications(timestamptz, timestamptz, int) TO warden_app;
    -- Org scan rules are soft-deleted, and their versions are only ever
    -- appended: what a past scan ran stays readable (00014_scan_rules.sql).
    REVOKE DELETE, TRUNCATE ON scan_rule FROM warden_app;
    REVOKE UPDATE, DELETE, TRUNCATE ON scan_rule_version FROM warden_app;
    -- A registry credential's host, org and creator are fixed: the app may
    -- change the credential itself and record its last use (00015_registry_pulls.sql).
    REVOKE UPDATE, TRUNCATE ON registry_credential FROM warden_app;
    GRANT UPDATE (username, password_enc, key_id, updated_at, last_used_at, last_error) ON registry_credential TO warden_app;
    -- Dynamic scans (00017_dast.sql). A target's origin, project and token are
    -- fixed; versions are append-only (a scenario version may only be
    -- approved); approvals change only by their decision; nothing a past scan
    -- refers to is deleted.
    REVOKE UPDATE, DELETE, TRUNCATE ON dast_target FROM warden_app;
    GRANT UPDATE (name, environment, current_version, verified_method, verified_at, verify_checked_at, verify_error,
      archived_at, updated_at) ON dast_target TO warden_app;
    REVOKE UPDATE, DELETE, TRUNCATE ON dast_target_version FROM warden_app;
    REVOKE UPDATE, DELETE, TRUNCATE ON dast_approval FROM warden_app;
    GRANT UPDATE (status, decided_by, decided_at, note) ON dast_approval TO warden_app;
    REVOKE UPDATE, TRUNCATE ON dast_credential FROM warden_app;
    GRANT UPDATE (is_default, kind, config, identity, secret_enc, secret_set_at, key_id, updated_at, last_used_at, last_error) ON dast_credential TO warden_app;
    REVOKE UPDATE, DELETE, TRUNCATE ON dast_scenario FROM warden_app;
    GRANT UPDATE (title, severity, enabled, current_version, updated_at, deleted_at) ON dast_scenario TO warden_app;
    REVOKE UPDATE, DELETE, TRUNCATE ON dast_scenario_version FROM warden_app;
    GRANT UPDATE (approved_by, approved_at) ON dast_scenario_version TO warden_app;
  END IF;
END $$;

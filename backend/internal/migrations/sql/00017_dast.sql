-- Dynamic scans (DAST): Warden sends requests to a running application.
--
-- * dast_target is one origin (scheme, host, port) of a project. base_url never
--   changes: another host is another target, so a verification can't be moved.
--   Nothing is sent to a target before the org has proved it controls the host
--   (a DNS TXT record, or a file under /.well-known), checked again before
--   every scan. environment decides what may run: production needs an approval
--   with a time window for active profiles, and never runs scenarios.
-- * dast_target_version is what a scan runs with (paths, methods, limits, the
--   re-rendered API description, and as whom: actors is what dast_credential
--   held then, without secrets). Append-only: scans and approvals name a version,
--   so changing the scope or any credential voids the approval. That is so for
--   every new secret: only the target knows whose it is.
-- * dast_approval lets the active profiles (api, full, scenario) run on one
--   version until it expires (180 days at most, like a risk acceptance). The
--   decider differs from the requester, here and in the service.
-- * dast_credential is an actor Warden signs in as: secrets sealed under
--   secrets.key like a webhook's (secretbox), config holds nothing secret.
--   identity is the user name or client id when that is plainly a name and not
--   perhaps a key, else NULL. It informs those who manage the target or approve
--   its scans, who alone see it, and decides nothing.
--   Only the egress proxy ever gets them, never a scanner.
-- * dast_scenario(_version): business rules as data (internal/dast/scenario).
--   Versions are append-only but for their approval, by someone who didn't
--   write them; scenarios are soft-deleted.
-- * dast_endpoint is the coverage inventory: what the egress proxy saw answered.
-- * scan.heartbeat_at: a running dynamic scan stamps it; one that stops is
--   failed by a sweep, never retried (an active scan has side effects).
-- * issue.http_*: where a dynamic finding is. tool is zap, nuclei, scenario or
--   tls, and the target '(dast) <key>': parentheses never occur in an image
--   repository, so no other scan can match or fix these issues.

-- +goose Up
ALTER TABLE organization ADD COLUMN dast_paused boolean NOT NULL DEFAULT false;

CREATE TABLE dast_target (
  id                 uuid PRIMARY KEY,
  org_id             uuid NOT NULL REFERENCES organization(id),
  project_id         uuid NOT NULL REFERENCES project(id),
  key                text NOT NULL CHECK (key ~ '^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$'),
  name               text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  base_url           text NOT NULL CHECK (length(base_url) <= 512 AND base_url ~ '^https?://[^/?#@\\[:space:]]+$'),
  environment        text NOT NULL CHECK (environment IN ('production', 'staging', 'ephemeral')),
  current_version    int NOT NULL DEFAULT 1 CHECK (current_version >= 1),
  -- Published by the org to prove control; not a secret.
  verification_token text NOT NULL CHECK (verification_token ~ '^[a-z2-7]{32}$'),
  verified_method    text CHECK (verified_method IN ('dns', 'http')),
  verified_at        timestamptz,
  verify_checked_at  timestamptz,
  verify_error       text CHECK (verify_error IN ('not_found', 'mismatch', 'unreachable', 'blocked')),
  archived_at        timestamptz,
  created_by         uuid NOT NULL REFERENCES app_user(id),
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT dast_target_key UNIQUE (project_id, key),
  CONSTRAINT dast_target_verified CHECK ((verified_at IS NULL) = (verified_method IS NULL))
);

CREATE TABLE dast_target_version (
  id         uuid PRIMARY KEY,
  org_id     uuid NOT NULL REFERENCES organization(id),
  target_id  uuid NOT NULL REFERENCES dast_target(id),
  version    int NOT NULL CHECK (version >= 1),
  config     jsonb NOT NULL CHECK (jsonb_typeof(config) = 'object' AND octet_length(config::text) <= 65536),
  -- The API description Warden rendered from the uploaded one (dast/apispec).
  api_spec   jsonb CHECK (octet_length(api_spec::text) <= 4194304),
  -- So that approvers see that it was replaced, whatever its title says.
  api_spec_sha256 text CHECK (api_spec_sha256 ~ '^[0-9a-f]{64}$'),
  -- The target's when the version was made.
  environment text NOT NULL CHECK (environment IN ('production', 'staging', 'ephemeral')),
  -- [{"name":"alice","kind":"login","is_default":true,"identity":"alice@shop.example","secret_set_at":"2026-01-31T10:00:00Z",
  --   "login":{"path":"/login","fields":[{"name":"email","value":"username"},{"name":"tenant","value":"fixed"}]}}]
  -- At most 20 of them, each with 21 login fields named in 128 bytes.
  actors     jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(actors) = 'array' AND octet_length(actors::text) <= 262144),
  created_by uuid NOT NULL REFERENCES app_user(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT dast_target_version_number UNIQUE (target_id, version),
  CONSTRAINT dast_target_version_spec CHECK ((api_spec IS NULL) = (api_spec_sha256 IS NULL))
);

CREATE TABLE dast_approval (
  id           uuid PRIMARY KEY,
  org_id       uuid NOT NULL REFERENCES organization(id),
  target_id    uuid NOT NULL REFERENCES dast_target(id),
  version_id   uuid NOT NULL REFERENCES dast_target_version(id),
  reason       text NOT NULL CHECK (length(reason) BETWEEN 20 AND 2000),
  -- {"days":[1..7],"start":"22:00","end":"04:00","timezone":"Asia/Ho_Chi_Minh"}; NULL: any time.
  scan_window  jsonb CHECK (jsonb_typeof(scan_window) = 'object' AND octet_length(scan_window::text) <= 1024),
  status       text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected', 'revoked')),
  requested_by uuid NOT NULL REFERENCES app_user(id),
  decided_by   uuid REFERENCES app_user(id),
  note         text CHECK (length(note) <= 2000),
  created_at   timestamptz NOT NULL DEFAULT now(),
  decided_at   timestamptz,
  expires_at   timestamptz NOT NULL,
  CHECK (expires_at <= created_at + interval '180 days'),
  CHECK (status = 'revoked' OR decided_by IS NULL OR decided_by <> requested_by),
  CHECK ((status = 'pending') = (decided_by IS NULL) AND (decided_by IS NULL) = (decided_at IS NULL))
);
CREATE INDEX ON dast_approval (target_id, created_at DESC);
CREATE INDEX ON dast_approval (org_id) WHERE status = 'pending';

CREATE TABLE dast_credential (
  id              uuid PRIMARY KEY,
  org_id          uuid NOT NULL REFERENCES organization(id),
  target_id       uuid NOT NULL REFERENCES dast_target(id),
  actor           text NOT NULL CHECK (actor ~ '^[a-z][a-z0-9_]{0,31}$'),
  is_default      boolean NOT NULL DEFAULT false,
  kind            text NOT NULL CHECK (kind IN ('header', 'bearer', 'basic', 'cookie', 'oauth2_client_credentials', 'login')),
  config          jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(config) = 'object' AND octet_length(config::text) <= 16384),
  identity        text CHECK (length(identity) BETWEEN 1 AND 512),
  secret_enc      bytea NOT NULL CHECK (octet_length(secret_enc) BETWEEN 1 AND 65536),
  key_id          text NOT NULL CHECK (key_id ~ '^[a-z0-9_-]{1,32}$'),
  secret_set_at   timestamptz NOT NULL DEFAULT now(),
  created_by      uuid NOT NULL REFERENCES app_user(id),
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  last_used_at    timestamptz,
  last_error      text CHECK (last_error IN ('auth_failed', 'auth_lost', 'unreachable', 'blocked')),
  CONSTRAINT dast_credential_actor UNIQUE (target_id, actor),
  CONSTRAINT dast_credential_identity CHECK (identity IS NULL OR kind IN ('basic', 'login', 'oauth2_client_credentials'))
);
CREATE UNIQUE INDEX dast_credential_default ON dast_credential (target_id) WHERE is_default;

CREATE TABLE dast_schedule (
  id           uuid PRIMARY KEY,
  org_id       uuid NOT NULL REFERENCES organization(id),
  target_id    uuid NOT NULL REFERENCES dast_target(id),
  profile      text NOT NULL CHECK (profile IN ('passive', 'api', 'full', 'scenario')),
  weekdays     int[] NOT NULL CHECK (cardinality(weekdays) BETWEEN 1 AND 7 AND weekdays <@ ARRAY[1,2,3,4,5,6,7]),
  time_of_day  text NOT NULL CHECK (time_of_day ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'),
  timezone     text NOT NULL CHECK (length(timezone) BETWEEN 1 AND 64),
  enabled      boolean NOT NULL DEFAULT true,
  next_run_at  timestamptz NOT NULL,
  last_run_at  timestamptz,
  last_scan_id uuid REFERENCES scan(id),
  -- Why the last run didn't start (an API error code), NULL when it did.
  last_error   text CHECK (length(last_error) <= 64),
  created_by   uuid NOT NULL REFERENCES app_user(id),
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON dast_schedule (next_run_at) WHERE enabled;

CREATE TABLE dast_scenario (
  id              uuid PRIMARY KEY,
  org_id          uuid NOT NULL REFERENCES organization(id),
  target_id       uuid NOT NULL REFERENCES dast_target(id),
  key             text NOT NULL CHECK (key ~ '^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$'),
  title           text NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
  severity        severity NOT NULL,
  enabled         boolean NOT NULL DEFAULT true,
  current_version int NOT NULL DEFAULT 1 CHECK (current_version >= 1),
  created_by      uuid NOT NULL REFERENCES app_user(id),
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  deleted_at      timestamptz
);
CREATE UNIQUE INDEX dast_scenario_key ON dast_scenario (target_id, key) WHERE deleted_at IS NULL;

CREATE TABLE dast_scenario_version (
  id          uuid PRIMARY KEY,
  org_id      uuid NOT NULL REFERENCES organization(id),
  scenario_id uuid NOT NULL REFERENCES dast_scenario(id),
  version     int NOT NULL CHECK (version >= 1),
  -- What Warden rendered from the parsed scenario, never the text as sent.
  body        text NOT NULL CHECK (octet_length(body) BETWEEN 1 AND 65536),
  sha256      text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  created_by  uuid NOT NULL REFERENCES app_user(id),
  created_at  timestamptz NOT NULL DEFAULT now(),
  approved_by uuid REFERENCES app_user(id),
  approved_at timestamptz,
  CONSTRAINT dast_scenario_version_number UNIQUE (scenario_id, version),
  CHECK ((approved_by IS NULL) = (approved_at IS NULL)),
  CHECK (approved_by IS NULL OR approved_by <> created_by)
);

ALTER TABLE scan DROP CONSTRAINT scan_kind_check;
ALTER TABLE scan
  ADD CONSTRAINT scan_kind_check CHECK (kind IN ('source', 'image', 'history', 'import', 'dast')),
  ADD COLUMN dast_target_id  uuid REFERENCES dast_target(id),
  ADD COLUMN dast_version_id uuid REFERENCES dast_target_version(id),
  ADD COLUMN dast_profile    text CHECK (dast_profile IN ('passive', 'api', 'full', 'scenario')),
  -- A retest runs only this issue's rule on its endpoint.
  ADD COLUMN dast_retest_issue_id uuid REFERENCES issue(id),
  -- dast.Summary, set when the scan finishes.
  ADD COLUMN dast_summary    jsonb CHECK (jsonb_typeof(dast_summary) = 'object' AND octet_length(dast_summary::text) <= 65536),
  ADD COLUMN heartbeat_at    timestamptz,
  ADD CONSTRAINT scan_dast_fields CHECK (
    (kind = 'dast') = (dast_target_id IS NOT NULL) AND
    (dast_target_id IS NULL) = (dast_version_id IS NULL) AND
    (dast_target_id IS NULL) = (dast_profile IS NULL) AND
    (kind = 'dast' OR (dast_retest_issue_id IS NULL AND dast_summary IS NULL AND heartbeat_at IS NULL))),
  ADD CONSTRAINT scan_dast_target CHECK ((kind = 'dast') = (target LIKE '(dast) %')),
  ADD CONSTRAINT scan_dast_tools CHECK (CASE WHEN kind = 'dast' THEN tools <@ '{zap,nuclei,scenario,tls}'
                                             ELSE NOT (tools && '{zap,nuclei,scenario,tls}') END);
-- One dynamic scan per target at a time, however it was started.
CREATE UNIQUE INDEX scan_dast_active ON scan (dast_target_id) WHERE kind = 'dast' AND status IN ('queued', 'running');

CREATE TABLE dast_endpoint (
  org_id        uuid NOT NULL REFERENCES organization(id),
  target_id     uuid NOT NULL REFERENCES dast_target(id),
  method        text NOT NULL CHECK (method ~ '^[A-Z]{1,16}$'),
  path          text NOT NULL CHECK (length(path) BETWEEN 1 AND 1024),
  last_status   int NOT NULL CHECK (last_status BETWEEN 0 AND 999),
  requests      bigint NOT NULL CHECK (requests >= 0),
  last_scan_id  uuid NOT NULL REFERENCES scan(id),
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (target_id, method, path)
);

ALTER TABLE issue
  ADD COLUMN http_method    text CHECK (http_method ~ '^[A-Z]{1,16}$'),
  ADD COLUMN http_path      text CHECK (length(http_path) BETWEEN 1 AND 1024),
  ADD COLUMN http_param     text CHECK (length(http_param) <= 256),
  ADD COLUMN http_url_count int CHECK (http_url_count >= 1),
  ADD COLUMN confidence     text CHECK (confidence IN ('high', 'medium', 'low')),
  -- dast.Evidence, screened by Gitleaks before it is stored.
  ADD COLUMN http_evidence  jsonb CHECK (jsonb_typeof(http_evidence) = 'object' AND octet_length(http_evidence::text) <= 65536),
  ADD CONSTRAINT issue_dast_tool CHECK ((tool IN ('zap', 'nuclei', 'scenario', 'tls')) = (target LIKE '(dast) %')),
  ADD CONSTRAINT issue_dast_http CHECK (
    (target LIKE '(dast) %') = (http_method IS NOT NULL) AND
    (http_method IS NULL) = (http_path IS NULL) AND
    (http_method IS NULL) = (confidence IS NULL) AND
    (http_method IS NOT NULL OR (http_param IS NULL AND http_url_count IS NULL AND http_evidence IS NULL)));

ALTER TABLE api_token DROP CONSTRAINT api_token_scopes;
ALTER TABLE api_token ADD CONSTRAINT api_token_scopes
  CHECK (cardinality(scopes) >= 1 AND scopes <@ ARRAY['scan:write','issues:read','dast:run']::text[]);

ALTER TABLE dast_target ENABLE ROW LEVEL SECURITY;
ALTER TABLE dast_target FORCE ROW LEVEL SECURITY;
CREATE POLICY org_isolation ON dast_target USING (org_id = nullif(current_setting('app.org_id', true), '')::uuid) WITH CHECK (org_id = nullif(current_setting('app.org_id', true), '')::uuid);
ALTER TABLE dast_target_version ENABLE ROW LEVEL SECURITY;
ALTER TABLE dast_target_version FORCE ROW LEVEL SECURITY;
CREATE POLICY org_isolation ON dast_target_version USING (org_id = nullif(current_setting('app.org_id', true), '')::uuid) WITH CHECK (org_id = nullif(current_setting('app.org_id', true), '')::uuid);
ALTER TABLE dast_approval ENABLE ROW LEVEL SECURITY;
ALTER TABLE dast_approval FORCE ROW LEVEL SECURITY;
CREATE POLICY org_isolation ON dast_approval USING (org_id = nullif(current_setting('app.org_id', true), '')::uuid) WITH CHECK (org_id = nullif(current_setting('app.org_id', true), '')::uuid);
ALTER TABLE dast_credential ENABLE ROW LEVEL SECURITY;
ALTER TABLE dast_credential FORCE ROW LEVEL SECURITY;
CREATE POLICY org_isolation ON dast_credential USING (org_id = nullif(current_setting('app.org_id', true), '')::uuid) WITH CHECK (org_id = nullif(current_setting('app.org_id', true), '')::uuid);
ALTER TABLE dast_schedule ENABLE ROW LEVEL SECURITY;
ALTER TABLE dast_schedule FORCE ROW LEVEL SECURITY;
CREATE POLICY org_isolation ON dast_schedule USING (org_id = nullif(current_setting('app.org_id', true), '')::uuid) WITH CHECK (org_id = nullif(current_setting('app.org_id', true), '')::uuid);
ALTER TABLE dast_scenario ENABLE ROW LEVEL SECURITY;
ALTER TABLE dast_scenario FORCE ROW LEVEL SECURITY;
CREATE POLICY org_isolation ON dast_scenario USING (org_id = nullif(current_setting('app.org_id', true), '')::uuid) WITH CHECK (org_id = nullif(current_setting('app.org_id', true), '')::uuid);
ALTER TABLE dast_scenario_version ENABLE ROW LEVEL SECURITY;
ALTER TABLE dast_scenario_version FORCE ROW LEVEL SECURITY;
CREATE POLICY org_isolation ON dast_scenario_version USING (org_id = nullif(current_setting('app.org_id', true), '')::uuid) WITH CHECK (org_id = nullif(current_setting('app.org_id', true), '')::uuid);
ALTER TABLE dast_endpoint ENABLE ROW LEVEL SECURITY;
ALTER TABLE dast_endpoint FORCE ROW LEVEL SECURITY;
CREATE POLICY org_isolation ON dast_endpoint USING (org_id = nullif(current_setting('app.org_id', true), '')::uuid) WITH CHECK (org_id = nullif(current_setting('app.org_id', true), '')::uuid);

-- +goose Down
-- Fails while dynamic scans, their issues or dast:run tokens exist: delete them first.
ALTER TABLE api_token DROP CONSTRAINT api_token_scopes;
ALTER TABLE api_token ADD CONSTRAINT api_token_scopes
  CHECK (cardinality(scopes) >= 1 AND scopes <@ ARRAY['scan:write','issues:read']::text[]);
ALTER TABLE issue DROP CONSTRAINT issue_dast_http, DROP CONSTRAINT issue_dast_tool,
  DROP COLUMN http_evidence, DROP COLUMN confidence, DROP COLUMN http_url_count, DROP COLUMN http_param,
  DROP COLUMN http_path, DROP COLUMN http_method;
DROP TABLE dast_endpoint;
DROP INDEX scan_dast_active;
DROP TABLE dast_schedule;
ALTER TABLE scan DROP CONSTRAINT scan_dast_tools, DROP CONSTRAINT scan_dast_target, DROP CONSTRAINT scan_dast_fields,
  DROP COLUMN heartbeat_at, DROP COLUMN dast_summary, DROP COLUMN dast_retest_issue_id, DROP COLUMN dast_profile,
  DROP COLUMN dast_version_id, DROP COLUMN dast_target_id, DROP CONSTRAINT scan_kind_check;
ALTER TABLE scan ADD CONSTRAINT scan_kind_check CHECK (kind IN ('source', 'image', 'history', 'import'));
DROP TABLE dast_scenario_version, dast_scenario, dast_credential, dast_approval, dast_target_version, dast_target;
ALTER TABLE organization DROP COLUMN dast_paused;

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/dast/launch"
	"github.com/aupv9/warden/backend/internal/secretbox"
	"github.com/aupv9/warden/backend/internal/service"
	"github.com/aupv9/warden/backend/internal/worker"
)

// dastVisible limits project p to what v can see.
func dastVisible(a *args, v service.Visibility) string {
	if v.All {
		return `true`
	}
	return `EXISTS (SELECT 1 FROM project_member m WHERE m.project_id = p.id AND m.user_id = ` + a.add(v.UserID) + `)`
}

const dastApprovalFrom = ` FROM dast_approval x
	JOIN dast_target t ON t.id = x.target_id
	JOIN project p ON p.id = t.project_id
	JOIN dast_target_version v ON v.id = x.version_id`

func (r *Repo) CountPendingDASTApprovals(ctx context.Context, v service.Visibility, now time.Time) (int, error) {
	var (
		a args
		n int
	)
	sql := `SELECT count(*)` + dastApprovalFrom + ` WHERE x.status = 'pending' AND x.expires_at > ` + a.add(now) + `
		AND v.version = t.current_version AND t.archived_at IS NULL AND p.archived_at IS NULL AND ` + dastVisible(&a, v)
	err := r.tx.QueryRow(ctx, sql, a...).Scan(&n)
	return n, err
}

// dastApprovalSelect shows approvals as of the time in $1.
const dastApprovalSelect = `SELECT x.id, t.id, t.project_id, t.key, t.name, t.base_url, t.environment, v.version, v.version = t.current_version, v.actors,
		x.reason, x.scan_window,
		CASE WHEN x.status IN ('pending', 'approved') AND x.expires_at <= $1 THEN 'expired' ELSE x.status END,
		u.id, u.email::text, u.display_name, d.id, d.email::text, d.display_name, x.note, x.expires_at, x.decided_at, x.created_at` +
	dastApprovalFrom + `
	JOIN app_user u ON u.id = x.requested_by
	LEFT JOIN app_user d ON d.id = x.decided_by`

func scanDASTApproval(row pgx.CollectableRow) (service.DASTApproval, error) {
	var (
		x             service.DASTApproval
		window        []byte
		dID           *uuid.UUID
		dEmail, dName *string
	)
	err := row.Scan(&x.ID, &x.Target.ID, &x.Target.ProjectID, &x.Target.Key, &x.Target.Name, &x.Target.BaseURL, (*string)(&x.Target.Environment),
		&x.Version, &x.Current, &x.Actors, &x.Reason, &window, &x.Status, &x.RequestedBy.ID, &x.RequestedBy.Email, &x.RequestedBy.DisplayName,
		&dID, &dEmail, &dName, &x.Note, &x.ExpiresAt, &x.DecidedAt, &x.CreatedAt)
	x.DecidedBy = userRef(dID, dEmail, dName)
	if err == nil && window != nil {
		x.Window = &dast.Window{}
		err = json.Unmarshal(window, x.Window)
	}
	return x, err
}

func (r *Repo) DASTApprovals(ctx context.Context, q service.DASTApprovalQuery) ([]service.DASTApproval, error) {
	a := args{q.Now}
	sql := dastApprovalSelect + ` WHERE ` + dastVisible(&a, q.Vis)
	if q.TargetID != nil {
		sql += ` AND x.target_id = ` + a.add(*q.TargetID)
	}
	switch q.Status {
	case "":
	case service.ApprovalExpired:
		sql += ` AND x.status IN ('pending', 'approved') AND x.expires_at <= $1`
	case service.ApprovalPending, service.ApprovalApproved:
		sql += ` AND x.expires_at > $1 AND x.status = ` + a.add(q.Status)
	default:
		sql += ` AND x.status = ` + a.add(q.Status)
	}
	if q.After != nil {
		sql += ` AND (x.created_at, x.id) < (` + a.add(q.After.CreatedAt) + `, ` + a.add(q.After.ID) + `)`
	}
	rows, _ := r.tx.Query(ctx, sql+` ORDER BY x.created_at DESC, x.id DESC LIMIT `+a.add(q.Limit), a...)
	return collect(rows, scanDASTApproval)
}

func (r *Repo) DASTApproval(ctx context.Context, id uuid.UUID, now time.Time) (service.DASTApproval, error) {
	rows, _ := r.tx.Query(ctx, dastApprovalSelect+` WHERE x.id = $2`, now, id)
	x, err := pgx.CollectExactlyOneRow(rows, scanDASTApproval)
	return x, mapErr(err)
}

func (r *Repo) InsertDASTApproval(ctx context.Context, x service.NewDASTApproval) error {
	var window []byte
	if x.Window != nil {
		var err error
		if window, err = json.Marshal(x.Window); err != nil {
			return err
		}
	}
	_, err := r.tx.Exec(ctx, `INSERT INTO dast_approval (id, org_id, target_id, version_id, reason, scan_window, requested_by, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		x.ID, x.OrgID, x.TargetID, x.VersionID, x.Reason, window, x.RequestedBy, x.CreatedAt, x.ExpiresAt)
	return mapErr(err)
}

func (r *Repo) DecideDASTApproval(ctx context.Context, d service.DASTDecision) error {
	_, err := r.tx.Exec(ctx, `UPDATE dast_approval SET status = $2, decided_by = $3, note = $4, decided_at = $5 WHERE id = $1`,
		d.ID, d.Status, d.DecidedBy, d.Note, d.At)
	return mapErr(err)
}

func (r *Repo) DASTCredentials(ctx context.Context, targetID uuid.UUID) ([]service.DASTCredential, error) {
	rows, _ := r.tx.Query(ctx, `SELECT c.id, c.actor, c.is_default, c.kind, c.config, c.identity, c.secret_set_at, u.id, u.email::text, u.display_name,
			c.created_at, c.updated_at, c.last_used_at, c.last_error
		FROM dast_credential c JOIN app_user u ON u.id = c.created_by WHERE c.target_id = $1 ORDER BY c.created_at, c.id`, targetID)
	return collect(rows, func(row pgx.CollectableRow) (service.DASTCredential, error) {
		var (
			c      service.DASTCredential
			config []byte
		)
		if err := row.Scan(&c.ID, &c.Actor, &c.IsDefault, &c.Kind, &config, &c.Identity, &c.SecretSetAt, &c.CreatedBy.ID, &c.CreatedBy.Email, &c.CreatedBy.DisplayName,
			&c.CreatedAt, &c.UpdatedAt, &c.LastUsedAt, &c.LastError); err != nil {
			return c, err
		}
		return c, json.Unmarshal(config, &c.Config)
	})
}

func (r *Repo) InsertDASTCredential(ctx context.Context, c service.DASTCredentialRecord) error {
	config, err := json.Marshal(c.Config)
	if err != nil {
		return err
	}
	_, err = r.tx.Exec(ctx, `INSERT INTO dast_credential (id, org_id, target_id, actor, is_default, kind, config, secret_enc, key_id,
			created_by, created_at, updated_at, identity, secret_set_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
		c.ID, c.OrgID, c.TargetID, c.Actor, c.IsDefault, c.Kind, config, c.SecretEnc, c.KeyID, c.CreatedBy.ID, c.CreatedAt.T(), c.UpdatedAt.T(), c.Identity, c.SecretSetAt.T())
	return mapErr(err)
}

func (r *Repo) UpdateDASTCredential(ctx context.Context, c service.DASTCredentialRecord) error {
	config, err := json.Marshal(c.Config)
	if err != nil {
		return err
	}
	// The outcome of the last sign-in stays when only the default moved.
	_, err = r.tx.Exec(ctx, `UPDATE dast_credential SET is_default = $2, kind = $3, config = $4, updated_at = $5,
			secret_enc = coalesce($6, secret_enc), key_id = CASE WHEN $6::bytea IS NULL THEN key_id ELSE $7 END,
			last_error = CASE WHEN $6::bytea IS NULL THEN last_error END,
			identity = CASE WHEN $6::bytea IS NULL THEN identity ELSE $8 END,
			secret_set_at = CASE WHEN $6::bytea IS NULL THEN secret_set_at ELSE $5 END
		WHERE id = $1`, c.ID, c.IsDefault, c.Kind, config, c.UpdatedAt.T(), c.SecretEnc, c.KeyID, c.Identity)
	return mapErr(err)
}

func (r *Repo) DeleteDASTCredential(ctx context.Context, id uuid.UUID) error {
	_, err := r.tx.Exec(ctx, `DELETE FROM dast_credential WHERE id = $1`, id)
	return mapErr(err)
}

func (r *Repo) ClearDefaultDASTCredential(ctx context.Context, targetID uuid.UUID) error {
	_, err := r.tx.Exec(ctx, `UPDATE dast_credential SET is_default = false WHERE target_id = $1 AND is_default`, targetID)
	return mapErr(err)
}

func (r *Repo) EnqueueDASTCredentialTest(ctx context.Context, orgID, id uuid.UUID) error {
	if r.river == nil {
		return errNoQueue
	}
	_, err := r.river.InsertTx(ctx, r.tx, worker.TestDASTCredentialArgs{OrgID: orgID, CredentialID: id}, nil)
	return err
}

func (r *Repo) CreateDASTScan(ctx context.Context, q launch.Request) (uuid.UUID, error) {
	if r.river == nil {
		return uuid.Nil, errNoQueue
	}
	id, err := launch.Create(ctx, r.tx, q)
	if err != nil {
		return uuid.Nil, err
	}
	_, err = r.river.InsertTx(ctx, r.tx, worker.RunDASTArgs{OrgID: q.OrgID, ScanID: id, ScenarioKeys: q.ScenarioKeys}, nil)
	return id, err
}

// DASTRetest finds the issue's target by its key, and the least intrusive
// profile among the scans that found it.
func (r *Repo) DASTRetest(ctx context.Context, issueID uuid.UUID) (service.DASTRetest, error) {
	var (
		out     service.DASTRetest
		tool    string
		profile *string
	)
	err := r.tx.QueryRow(ctx, `SELECT t.id, i.tool, (SELECT s.dast_profile FROM occurrence o JOIN scan s ON s.id = o.scan_id
			WHERE o.issue_id = i.id AND s.kind = 'dast' AND s.dast_profile IN ('passive', 'api', 'full')
			ORDER BY array_position(ARRAY['passive', 'api', 'full'], s.dast_profile) LIMIT 1)
		FROM issue i JOIN dast_target t ON t.project_id = i.project_id AND i.target = '(dast) ' || t.key
		WHERE i.id = $1`, issueID).Scan(&out.TargetID, &tool, &profile)
	if err != nil {
		return out, mapErr(err)
	}
	out.Profile = retestProfile(tool, profile)
	return out, nil
}

func retestProfile(tool string, found *string) dast.Profile {
	switch {
	case tool == dast.ToolScenario:
		return dast.Scenario
	case tool == dast.ToolTLS:
		return dast.Passive
	case found != nil:
		return dast.Profile(*found)
	}
	return dast.Full // what can have found it; it needs an approval
}

// ReencryptDASTCredentials moves every credential to the active key
// (warden-admin secrets rotate), like ReencryptRegistryCredentials.
func ReencryptDASTCredentials(ctx context.Context, d *DB, keys *secretbox.Keyring) (int, []uuid.UUID, error) {
	if !keys.Available() {
		return 0, nil, errors.New("secrets.key is not set")
	}
	orgs, err := allOrgs(ctx, d)
	if err != nil {
		return 0, nil, err
	}
	done, unreadable := 0, []uuid.UUID{}
	for _, org := range orgs {
		err := d.InOrg(ctx, org, func(sr service.Repo) error {
			r := sr.(*Repo)
			type row struct {
				id    uuid.UUID
				enc   []byte
				keyID string
			}
			rows, _ := r.tx.Query(ctx, `SELECT id, secret_enc, key_id FROM dast_credential WHERE key_id <> $1 ORDER BY id FOR UPDATE`, keys.ActiveID())
			list, err := collect(rows, func(cr pgx.CollectableRow) (row, error) {
				var x row
				return x, cr.Scan(&x.id, &x.enc, &x.keyID)
			})
			if err != nil {
				return err
			}
			n := 0
			for _, x := range list {
				secret, err := dast.OpenCredential(keys, org, x.id, x.keyID, x.enc)
				if err != nil {
					unreadable = append(unreadable, x.id)
					continue
				}
				enc, keyID, err := dast.SealCredential(keys, org, x.id, secret)
				if err != nil {
					return err
				}
				if _, err := r.tx.Exec(ctx, `UPDATE dast_credential SET secret_enc = $2, key_id = $3 WHERE id = $1`, x.id, enc, keyID); err != nil {
					return err
				}
				n++
			}
			done += n
			if n == 0 {
				return nil
			}
			return r.AppendAudit(ctx, service.AuditRecord{OrgID: org, Action: "dast.credentials_reencrypted", TargetType: "org",
				TargetID: org.String(), Data: map[string]any{"count": n, "key_id": keys.ActiveID(), "via": "warden-admin"}})
		})
		if err != nil {
			return done, unreadable, fmt.Errorf("org %s: %w", org, err)
		}
	}
	return done, unreadable, nil
}

func allOrgs(ctx context.Context, d *DB) ([]uuid.UUID, error) {
	var orgs []uuid.UUID
	err := d.InOrg(ctx, uuid.Nil, func(sr service.Repo) error {
		rows, _ := sr.(*Repo).tx.Query(ctx, `SELECT id FROM organization ORDER BY id`)
		var err error
		orgs, err = collect(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	return orgs, err
}

// SetDASTPaused is the operator's kill switch (warden-admin dast pause and
// resume), for one org or, with uuid.Nil, every one. It returns how many orgs
// changed and how many queued scans were cancelled. An org that can't be
// changed doesn't keep the others from stopping.
func SetDASTPaused(ctx context.Context, d *DB, org uuid.UUID, paused bool) (changed, cancelled int, err error) {
	orgs := []uuid.UUID{org}
	if org == uuid.Nil {
		if orgs, err = allOrgs(ctx, d); err != nil {
			return 0, 0, err
		}
	}
	var errs []error
	for _, org := range orgs {
		n, did := 0, false
		err := d.InOrg(ctx, org, func(sr service.Repo) error {
			if _, err := sr.DASTPaused(ctx, org); err != nil {
				return err // no such org
			}
			var err error
			if did, err = sr.SetDASTPaused(ctx, org, paused); err != nil || !did {
				return err
			}
			action, data := "dast.resumed", map[string]any{"via": "warden-admin"}
			if paused {
				if n, err = sr.CancelDASTScans(ctx, service.DASTCancel{Code: dast.ErrPaused}); err != nil {
					return err
				}
				action, data["cancelled"] = "dast.paused", n
			}
			return sr.AppendAudit(ctx, service.AuditRecord{OrgID: org, Action: action, TargetType: "org", TargetID: org.String(), Data: data})
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("org %s: %s", org, strings.ReplaceAll(err.Error(), "\n", " ")))
			continue
		}
		if did {
			changed, cancelled = changed+1, cancelled+n
		}
	}
	return changed, cancelled, errors.Join(errs...)
}

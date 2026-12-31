package service

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/dast"
	"github.com/aupv9/warden/backend/internal/domain/rbac"
	"github.com/aupv9/warden/backend/internal/ids"
	"github.com/aupv9/warden/backend/internal/notify"
)

const (
	maxDASTApprovalText = 2000
	maxDASTApprovalDays = 180 // like a risk acceptance
	dastApprovalRef     = "dast_approval"
)

// Statuses of an approval as shown. expired is not stored: a pending or
// approved request past expires_at reads as expired.
const (
	ApprovalPending  = "pending"
	ApprovalApproved = "approved"
	ApprovalRejected = "rejected"
	ApprovalRevoked  = "revoked"
	ApprovalExpired  = "expired"
)

type DASTApprovalTarget struct {
	ID          uuid.UUID        `json:"id"`
	ProjectID   uuid.UUID        `json:"project_id"`
	Key         string           `json:"key"`
	Name        string           `json:"name"`
	BaseURL     string           `json:"base_url"`
	Environment dast.Environment `json:"environment"`
}

type DASTApproval struct {
	ID          uuid.UUID          `json:"id"`
	Target      DASTApprovalTarget `json:"target"`
	Version     int                `json:"version"`
	Current     bool               `json:"current"`
	Actors      []DASTActor        `json:"actors"`
	Reason      string             `json:"reason"`
	Window      *dast.Window       `json:"window"`
	Status      string             `json:"status"`
	RequestedBy UserRef            `json:"requested_by"`
	DecidedBy   *UserRef           `json:"decided_by"`
	Note        *string            `json:"note"`
	ExpiresAt   Time               `json:"expires_at"`
	DecidedAt   *Time              `json:"decided_at"`
	CreatedAt   Time               `json:"created_at"`
	CanDecide   bool               `json:"can_decide"`
}

type NewDASTApproval struct {
	ID, OrgID, TargetID, VersionID, RequestedBy uuid.UUID
	Reason                                      string
	Window                                      *dast.Window
	CreatedAt, ExpiresAt                        time.Time
}

type DASTApprovalQuery struct {
	Vis      Visibility
	TargetID *uuid.UUID
	Status   string // "" or a status as shown
	Now      time.Time
	After    *DASTApprovalCursor
	Limit    int
}

type DASTApprovalCursor struct {
	CreatedAt time.Time `json:"t"`
	ID        uuid.UUID `json:"id"`
}

type DASTDecision struct {
	ID        uuid.UUID
	Status    string
	DecidedBy uuid.UUID
	Note      *string
	At        time.Time
}

type DASTApprovalRepo interface {
	// CountPendingDASTApprovals counts requests someone can still decide: not
	// expired, about a current version of a target in use.
	CountPendingDASTApprovals(ctx context.Context, v Visibility, now time.Time) (int, error)
	// DASTApprovals lists newest first, in projects v can see.
	DASTApprovals(ctx context.Context, q DASTApprovalQuery) ([]DASTApproval, error)
	DASTApproval(ctx context.Context, id uuid.UUID, now time.Time) (DASTApproval, error)
	InsertDASTApproval(ctx context.Context, a NewDASTApproval) error
	DecideDASTApproval(ctx context.Context, d DASTDecision) error
}

type CreateDASTApprovalInput struct {
	// Version is the one the requester read: the approval covers no other.
	Version       *int         `json:"version"`
	Reason        string       `json:"reason"`
	Window        *dast.Window `json:"window"`
	ExpiresInDays int          `json:"expires_in_days"`
}

func canDecideDAST(a *Actor, ap DASTApproval) bool {
	return a.Token == nil && rbac.Can(rbac.ApproveDAST, a.OrgRole, "", false) && ap.RequestedBy.ID != a.UserID
}

// seesDASTAccounts: the account a scan signs in with, and how, is for those who manage
// the target's credentials or approve scans with them, not for everyone who
// reads results, nor for an API token.
func seesDASTAccounts(a *Actor, role rbac.Role) bool {
	return a.Token == nil && (rbac.Can(rbac.ManageDASTTargets, a.OrgRole, role, false) || rbac.Can(rbac.ApproveDAST, a.OrgRole, role, false))
}

func withoutAccounts(actors []DASTActor) []DASTActor {
	out := slices.Clone(actors)
	for i := range out {
		out[i].Identity, out[i].Login = nil, nil
	}
	return out
}

// hideDASTAccounts judges each approval by the caller's role in its project.
func hideDASTAccounts(ctx context.Context, r Repo, a *Actor, rows []DASTApproval) error {
	sees := map[uuid.UUID]bool{}
	for i, x := range rows {
		ok, known := sees[x.Target.ProjectID]
		if !known {
			role, err := r.ProjectRole(ctx, x.Target.ProjectID, a.UserID)
			if err != nil {
				return err
			}
			ok = seesDASTAccounts(a, role)
			sees[x.Target.ProjectID] = ok
		}
		if !ok {
			rows[i].Actors = withoutAccounts(x.Actors)
		}
	}
	return nil
}

type DASTApprovalFilter struct {
	Status string
	PageParams
}

// DASTApprovals lists the requests of every project the caller can see.
func (s *Service) DASTApprovals(ctx context.Context, a *Actor, f DASTApprovalFilter) (Page[DASTApproval], error) {
	var out Page[DASTApproval]
	fe := fieldErrors{}
	switch f.Status {
	case "", ApprovalPending, ApprovalApproved, ApprovalRejected, ApprovalRevoked, ApprovalExpired:
	default:
		fe.add("status", "must be pending, approved, rejected, revoked or expired")
	}
	limit, err := f.limit()
	if err != nil {
		fe.add("limit", "must be an integer between 1 and 200")
	}
	q := DASTApprovalQuery{Status: f.Status, Now: s.now(), Limit: limit + 1}
	if f.Cursor != "" {
		q.After = &DASTApprovalCursor{}
		if decodeCursor(f.Cursor, q.After) != nil {
			fe.add("cursor", "invalid cursor")
		}
	}
	if err := fe.err(); err != nil {
		return out, err
	}
	err = s.inOrg(ctx, a, func(r Repo) error {
		if a.Token != nil {
			return errForbidden()
		}
		q.Vis = a.vis()
		rows, err := r.DASTApprovals(ctx, q)
		if err != nil {
			return err
		}
		for i := range rows {
			rows[i].CanDecide = canDecideDAST(a, rows[i])
		}
		if err := hideDASTAccounts(ctx, r, a, rows); err != nil {
			return err
		}
		out.Items, out.NextCursor = page(rows, limit, func(x DASTApproval) any {
			return DASTApprovalCursor{CreatedAt: x.CreatedAt.T(), ID: x.ID}
		})
		return nil
	})
	return out, err
}

// DASTTargetApprovals lists one target's requests (the latest MaxLimit).
func (s *Service) DASTTargetApprovals(ctx context.Context, a *Actor, projectID, targetID uuid.UUID) (Items[DASTApproval], error) {
	out := Items[DASTApproval]{Items: []DASTApproval{}}
	err := s.inOrg(ctx, a, func(r Repo) error {
		if a.Token != nil {
			return errForbidden()
		}
		if _, err := s.dastTarget(ctx, r, a, projectID, targetID, rbac.ViewResults, false); err != nil {
			return err
		}
		rows, err := r.DASTApprovals(ctx, DASTApprovalQuery{Vis: a.vis(), TargetID: &targetID, Now: s.now(), Limit: MaxLimit})
		if err != nil {
			return err
		}
		if err := hideDASTAccounts(ctx, r, a, rows); err != nil {
			return err
		}
		for _, x := range rows {
			x.CanDecide = canDecideDAST(a, x)
			out.Items = append(out.Items, x)
		}
		return nil
	})
	return out, err
}

// RequestDASTApproval asks a security lead to let the active profiles run on
// the target's current version, which the request names: else whoever changes
// the target in the meantime gets a request of someone else for their own
// change, and may approve it as the only person who has seen it.
func (s *Service) RequestDASTApproval(ctx context.Context, a *Actor, projectID, targetID uuid.UUID, in CreateDASTApprovalInput) (DASTApproval, error) {
	var out DASTApproval
	if err := s.dastEnabled(); err != nil {
		return out, err
	}
	fe := fieldErrors{}
	if in.Version == nil || *in.Version < 1 {
		fe.add("version", "is required: the version you read")
	}
	reason := strings.TrimSpace(in.Reason)
	if n := utf8.RuneCountInString(reason); n < minReasonLen || n > maxDASTApprovalText || !validText(reason) {
		fe.add("reason", "must be 20-2000 characters")
	}
	if in.ExpiresInDays < 1 || in.ExpiresInDays > maxDASTApprovalDays {
		fe.add("expires_in_days", "must be between 1 and 180")
	}
	if w := in.Window; w != nil && (len(w.Timezone) > 64 || !w.Valid()) {
		fe.add("window", "needs distinct weekdays 1 (Monday) to 7, different start and end times (HH:MM) and an IANA time zone")
	}
	err := s.inOrg(ctx, a, func(r Repo) error {
		t, err := s.dastTarget(ctx, r, a, projectID, targetID, rbac.ManageDASTTargets, true)
		if err != nil {
			return err
		}
		if t.Environment == dast.Production && in.Window == nil {
			fe.add("window", "is required for a production target")
		}
		if err := fe.err(); err != nil {
			return err
		}
		if *in.Version != t.Version {
			return errDASTVersionConflict()
		}
		if err := requireActiveTarget(ctx, r, t); err != nil {
			return err
		}
		if !t.Verification.Verified {
			return errDAST(dast.ErrNotVerified)
		}
		now := s.now().UTC().Truncate(time.Microsecond)
		pending, err := r.DASTApprovals(ctx, DASTApprovalQuery{Vis: a.vis(), TargetID: &targetID, Status: ApprovalPending, Now: now, Limit: MaxLimit})
		if err != nil {
			return err
		}
		for _, p := range pending {
			// A request about an older version can't be approved any more.
			if p.Current {
				return errConflict("the target already has a pending request")
			}
		}
		id := ids.New()
		expires := now.Add(time.Duration(in.ExpiresInDays) * 24 * time.Hour)
		if err := r.InsertDASTApproval(ctx, NewDASTApproval{ID: id, OrgID: a.OrgID, TargetID: targetID, VersionID: t.VersionID,
			RequestedBy: a.UserID, Reason: reason, Window: in.Window, CreatedAt: now, ExpiresAt: expires}); err != nil {
			return err
		}
		if out, err = r.DASTApproval(ctx, id, now); err != nil {
			return err
		}
		out.CanDecide = canDecideDAST(a, out)
		if err := outbox(ctx, r, a, notify.DASTApprovalRequested, notify.Payload{ApprovalID: notify.ID(id)}); err != nil {
			return err
		}
		return s.audit(ctx, r, a, "dast.approval_requested", dastApprovalRef, id.String(), map[string]any{
			"target_id": targetID.String(), "key": t.Key, "version": t.Version, "expires_at": expires.Format(time.RFC3339),
		})
	})
	return out, err
}

type DASTDecisionInput struct {
	Decision string  `json:"decision"`
	Note     *string `json:"note"`
}

// DecideDASTApproval approves or rejects a pending request, or revokes an
// approved one. Nobody decides their own request (the database enforces it
// too); revoking only takes a permission away, so the target's managers and the
// requester may. Everything is read again under the target's lock: what is
// approved is the version the target has at that moment, and a scan starting
// meanwhile either sees the revocation or is cancelled by it.
func (s *Service) DecideDASTApproval(ctx context.Context, a *Actor, id uuid.UUID, in DASTDecisionInput) (DASTApproval, error) {
	var out DASTApproval
	if err := s.dastEnabled(); err != nil {
		return out, err
	}
	fe := fieldErrors{}
	var note *string
	if in.Note != nil {
		n := strings.TrimSpace(*in.Note)
		if utf8.RuneCountInString(n) > maxDASTApprovalText || !validText(n) {
			fe.add("note", "must be at most 2000 characters")
		}
		if n != "" {
			note = &n
		}
	}
	status := map[string]string{"approve": ApprovalApproved, "reject": ApprovalRejected, "revoke": ApprovalRevoked}[in.Decision]
	switch {
	case status == "":
		fe.add("decision", "must be approve, reject or revoke")
	case status != ApprovalApproved && note == nil:
		fe.add("note", "is required to reject or revoke")
	}
	err := s.inOrg(ctx, a, func(r Repo) error {
		ap, err := r.DASTApproval(ctx, id, s.now())
		if err != nil {
			return notFound(err)
		}
		role, err := projectAccess(ctx, r, a, ap.Target.ProjectID)
		if err != nil {
			return err
		}
		approver := rbac.Can(rbac.ApproveDAST, a.OrgRole, role, false)
		if a.Token != nil || !approver && !(status == ApprovalRevoked && rbac.Can(rbac.ManageDASTTargets, a.OrgRole, role, false)) {
			return errForbidden()
		}
		if status != ApprovalRevoked && ap.RequestedBy.ID == a.UserID {
			return forbiddenMsg("you can't decide your own request")
		}
		if err := fe.err(); err != nil {
			return err
		}
		if err := r.LockDASTTarget(ctx, ap.Target.ID); err != nil {
			return notFound(err)
		}
		now := s.now().UTC().Truncate(time.Microsecond)
		if ap, err = r.DASTApproval(ctx, id, now); err != nil {
			return notFound(err)
		}
		if want := map[bool]string{true: ApprovalApproved, false: ApprovalPending}[status == ApprovalRevoked]; ap.Status != want {
			return errConflict(fmt.Sprintf("the request is %s, not %s", ap.Status, want))
		}
		if status == ApprovalApproved {
			t, err := r.DASTTarget(ctx, ap.Target.ID, now)
			if err != nil {
				return err
			}
			if err := requireActiveTarget(ctx, r, t); err != nil {
				return err
			}
			if !ap.Current {
				return errConflict("the target was changed after this request; ask for an approval of its current version")
			}
			if t.Environment == dast.Production && ap.Window == nil {
				return errConflict("a production target needs an approval with a time window")
			}
		}
		if err := r.DecideDASTApproval(ctx, DASTDecision{ID: id, Status: status, DecidedBy: a.UserID, Note: note, At: now}); err != nil {
			return err
		}
		data := map[string]any{"decision": in.Decision, "target_id": ap.Target.ID.String(), "key": ap.Target.Key, "version": ap.Version}
		if status == ApprovalRevoked {
			// Running ones too, and even if another approval would do: what
			// someone just stopped must not go on.
			n, err := r.CancelDASTScans(ctx, DASTCancel{TargetID: &ap.Target.ID, ActiveOnly: true, Running: true, Code: dast.ErrNotApproved})
			if err != nil {
				return err
			}
			data["cancelled"] = n
		}
		if out, err = r.DASTApproval(ctx, id, now); err != nil {
			return err
		}
		out.CanDecide = canDecideDAST(a, out)
		if err := outbox(ctx, r, a, notify.DASTApprovalDecided, notify.Payload{ApprovalID: notify.ID(id),
			UserID: notify.ID(ap.RequestedBy.ID), Decision: in.Decision}); err != nil {
			return err
		}
		return s.audit(ctx, r, a, "dast.approval_decided", dastApprovalRef, id.String(), data)
	})
	return out, err
}

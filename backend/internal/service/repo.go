package service

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/domain/rbac"
	"github.com/aupv9/warden/backend/internal/worker"
)

// Repository sentinels. Implementations return them (possibly wrapped) so the
// service never has to inspect driver errors.
var (
	ErrNotFound = errors.New("not found")
	// ErrConflict: a unique constraint was violated.
	ErrConflict = errors.New("conflict")
)

// DB opens transactions. InOrg runs fn in one transaction with app.org_id set to
// orgID for row-level security; uuid.Nil leaves it unset (every RLS table reads
// as empty), which is what user-level lookups use.
type DB interface {
	InOrg(ctx context.Context, orgID uuid.UUID, fn func(Repo) error) error
	// InUser runs fn with app.user_id set and app.org_id unset: only the
	// caller's own rows of user-scoped tables (notifications) are visible.
	InUser(ctx context.Context, userID uuid.UUID, fn func(Repo) error) error
}

// Visibility says which projects a caller can see: all of the org's projects
// (org_admin, security_lead) or only those they are a member of.
type Visibility struct {
	OrgID  uuid.UUID
	UserID uuid.UUID
	All    bool
}

type NewProject struct {
	ID           uuid.UUID
	OrgID        uuid.UUID
	Key          string
	Name         string
	Description  *string
	DefaultTools []string
}

type NewScan struct {
	ID        uuid.UUID
	OrgID     uuid.UUID
	ProjectID uuid.UUID
	CreatedBy uuid.UUID
	FileName  string
	FileSize  int64
	SHA256    string
	ObjectKey string
	Tools     []string
	// ViaToken is the API token that created the scan, if any.
	ViaToken *uuid.UUID
	// Kind is source, image, history or import; Target is the image
	// repository, HistoryTarget or ImportTarget, ImageRef is for images only.
	Kind     string
	Target   string
	ImageRef *string
	// Pulled: the worker pulls ImageRef itself; there is no upload, so
	// FileSize and SHA256 are unset (NULL).
	Pulled bool
	// Import is set for (and only for) import scans: scan.import_tool,
	// import_category and import_format.
	Import *NewScanImport
}

// NewScanImport is what an import scan is created with; the counts are the
// worker's.
type NewScanImport struct {
	Tool, Category, Format string
}

// ScanCursor positions a newest-first scan list.
type ScanCursor struct {
	CreatedAt time.Time `json:"t"`
	ID        uuid.UUID `json:"id"`
}

// Issue list sorts.
const (
	SortDueAt     = "due_at"
	SortSeverity  = "-severity"
	SortUpdatedAt = "-updated_at"
	SortEPSS      = "-epss" // highest first, issues without a score last
)

// Issue kinds (Trivy issues only).
const (
	KindVulnerability = "vulnerability"
	KindLicense       = "license"
	// KindMalicious: OSV malicious-package issues (rule malicious:<MAL-id>).
	KindMalicious = "malicious"
)

// IssueCursor positions an issue list for one sort.
type IssueCursor struct {
	Sort      string     `json:"s"`
	DueAt     *time.Time `json:"d,omitempty"`
	Severity  string     `json:"v,omitempty"`
	UpdatedAt time.Time  `json:"u,omitzero"`
	EPSS      *float64   `json:"e,omitempty"`
	// Other: the issue isn't in the application's own code (NotApp). Cursors
	// from before 0.8 don't have it and read as app: such a page may repeat an
	// issue, never skip one.
	Other bool      `json:"o,omitempty"`
	ID    uuid.UUID `json:"id"`
}

// IssueQuery is a validated issue filter.
type IssueQuery struct {
	Vis        Visibility
	ProjectID  *uuid.UUID
	Statuses   []string
	Severities []string
	// Assignee: AssigneeNone, or AssigneeID set.
	AssigneeNone bool
	AssigneeID   *uuid.UUID
	Tool         string
	PastSLA      bool
	// Kind: "", KindVulnerability, KindLicense or KindMalicious.
	Kind string
	// KEV: only issues with a CVE in KEV. EPSSMin: only issues with a CVE
	// scored at least this.
	KEV     bool
	EPSSMin *float64
	// Source: "", "code" (target ''), "image" (an image's target),
	// "history" (target (history)) or "import" (tool external); Target: one
	// image.
	Source string
	Target string
	// ExternalTool: imported issues of this tool (Tool is then "external").
	ExternalTool string
	Confidences  []string
	// OWASP: an OWASP Top 10 2021 category id; compliance.EffectiveCWEs says
	// which CWEs an issue counts under.
	OWASP string
	// Dependency and Reachability: vulnerable packages with this value.
	Dependency   string
	Reachability string
	CodeContexts []string
	// Text search (title, rule_id, also_rules, file_path), or an issue key.
	Text       string
	KeyProject string
	KeyNumber  int
	Sort       string
	After      *IssueCursor
	Limit      int
	Now        time.Time
}

type NewEvent struct {
	OrgID   uuid.UUID
	IssueID uuid.UUID
	ActorID *uuid.UUID
	Type    string
	From    *string
	To      *string
	Note    *string
}

type NewComment struct {
	ID       uuid.UUID
	OrgID    uuid.UUID
	IssueID  uuid.UUID
	AuthorID uuid.UUID
	Body     string
}

type NewException struct {
	ID          uuid.UUID
	OrgID       uuid.UUID
	IssueID     uuid.UUID
	Type        string
	Reason      string
	RequestedBy uuid.UUID
	ExpiresAt   *time.Time
	CreatedAt   time.Time
}

// ExceptionMeta is what the decision logic needs beyond the rendered request.
type ExceptionMeta struct {
	ExceptionRequest
	OrgID         uuid.UUID
	IssueID       uuid.UUID
	RequestedByID uuid.UUID
}

type ExceptionCursor struct {
	CreatedAt time.Time `json:"t"`
	ID        uuid.UUID `json:"id"`
}

type ExceptionQuery struct {
	// Status: "", pending, approved, rejected or expiring.
	Status      string
	RequestedBy *uuid.UUID
	Now         time.Time
	After       *ExceptionCursor
	Limit       int
}

type Decision struct {
	ID        uuid.UUID
	Status    string
	DecidedBy uuid.UUID
	Note      *string
	ExpiresAt *time.Time
}

// AuditRecord is one audit_log entry to append.
type AuditRecord struct {
	OrgID      uuid.UUID
	ActorID    *uuid.UUID
	Action     string
	TargetType string
	TargetID   string
	IP         string
	UserAgent  string
	Data       map[string]any
}

type AuditQuery struct {
	OrgID  uuid.UUID
	Action string
	// ActorSystem selects entries without an actor (system and operator actions).
	ActorSystem bool
	ActorID     *uuid.UUID
	From, To    *time.Time
	AfterID     int64
	Limit       int
}

// Repo is the data access the service needs, bound to one transaction.
type Repo interface {
	// Users and memberships (tables without RLS).
	UserBySub(ctx context.Context, sub string) (User, error)
	UserByEmail(ctx context.Context, email string) (User, error)
	InsertUser(ctx context.Context, u User) error
	UpdateUser(ctx context.Context, u User) error
	UserOrgs(ctx context.Context, userID uuid.UUID) ([]OrgRef, error)
	MemberRole(ctx context.Context, orgID, userID uuid.UUID) (rbac.Role, error)
	UserRef(ctx context.Context, userID uuid.UUID) (UserRef, error)

	Org(ctx context.Context, orgID uuid.UUID) (Org, error)
	Summary(ctx context.Context, v Visibility, now time.Time) (Summary, error)
	CountPendingExceptions(ctx context.Context) (int, error)

	OrgMembers(ctx context.Context, orgID uuid.UUID) ([]OrgMember, error)
	OrgMember(ctx context.Context, orgID, userID uuid.UUID) (OrgMember, error)
	InsertOrgMember(ctx context.Context, orgID, userID uuid.UUID, role rbac.Role) error
	// LockOrgAdmins locks the org's admin memberships and returns their user ids.
	LockOrgAdmins(ctx context.Context, orgID uuid.UUID) ([]uuid.UUID, error)
	SetOrgMemberRole(ctx context.Context, orgID, userID uuid.UUID, role rbac.Role) error
	// DeleteOrgMember also removes the user's project memberships in the org.
	DeleteOrgMember(ctx context.Context, orgID, userID uuid.UUID) error

	// Projects lists visible projects, archived ones only if includeArchived.
	Projects(ctx context.Context, v Visibility, now time.Time, includeArchived bool) ([]Project, error)
	// Project returns a visible project, archived or not.
	Project(ctx context.Context, v Visibility, projectID uuid.UUID, now time.Time) (Project, error)
	// ProjectRole returns the user's role in the project, "" if not a member, and
	// ErrNotFound if the project doesn't exist. Archived projects stay readable.
	ProjectRole(ctx context.Context, projectID, userID uuid.UUID) (rbac.Role, error)
	InsertProject(ctx context.Context, p NewProject) error
	ProjectMembers(ctx context.Context, projectID uuid.UUID) ([]ProjectMember, error)
	UpsertProjectMember(ctx context.Context, orgID, projectID, userID uuid.UUID, role rbac.Role) error
	DeleteProjectMember(ctx context.Context, projectID, userID uuid.UUID) (bool, error)
	// OwnsAnyProject reports whether the user is an owner of any project in the org.
	OwnsAnyProject(ctx context.Context, userID uuid.UUID) (bool, error)

	// LockScanRate serializes scan creation per user so the rate limit holds.
	LockScanRate(ctx context.Context, userID uuid.UUID) error
	// ScansSince counts the user's scans created after since and returns the
	// oldest one's creation time (zero if none).
	ScansSince(ctx context.Context, userID uuid.UUID, since time.Time) (int, time.Time, error)
	InsertScan(ctx context.Context, s NewScan) error
	Scan(ctx context.Context, scanID uuid.UUID, forUpdate bool) (Scan, error)
	Scans(ctx context.Context, projectID uuid.UUID, after *ScanCursor, limit int) ([]Scan, error)
	ToolRuns(ctx context.Context, scanID uuid.UUID) ([]ToolRun, error)
	MarkScanQueued(ctx context.Context, scanID uuid.UUID) error
	MarkScanCancelled(ctx context.Context, scanID uuid.UUID) error
	// EnqueueScan inserts the River job in the current transaction.
	EnqueueScan(ctx context.Context, args worker.ScanArgs) error

	Issues(ctx context.Context, q IssueQuery) ([]IssueSummary, error)
	IssueCounts(ctx context.Context, q IssueQuery) (SeverityCounts, error)
	Issue(ctx context.Context, issueID uuid.UUID, forUpdate bool, now time.Time) (Issue, error)
	// UpdateIssueState sets status and assignee and bumps the version.
	UpdateIssueState(ctx context.Context, issueID uuid.UUID, status string, assignee *uuid.UUID) error
	InsertIssueEvent(ctx context.Context, e NewEvent) error
	IssueEvents(ctx context.Context, issueID uuid.UUID, limit int) ([]Event, error)
	Comments(ctx context.Context, issueID uuid.UUID) ([]Comment, error)
	InsertComment(ctx context.Context, c NewComment) error
	Comment(ctx context.Context, id uuid.UUID) (Comment, error)
	PendingExceptionID(ctx context.Context, issueID uuid.UUID) (*uuid.UUID, error)

	InsertException(ctx context.Context, e NewException) error
	Exception(ctx context.Context, id uuid.UUID, forUpdate bool) (ExceptionMeta, error)
	Exceptions(ctx context.Context, q ExceptionQuery) ([]ExceptionRequest, error)
	DecideException(ctx context.Context, d Decision) error

	AppendAudit(ctx context.Context, r AuditRecord) error
	AuditEntries(ctx context.Context, q AuditQuery) ([]AuditEntry, error)
	AuditRepo  // audit.go (v0.5)
	ExportRepo // export.go (v0.5)
	ComplianceRepo

	TokenRepo
	GateRepo
	VulnRepo
	SignInRepo
	LicensePolicyRepo // licenses.go
	ComponentRepo     // components.go (v0.4)
	UpgradeRepo       // upgrades.go (v0.8)
	WebhookRepo       // webhooks.go (v0.4 wave 2)
	ScanRuleRepo      // scanrules.go (v0.6)
	RegistryRepo      // registries.go (v0.7 wave 2)
	// v0.2: notifications, policy and automation, metrics (notifications.go, policy.go, metrics.go).
	v02Repo
}

// ObjectStore is the slice of object storage the API needs: a presigned PUT for
// the browser and a HEAD to check the upload before a scan starts.
type ObjectStore interface {
	// PresignPut returns a URL valid for ttl that accepts exactly size bytes
	// (and, if the store supports it, only content with that SHA-256), plus the
	// headers the client must send.
	PresignPut(ctx context.Context, key string, size int64, sha256Hex string, ttl time.Duration) (url string, headers map[string]string, err error)
	// Head returns the stored object's size, or ErrObjectNotFound.
	Head(ctx context.Context, key string) (size int64, err error)
	// PresignGet returns a URL valid for ttl that downloads key as an
	// attachment named filename, with the given content type.
	PresignGet(ctx context.Context, key string, ttl time.Duration, filename, contentType string) (url string, err error)
}

// ErrObjectNotFound is returned by ObjectStore.Head for a missing object.
var ErrObjectNotFound = errors.New("object not found")

// Package rbac is the role/permission matrix. Services check it before
// touching data; RLS is only the second line of defence.
package rbac

import "slices"

type Role string

// Org roles.
const (
	OrgAdmin     Role = "org_admin"
	SecurityLead Role = "security_lead"
	Member       Role = "member"
)

// Project roles.
const (
	Owner     Role = "owner"
	Developer Role = "developer"
	Viewer    Role = "viewer"
)

type Perm string

const (
	ManageUsers          Perm = "manage_users"
	CreateArchiveProject Perm = "create_archive_project"
	ManageProjectMembers Perm = "manage_project_members"
	RunScan              Perm = "run_scan"
	ViewResults          Perm = "view_results"
	AssignIssue          Perm = "assign_issue"
	UpdateIssue          Perm = "update_issue"
	ProposeException     Perm = "propose_exception"
	DecideException      Perm = "decide_exception"
	ConfigurePolicy      Perm = "configure_policy"
	ViewDashboard        Perm = "view_dashboard"
	ViewAuditLog         Perm = "view_audit_log"
	// ManageIntegrations: webhooks and Slack, which send org data out of Warden.
	ManageIntegrations Perm = "manage_integrations"
	// ManageRules: the org's own Opengrep and Gitleaks rules (internal/rules),
	// which decide what every scan of the org looks for.
	ManageRules Perm = "manage_rules"
	// ManageRegistries: credentials Warden pulls images with (stored
	// encrypted; they open the org's private registries to Warden).
	ManageRegistries Perm = "manage_registries"
	// Dynamic scans (internal/dast) send requests to a running application, so
	// what may be scanned, who allowed it and who may start it are apart.
	// ManageDASTTargets: targets, their scope and credentials.
	ManageDASTTargets Perm = "manage_dast_targets"
	// ApproveDAST: allow active profiles on a target version, and scenario
	// versions; never one's own request.
	ApproveDAST Perm = "approve_dast"
	RunDAST     Perm = "run_dast"
	// ManageDASTScenarios: write business scenarios (internal/dast/scenario).
	ManageDASTScenarios Perm = "manage_dast_scenarios"
)

var AllPerms = []Perm{
	ManageUsers, CreateArchiveProject, ManageProjectMembers, RunScan, ViewResults, AssignIssue,
	UpdateIssue, ProposeException, DecideException, ConfigurePolicy, ViewDashboard, ViewAuditLog,
	ManageIntegrations, ManageRules, ManageRegistries, ManageDASTTargets, ApproveDAST, RunDAST, ManageDASTScenarios,
}

var Matrix = map[Perm][]Role{
	ManageUsers:          {OrgAdmin},
	CreateArchiveProject: {OrgAdmin, SecurityLead},
	ManageProjectMembers: {OrgAdmin, SecurityLead, Owner},
	RunScan:              {SecurityLead, Owner, Developer},
	ViewResults:          {OrgAdmin, SecurityLead, Owner, Developer, Viewer},
	AssignIssue:          {SecurityLead, Owner},
	UpdateIssue:          {SecurityLead, Owner, Developer},
	ProposeException:     {SecurityLead, Owner, Developer},
	DecideException:      {SecurityLead},
	ConfigurePolicy:      {SecurityLead},
	ViewDashboard:        {OrgAdmin, SecurityLead, Owner, Developer, Viewer},
	ViewAuditLog:         {OrgAdmin, SecurityLead},
	ManageIntegrations:   {OrgAdmin, SecurityLead},
	ManageRules:          {OrgAdmin, SecurityLead},
	ManageRegistries:     {OrgAdmin, SecurityLead},
	ManageDASTTargets:    {OrgAdmin, SecurityLead, Owner},
	ApproveDAST:          {SecurityLead},
	RunDAST:              {SecurityLead, Owner, Developer},
	ManageDASTScenarios:  {SecurityLead, Owner},
}

// ownIssueOnlyForDeveloper: developers may only update issues assigned to them.
var ownIssueOnlyForDeveloper = []Perm{UpdateIssue}

// Can reports whether a user with orgRole (and projectRole in the issue's project,
// "" if not a member) holds perm.
func Can(perm Perm, orgRole, projectRole Role, isAssignee bool) bool {
	granted := Matrix[perm]
	if orgRole != "" && slices.Contains(granted, orgRole) {
		return true
	}
	if projectRole == "" || !slices.Contains(granted, projectRole) {
		return false
	}
	if projectRole == Developer && slices.Contains(ownIssueOnlyForDeveloper, perm) {
		return isAssignee
	}
	return true
}

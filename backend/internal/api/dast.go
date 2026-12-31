package api

import (
	"github.com/aupv9/common-go/response"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/service"
)

// Dynamic scans: targets, their approvals and credentials, and starting a scan.
// tokenRoutes lets API tokens read targets and start scans, nothing else.
func (h handlers) dastRoutes(o *gin.RouterGroup) {
	o.GET("/dast", h.dast)
	o.PUT("/dast/pause", h.dastPause)
	o.GET("/dast/approvals", h.dastApprovals)
	o.POST("/dast/approvals/:approval_id/decision", h.decideDAST)
	o.POST("/issues/:issue_id/retest", h.retestIssue)

	o.GET("/projects/:project_id/dast/targets", h.dastTargets)
	o.POST("/projects/:project_id/dast/targets", h.createDASTTarget)
	t := o.Group("/projects/:project_id/dast/targets/:target_id")
	t.GET("", h.dastTarget)
	t.PATCH("", h.updateDASTTarget)
	t.POST("/verify", h.verifyDASTTarget)
	t.GET("/versions", h.dastVersions)
	t.GET("/endpoints", h.dastEndpoints)
	t.GET("/approvals", h.dastTargetApprovals)
	t.POST("/approvals", h.requestDASTApproval)
	t.GET("/credentials", h.dastCredentials)
	t.POST("/credentials", h.createDASTCredential)
	t.PATCH("/credentials/:credential_id", h.updateDASTCredential)
	t.DELETE("/credentials/:credential_id", h.deleteDASTCredential)
	t.POST("/credentials/:credential_id/test", h.testDASTCredential)
	t.POST("/scans", h.createDASTScan)
}

// dastIDs reads the project and target of the path.
func dastIDs(c *gin.Context) (project, target uuid.UUID, ok bool) {
	if project, ok = pathID(c, "project_id"); !ok {
		return project, target, false
	}
	target, ok = pathID(c, "target_id")
	return project, target, ok
}

func (h handlers) dast(c *gin.Context) {
	out, err := h.svc.DAST(c.Request.Context(), actor(c))
	reply(c, false, out, err)
}

func (h handlers) dastPause(c *gin.Context) {
	var in service.DASTPauseInput
	if !bind(c, &in) {
		return
	}
	out, err := h.svc.SetDASTPaused(c.Request.Context(), actor(c), in)
	reply(c, false, out, err)
}

func (h handlers) dastApprovals(c *gin.Context) {
	out, err := h.svc.DASTApprovals(c.Request.Context(), actor(c), service.DASTApprovalFilter{Status: c.Query("status"), PageParams: page(c)})
	reply(c, false, out, err)
}

func (h handlers) decideDAST(c *gin.Context) {
	id, ok := pathID(c, "approval_id")
	if !ok {
		return
	}
	var in service.DASTDecisionInput
	if !bind(c, &in) {
		return
	}
	out, err := h.svc.DecideDASTApproval(c.Request.Context(), actor(c), id, in)
	reply(c, false, out, err)
}

func (h handlers) retestIssue(c *gin.Context) {
	id, ok := pathID(c, "issue_id")
	if !ok {
		return
	}
	out, err := h.svc.RetestIssue(c.Request.Context(), actor(c), id)
	reply(c, true, out, err)
}

func (h handlers) dastTargets(c *gin.Context) {
	project, ok := pathID(c, "project_id")
	if !ok {
		return
	}
	out, err := h.svc.DASTTargets(c.Request.Context(), actor(c), project, c.Query("archived"))
	reply(c, false, out, err)
}

func (h handlers) createDASTTarget(c *gin.Context) {
	project, ok := pathID(c, "project_id")
	if !ok {
		return
	}
	var in service.CreateDASTTargetInput
	if !bind(c, &in) {
		return
	}
	out, err := h.svc.CreateDASTTarget(c.Request.Context(), actor(c), project, in)
	reply(c, true, out, err)
}

func (h handlers) dastTarget(c *gin.Context) {
	project, target, ok := dastIDs(c)
	if !ok {
		return
	}
	out, err := h.svc.DASTTarget(c.Request.Context(), actor(c), project, target)
	reply(c, false, out, err)
}

func (h handlers) updateDASTTarget(c *gin.Context) {
	project, target, ok := dastIDs(c)
	if !ok {
		return
	}
	var in service.UpdateDASTTargetInput
	if !bind(c, &in) {
		return
	}
	out, err := h.svc.UpdateDASTTarget(c.Request.Context(), actor(c), project, target, in)
	reply(c, false, out, err)
}

func (h handlers) verifyDASTTarget(c *gin.Context) {
	project, target, ok := dastIDs(c)
	if !ok {
		return
	}
	out, err := h.svc.VerifyDASTTarget(c.Request.Context(), actor(c), project, target)
	reply(c, false, out, err)
}

func (h handlers) dastVersions(c *gin.Context) {
	project, target, ok := dastIDs(c)
	if !ok {
		return
	}
	out, err := h.svc.DASTVersions(c.Request.Context(), actor(c), project, target, page(c))
	reply(c, false, out, err)
}

func (h handlers) dastEndpoints(c *gin.Context) {
	project, target, ok := dastIDs(c)
	if !ok {
		return
	}
	out, err := h.svc.DASTEndpoints(c.Request.Context(), actor(c), project, target, page(c))
	reply(c, false, out, err)
}

func (h handlers) dastTargetApprovals(c *gin.Context) {
	project, target, ok := dastIDs(c)
	if !ok {
		return
	}
	out, err := h.svc.DASTTargetApprovals(c.Request.Context(), actor(c), project, target)
	reply(c, false, out, err)
}

func (h handlers) requestDASTApproval(c *gin.Context) {
	project, target, ok := dastIDs(c)
	if !ok {
		return
	}
	var in service.CreateDASTApprovalInput
	if !bind(c, &in) {
		return
	}
	out, err := h.svc.RequestDASTApproval(c.Request.Context(), actor(c), project, target, in)
	reply(c, true, out, err)
}

func (h handlers) dastCredentials(c *gin.Context) {
	project, target, ok := dastIDs(c)
	if !ok {
		return
	}
	out, err := h.svc.DASTCredentials(c.Request.Context(), actor(c), project, target)
	reply(c, false, out, err)
}

func (h handlers) createDASTCredential(c *gin.Context) {
	project, target, ok := dastIDs(c)
	if !ok {
		return
	}
	var in service.CreateDASTCredentialInput
	if !bind(c, &in) {
		return
	}
	out, err := h.svc.CreateDASTCredential(c.Request.Context(), actor(c), project, target, in)
	reply(c, true, out, err)
}

func (h handlers) updateDASTCredential(c *gin.Context) {
	project, target, ok := dastIDs(c)
	if !ok {
		return
	}
	id, ok := pathID(c, "credential_id")
	if !ok {
		return
	}
	var in service.UpdateDASTCredentialInput
	if !bind(c, &in) {
		return
	}
	out, err := h.svc.UpdateDASTCredential(c.Request.Context(), actor(c), project, target, id, in)
	reply(c, false, out, err)
}

func (h handlers) deleteDASTCredential(c *gin.Context) {
	project, target, ok := dastIDs(c)
	if !ok {
		return
	}
	id, ok := pathID(c, "credential_id")
	if !ok {
		return
	}
	noContent(c, h.svc.DeleteDASTCredential(c.Request.Context(), actor(c), project, target, id))
}

func (h handlers) testDASTCredential(c *gin.Context) {
	project, target, ok := dastIDs(c)
	if !ok {
		return
	}
	id, ok := pathID(c, "credential_id")
	if !ok {
		return
	}
	out, err := h.svc.TestDASTCredential(c.Request.Context(), actor(c), project, target, id)
	replyAccepted(c, out, err)
}

func (h handlers) createDASTScan(c *gin.Context) {
	project, target, ok := dastIDs(c)
	if !ok {
		return
	}
	var in service.CreateDASTScanInput
	if !bind(c, &in) {
		return
	}
	out, err := h.svc.CreateDASTScan(c.Request.Context(), actor(c), project, target, in)
	reply(c, true, out, err)
}

// replyAccepted: a job was queued, v is how things are until it ran.
func replyAccepted[T any](c *gin.Context, v T, err error) {
	if err != nil {
		fail(c, err)
		return
	}
	response.OK(accepted{c.Writer}, c.Request, v)
}

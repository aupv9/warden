package api

import (
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/aupv9/warden/backend/internal/service"
)

// Scenarios and schedules of dynamic scan targets. None of these routes is in
// tokenRoutes: an API token may at most start a scan, not decide what it does.
func (h handlers) dastScenarioRoutes(o *gin.RouterGroup) {
	t := o.Group("/projects/:project_id/dast/targets/:target_id")
	t.GET("/schedules", h.dastSchedules)
	t.POST("/schedules", h.createDASTSchedule)
	t.PUT("/schedules/:schedule_id", h.updateDASTSchedule)
	t.DELETE("/schedules/:schedule_id", h.deleteDASTSchedule)
	t.GET("/scenarios", h.dastScenarios)
	t.POST("/scenarios", h.createDASTScenario)
	t.POST("/scenarios/validate", h.validateDASTScenario)
	t.POST("/scenarios/drafts", h.draftDASTScenarios)
	t.GET("/scenarios/:scenario_id", h.dastScenario)
	t.PATCH("/scenarios/:scenario_id", h.updateDASTScenario)
	t.DELETE("/scenarios/:scenario_id", h.deleteDASTScenario)
	t.GET("/scenarios/:scenario_id/versions", h.dastScenarioVersions)
	t.POST("/scenarios/:scenario_id/approve", h.approveDASTScenario)
}

// pathIDs reads several path parameters; ok is false when it has answered 404.
func pathIDs(c *gin.Context, names ...string) (ids []uuid.UUID, ok bool) {
	for _, n := range names {
		id, ok := pathID(c, n)
		if !ok {
			return nil, false
		}
		ids = append(ids, id)
	}
	return ids, true
}

func (h handlers) dastSchedules(c *gin.Context) {
	if id, ok := pathIDs(c, "project_id", "target_id"); ok {
		out, err := h.svc.DASTSchedules(c.Request.Context(), actor(c), id[0], id[1])
		reply(c, false, out, err)
	}
}

func (h handlers) createDASTSchedule(c *gin.Context) {
	id, ok := pathIDs(c, "project_id", "target_id")
	var in service.DASTScheduleInput
	if ok && bind(c, &in) {
		out, err := h.svc.CreateDASTSchedule(c.Request.Context(), actor(c), id[0], id[1], in)
		reply(c, true, out, err)
	}
}

func (h handlers) updateDASTSchedule(c *gin.Context) {
	id, ok := pathIDs(c, "project_id", "target_id", "schedule_id")
	var in service.DASTScheduleInput
	if ok && bind(c, &in) {
		out, err := h.svc.UpdateDASTSchedule(c.Request.Context(), actor(c), id[0], id[1], id[2], in)
		reply(c, false, out, err)
	}
}

func (h handlers) deleteDASTSchedule(c *gin.Context) {
	if id, ok := pathIDs(c, "project_id", "target_id", "schedule_id"); ok {
		noContent(c, h.svc.DeleteDASTSchedule(c.Request.Context(), actor(c), id[0], id[1], id[2]))
	}
}

func (h handlers) dastScenarios(c *gin.Context) {
	if id, ok := pathIDs(c, "project_id", "target_id"); ok {
		out, err := h.svc.DASTScenarios(c.Request.Context(), actor(c), id[0], id[1])
		reply(c, false, out, err)
	}
}

func (h handlers) createDASTScenario(c *gin.Context) {
	id, ok := pathIDs(c, "project_id", "target_id")
	var in service.CreateDASTScenarioInput
	if ok && bind(c, &in) {
		out, err := h.svc.CreateDASTScenario(c.Request.Context(), actor(c), id[0], id[1], in)
		reply(c, true, out, err)
	}
}

func (h handlers) validateDASTScenario(c *gin.Context) {
	id, ok := pathIDs(c, "project_id", "target_id")
	var in service.CreateDASTScenarioInput
	if ok && bind(c, &in) {
		out, err := h.svc.ValidateDASTScenario(c.Request.Context(), actor(c), id[0], id[1], in)
		reply(c, false, out, err)
	}
}

func (h handlers) draftDASTScenarios(c *gin.Context) {
	id, ok := pathIDs(c, "project_id", "target_id")
	var in service.DASTScenarioDraftsInput
	if ok && bind(c, &in) {
		out, err := h.svc.DraftDASTScenarios(c.Request.Context(), actor(c), id[0], id[1], in)
		reply(c, false, out, err)
	}
}

func (h handlers) dastScenario(c *gin.Context) {
	if id, ok := pathIDs(c, "project_id", "target_id", "scenario_id"); ok {
		out, err := h.svc.DASTScenario(c.Request.Context(), actor(c), id[0], id[1], id[2])
		reply(c, false, out, err)
	}
}

func (h handlers) updateDASTScenario(c *gin.Context) {
	id, ok := pathIDs(c, "project_id", "target_id", "scenario_id")
	var in service.UpdateDASTScenarioInput
	if ok && bind(c, &in) {
		out, err := h.svc.UpdateDASTScenario(c.Request.Context(), actor(c), id[0], id[1], id[2], in)
		reply(c, false, out, err)
	}
}

func (h handlers) deleteDASTScenario(c *gin.Context) {
	if id, ok := pathIDs(c, "project_id", "target_id", "scenario_id"); ok {
		noContent(c, h.svc.DeleteDASTScenario(c.Request.Context(), actor(c), id[0], id[1], id[2]))
	}
}

func (h handlers) dastScenarioVersions(c *gin.Context) {
	if id, ok := pathIDs(c, "project_id", "target_id", "scenario_id"); ok {
		out, err := h.svc.DASTScenarioVersions(c.Request.Context(), actor(c), id[0], id[1], id[2], page(c))
		reply(c, false, out, err)
	}
}

func (h handlers) approveDASTScenario(c *gin.Context) {
	id, ok := pathIDs(c, "project_id", "target_id", "scenario_id")
	var in service.ApproveDASTScenarioInput
	if ok && bind(c, &in) {
		out, err := h.svc.ApproveDASTScenario(c.Request.Context(), actor(c), id[0], id[1], id[2], in)
		reply(c, false, out, err)
	}
}

package api

import (
	"github.com/gin-gonic/gin"
)

// complianceRoutes: the compliance report. Not in tokenRoutes: API tokens
// can't call it.
func (h handlers) complianceRoutes(o *gin.RouterGroup) {
	o.GET("/compliance", h.compliance)
}

func (h handlers) compliance(c *gin.Context) {
	out, err := h.svc.Compliance(c.Request.Context(), actor(c), c.Query("standard"), c.Query("project_id"))
	reply(c, false, out, err)
}

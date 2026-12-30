package api

import "github.com/gin-gonic/gin"

// projectUpgrades: which package upgrades fix the project's vulnerabilities.
func (h handlers) projectUpgrades(c *gin.Context) {
	id, ok := pathID(c, "project_id")
	if !ok {
		return
	}
	out, err := h.svc.Upgrades(c.Request.Context(), actor(c), id)
	reply(c, false, out, err)
}

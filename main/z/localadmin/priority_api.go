package localadmin

import (
	"net/http"
	"runtime"

	"github.com/gin-gonic/gin"
	"github.com/v2fly/v2ray-core/v5/main/z/tunctl"
)

type setProcessPriorityReq struct {
	Priority string `json:"priority"`
}

// PostProcessPriority 实时调整 Windows 进程调度优先级并持久化到 agent.json。
func (h *Handler) PostProcessPriority(c *gin.Context) {
	if runtime.GOOS != "windows" {
		c.JSON(http.StatusNotImplemented, gin.H{"error": "仅支持在 Windows 上调整进程优先级"})
		return
	}
	var req setProcessPriorityReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	norm, ok := tunctl.NormalizeProcessPriority(req.Priority)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "仅支持 high、above_normal 或 normal"})
		return
	}
	_, cur, eco, err := tunctl.ApplyProcessPriority(norm)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := h.store.SaveProcessPriority(norm); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":              true,
		"priority":        norm,
		"current":         cur,
		"ecoqos_disabled": eco,
	})
}

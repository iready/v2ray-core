package localadmin

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/v2fly/v2ray-core/v5/main/z/applog"
)

// GetLogTail 返回当前活动日志尾部（含基础解析与分类），供本地管理端实时日志抽屉使用。
func (h *Handler) GetLogTail(c *gin.Context) {
	lines := 400
	if raw := c.Query("lines"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			lines = n
		}
	}
	res, err := applog.ReadTail(0, lines)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, res)
}

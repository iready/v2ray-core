package localadmin

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/v2fly/v2ray-core/v5/main/z/wire"
)

// editorClient 取当前 wire 客户端；本地模式或未连接服务端时直接返回对应错误响应。
func (h *Handler) editorClient(c *gin.Context) *wire.Client {
	if cfg, err := h.store.Load(); err == nil && cfg.EffectiveMode() == "local" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "当前为本地模式，仅远程模式支持服务端配置编辑"})
		return nil
	}
	if h.hooks.GetRS == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Rocket Agent 未启动"})
		return nil
	}
	rs := h.hooks.GetRS()
	if rs == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Rocket Agent 未启动"})
		return nil
	}
	client := rs.WireClient()
	if client == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Rocket 服务端连接未就绪"})
		return nil
	}
	return client
}

// GetMyServers 列出当前 Token 下可管理的服务端（归属人 + 行摘要）。
func (h *Handler) GetMyServers(c *gin.Context) {
	client := h.editorClient(c)
	if client == nil {
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 20*time.Second)
	defer cancel()
	result, err := client.ListEditableServers(ctx)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, result)
}

// GetMyServer 拉取单个服务端的完整可编辑配置。
func (h *Handler) GetMyServer(c *gin.Context) {
	client := h.editorClient(c)
	if client == nil {
		return
	}
	id := strings.TrimSpace(c.Param("id"))
	ctx, cancel := context.WithTimeout(c.Request.Context(), 20*time.Second)
	defer cancel()
	result, err := client.GetEditableServer(ctx, id)
	if err != nil {
		c.JSON(mapEditableServerErrorStatus(err), gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, result)
}

func mapEditableServerErrorStatus(err error) int {
	if errors.Is(err, context.DeadlineExceeded) {
		return http.StatusGatewayTimeout
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "无权") || strings.Contains(lower, "forbidden") || strings.Contains(lower, "permission") {
		return http.StatusForbidden
	}
	if strings.Contains(lower, "不存在") || strings.Contains(lower, "not found") {
		return http.StatusNotFound
	}
	return http.StatusBadGateway
}

// PutMyServer 保存并推送服务端配置。version 用于乐观锁，冲突返回 409。
func (h *Handler) PutMyServer(c *gin.Context) {
	client := h.editorClient(c)
	if client == nil {
		return
	}
	var request struct {
		ID      string         `json:"id"`
		Version int64          `json:"version"`
		Config  map[string]any `json:"config"`
	}
	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请求 JSON 无效"})
		return
	}
	pathID := strings.TrimSpace(c.Param("id"))
	if pathID == "" || request.Config == nil || (request.ID != "" && request.ID != pathID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Server id 与 config 必填且一致"})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 45*time.Second)
	defer cancel()
	result, err := client.SaveEditableServer(ctx, pathID, request.Version, request.Config)
	if err != nil {
		status := http.StatusUnprocessableEntity
		if strings.Contains(err.Error(), "已被管理员或另一客户端更新") {
			status = http.StatusConflict
		}
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, result)
}

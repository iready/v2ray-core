package localadmin

import (
	"net/http"
	goruntime "runtime"

	"github.com/gin-gonic/gin"
	"github.com/v2fly/v2ray-core/v5/main/z/regService"
	"github.com/v2fly/v2ray-core/v5/main/z/tunctl"
)

type AutostartStatus struct {
	Elevated   bool   `json:"elevated"`
	Installed  bool   `json:"installed"`
	Restarting bool   `json:"restarting,omitempty"`
	Message    string `json:"message,omitempty"`
}

func (h *Handler) GetAutostart(c *gin.Context) {
	c.JSON(http.StatusOK, AutostartStatus{
		Elevated:  tunctl.IsElevated(),
		Installed: regService.AutoStartInstalled(),
	})
}

func (h *Handler) PostAutostartInstall(c *gin.Context) {
	if tunctl.IsElevated() {
		if err := regService.InstallAutoStart(); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, AutostartStatus{
			Elevated:  true,
			Installed: true,
			Message:   "已开启登录提权自启",
		})
		return
	}
	if goruntime.GOOS != "windows" {
		if err := regService.InstallAutoStartKeepCaller(); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		restarting := h.hooks.RequestShutdown != nil
		c.JSON(http.StatusOK, AutostartStatus{
			Elevated:   false,
			Installed:  true,
			Restarting: restarting,
			Message:    "已开启登录提权自启，正在自动切换到后台提权实例…",
		})
		if restarting {
			h.requestExit("admin_elevate_restart")
		}
		return
	}
	if err := regService.InstallAutoStartWithUAC(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, AutostartStatus{
		Elevated:  false,
		Installed: true,
		Message:   "已开启登录提权自启；未提权时可点「立即提权重启」",
	})
}

func (h *Handler) PostAutostartUninstall(c *gin.Context) {
	var err error
	if tunctl.IsElevated() {
		err = regService.UninstallAutoStart()
	} else {
		err = regService.UninstallAutoStartWithUAC()
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	msg := "已关闭提权自启"
	if goruntime.GOOS == "darwin" && tunctl.IsElevated() && regService.ManagedByLaunchAgent() {
		msg = "已关闭登录提权自启（当前运行实例不受影响，重启后不再自动拉起）"
	}
	c.JSON(http.StatusOK, AutostartStatus{
		Elevated:  tunctl.IsElevated(),
		Installed: false,
		Message:   msg,
	})
}

func (h *Handler) PostAutostartRelaunch(c *gin.Context) {
	if tunctl.IsElevated() {
		c.JSON(http.StatusOK, AutostartStatus{
			Elevated:  true,
			Installed: regService.AutoStartInstalled(),
			Message:   "当前已是管理员权限",
		})
		return
	}
	if !regService.AutoStartInstalled() {
		c.JSON(http.StatusBadRequest, gin.H{"error": "请先开启提权自启"})
		return
	}
	if h.hooks.RequestShutdown == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "shutdown hook unavailable"})
		return
	}
	if err := spawnElevatedRelaunch(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, AutostartStatus{
		Elevated:   false,
		Installed:  true,
		Restarting: true,
		Message:    "正在提权重启，本窗口即将关闭",
	})
	h.requestExit("admin_elevate_restart")
}

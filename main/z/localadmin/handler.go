package localadmin

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/v2fly/v2ray-core/v5/main/z/rocket"
	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
	"github.com/v2fly/v2ray-core/v5/main/z/tunctl"
)

// Hooks 本地后台与 agent 生命周期集成。
type Hooks struct {
	GetRS           func() *rocket.RS
	GetConfig       func() AgentConfig
	OnSave          func(AgentConfig) error
	OnReconnect     func() error
	OnRebootstrap   func() error
	OnReloadLocal   func() error
	RequestShutdown func(string)
}

type Handler struct {
	store     *Store
	hooks     Hooks
	csrfToken string
	csrfErr   error
}

func NewHandler(store *Store, hooks Hooks) *Handler {
	defaultTrafficSampler.start()
	token := make([]byte, 32)
	_, err := rand.Read(token)
	return &Handler{store: store, hooks: hooks, csrfToken: hex.EncodeToString(token), csrfErr: err}
}

func (h *Handler) GetSession(c *gin.Context) {
	if h.csrfErr != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "本地会话安全令牌初始化失败"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"csrf_token": h.csrfToken})
}

func (h *Handler) GetStatus(c *gin.Context) {
	cfg := h.hooks.GetConfig()
	rs := h.hooks.GetRS()
	file, fileErr := h.store.RVStore().Load()
	var rt rvstore.Runtime
	if fileErr == nil && file != nil {
		rt = file.Runtime
	}
	snap := BuildStatus(rs, cfg, rt)
	if !snap.TunInConfig {
		if has, ok := h.store.RVStore().CachedConfigHasTUN(tunctl.HasTUNService); ok {
			snap.TunInConfig = has
		}
	}
	if fileErr == nil && file != nil {
		snap.TunLocalUse = file.Tun.Use
		if snap.OS == "windows" {
			if target, ok := tunctl.NormalizeProcessPriority(file.ProcessPriority); ok {
				snap.ProcessPriorityTarget = target
			}
		}
	}
	c.JSON(http.StatusOK, snap)
}

func (h *Handler) GetConfig(c *gin.Context) {
	cfg := h.hooks.GetConfig()
	c.JSON(http.StatusOK, cfg.Masked())
}

func (h *Handler) PutConfig(c *gin.Context) {
	var incoming AgentConfig
	if err := c.ShouldBindJSON(&incoming); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	current, _ := h.store.Load()
	if incoming.Token == "" || incoming.Token == "***" || (len(incoming.Token) > 4 && incoming.Token[len(incoming.Token)-3:] == "***") {
		incoming.Token = current.Token
	}
	if incoming.TLS.P12Pass == "***" {
		incoming.TLS.P12Pass = current.TLS.P12Pass
	}
	if err := incoming.Validate(); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if incoming.Mode == "" {
		incoming.Mode = incoming.EffectiveMode()
	}
	if err := h.store.Save(incoming); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if h.hooks.OnSave != nil {
		if err := h.hooks.OnSave(incoming); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}
	c.JSON(http.StatusOK, incoming.Masked())
}

func (h *Handler) PostReconnect(c *gin.Context) {
	if h.hooks.OnReconnect == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "agent not ready"})
		return
	}
	if err := h.hooks.OnReconnect(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (h *Handler) GetTunStatus(c *gin.Context) {
	c.JSON(http.StatusOK, tunctl.Default().Status())
}

func (h *Handler) canReloadLocal() bool {
	return h.hooks.OnReloadLocal != nil || h.hooks.OnRebootstrap != nil
}

func (h *Handler) reloadLocal() error {
	if h.hooks.OnReloadLocal != nil {
		return h.hooks.OnReloadLocal()
	}
	if h.hooks.OnRebootstrap != nil {
		return h.hooks.OnRebootstrap()
	}
	return nil
}

func (h *Handler) PostTunEnable(c *gin.Context) {
	if !h.canReloadLocal() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "agent not ready"})
		return
	}
	profile, err := h.store.LoadTunProfile()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	prev := profile
	profile.Use = true
	if err := h.persistTunProfile(profile); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := h.reloadLocal(); err != nil {
		_ = h.persistTunProfile(prev)
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, tunctl.Default().Status())
}

func (h *Handler) PostTunDisable(c *gin.Context) {
	if !h.canReloadLocal() {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "agent not ready"})
		return
	}
	profile, err := h.store.LoadTunProfile()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	prev := profile
	profile.Use = false
	if err := h.persistTunProfile(profile); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := h.reloadLocal(); err != nil {
		_ = h.persistTunProfile(prev)
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, tunctl.Default().Status())
}

func (h *Handler) PostTunInstallHelper(c *gin.Context) {
	if err := tunctl.InstallHelper(tunctl.HelperBinaryPath()); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "helper_installed": tunctl.Default().HelperInstalled()})
}

func (h *Handler) PostTunUninstallHelper(c *gin.Context) {
	if err := tunctl.UninstallHelper(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "helper_installed": tunctl.Default().HelperInstalled()})
}

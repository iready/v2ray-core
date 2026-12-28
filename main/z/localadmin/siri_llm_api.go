package localadmin

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/v2fly/v2ray-core/v5/main/z/mitmctl"
	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
	"github.com/v2fly/v2ray-core/v5/main/z/sirillm"
)

type SiriLLMProfileResponse struct {
	Profile rvstore.SiriLLMProfile `json:"profile"`
	Status  sirillm.Status         `json:"status"`
	CA      *mitmctl.CATrustStatus `json:"ca,omitempty"`
}

func (h *Handler) GetSiriLLMStatus(c *gin.Context) {
	ca, _ := mitmctl.Default().CAInfo()
	c.JSON(http.StatusOK, gin.H{
		"status": sirillm.Default().Status(),
		"ca":     ca,
	})
}

func (h *Handler) GetSiriLLMProfile(c *gin.Context) {
	p, err := h.store.RVStore().LoadSiriLLMProfile()
	if err != nil {
		p = sirillm.Default().Profile()
	}
	ca, _ := mitmctl.Default().CAInfo()
	c.JSON(http.StatusOK, SiriLLMProfileResponse{
		Profile: p,
		Status:  sirillm.Default().Status(),
		CA:      ca,
	})
}

func (h *Handler) PutSiriLLMProfile(c *gin.Context) {
	var req rvstore.SiriLLMProfile
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid json: " + err.Error()})
		return
	}
	req.Initialized = true
	if err := h.store.RVStore().SaveSiriLLMProfile(req); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	saved, _ := h.store.RVStore().LoadSiriLLMProfile()
	if err := mitmctl.Default().ApplySiriLLM(saved); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	ca, _ := mitmctl.Default().CAInfo()
	c.JSON(http.StatusOK, SiriLLMProfileResponse{
		Profile: saved,
		Status:  sirillm.Default().Status(),
		CA:      ca,
	})
}

func (h *Handler) PostSiriLLMEnable(c *gin.Context) {
	p, err := h.store.RVStore().LoadSiriLLMProfile()
	if err != nil {
		p = rvstore.DefaultSiriLLMProfile()
	}
	p.Initialized = true
	p.Enabled = true
	if err := h.store.RVStore().SaveSiriLLMProfile(p); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := mitmctl.Default().ApplySiriLLM(p); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	ca, _ := mitmctl.Default().CAInfo()
	c.JSON(http.StatusOK, SiriLLMProfileResponse{
		Profile: p,
		Status:  sirillm.Default().Status(),
		CA:      ca,
	})
}

func (h *Handler) PostSiriLLMDisable(c *gin.Context) {
	p, err := h.store.RVStore().LoadSiriLLMProfile()
	if err != nil {
		p = rvstore.DefaultSiriLLMProfile()
	}
	p.Initialized = true
	p.Enabled = false
	if err := h.store.RVStore().SaveSiriLLMProfile(p); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := mitmctl.Default().ApplySiriLLM(p); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	ca, _ := mitmctl.Default().CAInfo()
	c.JSON(http.StatusOK, SiriLLMProfileResponse{
		Profile: p,
		Status:  sirillm.Default().Status(),
		CA:      ca,
	})
}

func (h *Handler) PostSiriLLMTest(c *gin.Context) {
	p := sirillm.Default().Profile()
	if c.Request.ContentLength > 0 {
		var incoming rvstore.SiriLLMProfile
		if err := c.ShouldBindJSON(&incoming); err == nil {
			incoming.Initialized = true
			p = incoming
		}
	}
	reply, ms, err := sirillm.Default().TestModel(c.Request.Context(), p)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"ok": false, "latency_ms": ms, "error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "latency_ms": ms, "reply": reply})
}

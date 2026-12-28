package localadmin

import (
	"embed"
	"net/http"
	"strings"

	"github.com/gin-contrib/gzip"
	"github.com/gin-contrib/static"
	"github.com/gin-gonic/gin"
)

func NewRouter(h *Handler, buildFS embed.FS, indexPage []byte) *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(gin.Recovery())

	r.Use(localRequestGuard(h))
	api := r.Group("/api")
	api.GET("/session", h.GetSession)
	api.GET("/status", h.GetStatus)
	api.GET("/config", h.GetConfig)
	api.GET("/config/server", h.GetServerConfig)
	api.GET("/my-servers", h.GetMyServers)
	api.GET("/my-servers/:id", h.GetMyServer)
	api.PUT("/my-servers/:id", h.PutMyServer)
	api.PUT("/config", h.PutConfig)
	api.POST("/reconnect", h.PostReconnect)
	api.POST("/restart", h.PostRestart)
	api.POST("/stop", h.PostStop)
	api.GET("/tun/status", h.GetTunStatus)
	api.GET("/tun/profile", h.GetTunProfile)
	api.PUT("/tun/profile", h.PutTunProfile)
	api.GET("/tun/topology", h.GetTunTopology)
	api.GET("/flow/entrypoints", h.GetFlowEntrypoints)
	api.POST("/flow/trace", h.PostFlowTrace)
	api.GET("/logs/tail", h.GetLogTail)
	api.GET("/log/profile", h.GetLogProfile)
	api.PUT("/log/profile", h.PutLogProfile)
	api.GET("/mitm/status", h.GetMitmStatus)
	api.GET("/mitm/profile", h.GetMitmProfile)
	api.PUT("/mitm/profile", h.PutMitmProfile)
	api.POST("/mitm/enable", h.PostMitmEnable)
	api.POST("/mitm/disable", h.PostMitmDisable)
	api.GET("/mitm/ca.pem", h.GetMitmCA)
	api.GET("/mitm/ca.cer", h.GetMitmCA)
	api.GET("/mitm/ca.mobileconfig", h.GetMitmCAMobileConfig)
	api.GET("/mitm/ca.android", h.GetMitmCAAndroid)
	api.GET("/mitm/ca.base64", h.GetMitmCABase64)
	api.GET("/mitm/ca/info", h.GetMitmCAInfo)
	api.POST("/mitm/ca/install", h.PostMitmCAInstall)
	api.POST("/mitm/ca/uninstall", h.PostMitmCAUninstall)
	api.POST("/mitm/ca/portal/start", h.PostMitmCAPortalStart)
	api.POST("/mitm/ca/portal/stop", h.PostMitmCAPortalStop)
	api.POST("/mitm/ca/import", h.PostMitmCAImport)
	api.POST("/mitm/ca/reset", h.PostMitmCAReset)
	api.POST("/mitm/ignore-host", h.PostMitmIgnoreHost)
	api.POST("/mitm/host-cert/parse", h.PostMitmHostCertParse)
	api.GET("/mitm/flows", h.GetMitmFlows)
	api.GET("/mitm/flows/export.har", h.GetMitmFlowsHAR)
	api.GET("/mitm/flows/:id/body", h.GetMitmFlowBody)
	api.GET("/mitm/flows/:id/curl", h.GetMitmFlowCurl)
	api.GET("/mitm/flows/:id", h.GetMitmFlow)
	api.DELETE("/mitm/flows", h.DeleteMitmFlows)
	api.POST("/mitm/replay", h.PostMitmReplay)
	api.GET("/siri-llm/status", h.GetSiriLLMStatus)
	api.GET("/siri-llm/profile", h.GetSiriLLMProfile)
	api.PUT("/siri-llm/profile", h.PutSiriLLMProfile)
	api.POST("/siri-llm/enable", h.PostSiriLLMEnable)
	api.POST("/siri-llm/disable", h.PostSiriLLMDisable)
	api.POST("/siri-llm/test", h.PostSiriLLMTest)
	api.GET("/faults/copy", h.GetFaultCopy)
	api.POST("/faults/clear", h.PostFaultClear)
	api.POST("/tun/enable", h.PostTunEnable)
	api.POST("/tun/disable", h.PostTunDisable)
	api.POST("/tun/install-helper", h.PostTunInstallHelper)
	api.POST("/tun/uninstall-helper", h.PostTunUninstallHelper)
	api.GET("/autostart", h.GetAutostart)
	api.POST("/autostart/install", h.PostAutostartInstall)
	api.POST("/autostart/uninstall", h.PostAutostartUninstall)
	api.POST("/autostart/relaunch", h.PostAutostartRelaunch)
	api.POST("/process/priority", h.PostProcessPriority)
	api.POST("/diagnose", h.PostDiagnose)
	api.POST("/outbounds/reach", h.PostOutboundReach)
	api.GET("/domain-route-requests", h.GetDomainRouteRequests)
	api.POST("/domain-route-requests", h.PostDomainRouteRequest)
	api.POST("/domain-route-requests/flush", h.PostDomainRouteRequestFlush)

	r.Use(gzip.Gzip(gzip.DefaultCompression))
	r.Use(static.Serve("/", static.EmbedFolder(buildFS, WebDistRoot)))
	r.NoRoute(func(c *gin.Context) {
		if strings.HasPrefix(c.Request.URL.Path, "/api") {
			c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
			return
		}
		c.Data(http.StatusOK, "text/html; charset=utf-8", indexPage)
	})
	return r
}

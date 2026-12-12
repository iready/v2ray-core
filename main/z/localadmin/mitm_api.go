package localadmin

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/v2fly/v2ray-core/v5/main/z/mitmctl"
	"github.com/v2fly/v2ray-core/v5/main/z/rocket"
	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
)

// MitmProfileResponse 出口抓包配置 + 运行态。
type MitmProfileResponse struct {
	Enabled            bool                        `json:"enabled"`
	OutboundTags       []string                    `json:"outbound_tags,omitempty"`
	Hosts              []string                    `json:"hosts,omitempty"`
	SslInsecure        bool                        `json:"ssl_insecure,omitempty"`
	SSLMode            string                      `json:"ssl_mode,omitempty"`
	IncludeHosts       []string                    `json:"include_hosts,omitempty"`
	IgnoreHosts        []string                    `json:"ignore_hosts,omitempty"`
	MediaBypass        bool                        `json:"media_bypass,omitempty"`
	MapRemote          []rvstore.MitmMapRemoteRule `json:"map_remote,omitempty"`
	RewriteRules       []rvstore.MitmRewriteRule   `json:"rewrite_rules,omitempty"`
	HostCerts          []rvstore.MitmHostCertRule  `json:"host_certs,omitempty"`
	Report             rvstore.MitmReportConfig    `json:"report,omitempty"`
	Running            bool                        `json:"running"`
	TappedCount        uint64                      `json:"tapped_count"`
	CACertPath         string                      `json:"ca_cert_path,omitempty"`
	Error              string                      `json:"error,omitempty"`
	AvailableOutbounds []rocket.OutboundSnapshot   `json:"available_outbounds,omitempty"`
}

func redactReportConfig(in rvstore.MitmReportConfig) rvstore.MitmReportConfig {
	out := in
	if strings.TrimSpace(in.Secret) != "" {
		out.HasSecret = true
	}
	out.Secret = ""
	if out.Hosts == nil {
		out.Hosts = []string{}
	}
	return out
}

func mergeReportSecret(incoming, existing rvstore.MitmReportConfig) rvstore.MitmReportConfig {
	out := incoming
	out.HasSecret = false
	if strings.TrimSpace(out.Secret) == "" {
		out.Secret = existing.Secret
	}
	return out
}

// listTappableOutbounds 返回抓包台可选的全部出站（包含 freedom 直连与远端代理，排除 dns/blackhole/loopback）。
func (h *Handler) listTappableOutbounds() []rocket.OutboundSnapshot {
	if h == nil || h.hooks.GetRS == nil {
		return nil
	}
	raw := rocket.ListOutbounds(h.hooks.GetRS())
	if len(raw) == 0 {
		return nil
	}
	out := make([]rocket.OutboundSnapshot, 0, len(raw))
	for _, ob := range raw {
		tag := strings.TrimSpace(ob.Tag)
		proto := strings.ToLower(strings.TrimSpace(ob.Protocol))
		if tag == "" || proto == "dns" || proto == "blackhole" || proto == "loopback" {
			continue
		}
		out = append(out, ob)
	}
	return out
}

func (h *Handler) mitmProfileResponse(profile rvstore.MitmProfile, st mitmctl.Status) MitmProfileResponse {
	mode := profile.SSLMode
	if mode == "" {
		mode = "exclude"
	}
	return MitmProfileResponse{
		Enabled:            profile.Enabled,
		OutboundTags:       profile.OutboundTags,
		Hosts:              profile.Hosts,
		SslInsecure:        profile.SslInsecure,
		SSLMode:            mode,
		IncludeHosts:       profile.IncludeHosts,
		IgnoreHosts:        profile.IgnoreHosts,
		MediaBypass:        profile.MediaBypass,
		MapRemote:          profile.MapRemote,
		RewriteRules:       profile.RewriteRules,
		HostCerts:          redactHostCertKeys(profile.HostCerts),
		Report:             redactReportConfig(profile.Report),
		Running:            st.Running,
		TappedCount:        st.TappedCount,
		CACertPath:         st.CACertPath,
		Error:              st.Error,
		AvailableOutbounds: h.listTappableOutbounds(),
	}
}

// redactHostCertKeys：HTTP 响应不回传私钥；仅标记 has_key。
func redactHostCertKeys(in []rvstore.MitmHostCertRule) []rvstore.MitmHostCertRule {
	if len(in) == 0 {
		return in
	}
	out := make([]rvstore.MitmHostCertRule, len(in))
	for i, r := range in {
		out[i] = r
		if strings.TrimSpace(r.KeyPEM) != "" {
			out[i].HasKey = true
		}
		out[i].KeyPEM = ""
	}
	return out
}

// mergeHostCertKeys：客户端保存时若 key_pem 为空，保留磁盘上同 id/host 的旧钥。
func mergeHostCertKeys(incoming, existing []rvstore.MitmHostCertRule) []rvstore.MitmHostCertRule {
	if len(incoming) == 0 {
		return incoming
	}
	byID := make(map[string]rvstore.MitmHostCertRule, len(existing))
	byHost := make(map[string]rvstore.MitmHostCertRule, len(existing))
	for _, e := range existing {
		if e.ID != "" {
			byID[e.ID] = e
		}
		h := strings.ToLower(strings.TrimSpace(e.Host))
		if h != "" {
			byHost[h] = e
		}
	}
	out := make([]rvstore.MitmHostCertRule, len(incoming))
	copy(out, incoming)
	for i := range out {
		out[i].HasKey = false // 不落盘
		if strings.TrimSpace(out[i].KeyPEM) != "" {
			continue
		}
		var old rvstore.MitmHostCertRule
		var ok bool
		if out[i].ID != "" {
			old, ok = byID[out[i].ID]
		}
		if !ok {
			old, ok = byHost[strings.ToLower(strings.TrimSpace(out[i].Host))]
		}
		if ok {
			out[i].KeyPEM = old.KeyPEM
			if strings.TrimSpace(out[i].CertPEM) == "" {
				out[i].CertPEM = old.CertPEM
			}
		}
	}
	return out
}

func (h *Handler) GetMitmStatus(c *gin.Context) {
	c.JSON(http.StatusOK, mitmctl.Default().Status())
}

func (h *Handler) GetMitmProfile(c *gin.Context) {
	profile, err := h.store.LoadMitmProfile()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, h.mitmProfileResponse(profile, mitmctl.Default().Status()))
}

func (h *Handler) PutMitmProfile(c *gin.Context) {
	var incoming rvstore.MitmProfile
	if err := c.ShouldBindJSON(&incoming); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if existing, err := h.store.LoadMitmProfile(); err == nil {
		incoming.HostCerts = mergeHostCertKeys(incoming.HostCerts, existing.HostCerts)
		incoming.Report = mergeReportSecret(incoming.Report, existing.Report)
	}
	if err := h.persistMitmProfile(incoming); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	saved, _ := h.store.LoadMitmProfile()
	c.JSON(http.StatusOK, h.mitmProfileResponse(saved, mitmctl.Default().Status()))
}

func (h *Handler) PostMitmEnable(c *gin.Context) {
	profile, err := h.store.LoadMitmProfile()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	profile.Enabled = true
	if err := h.persistMitmProfile(profile); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, mitmctl.Default().Status())
}

func (h *Handler) PostMitmDisable(c *gin.Context) {
	profile, err := h.store.LoadMitmProfile()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	profile.Enabled = false
	if err := h.persistMitmProfile(profile); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, mitmctl.Default().Status())
}

func (h *Handler) GetMitmCA(c *gin.Context) {
	format := strings.ToLower(strings.TrimSpace(c.DefaultQuery("format", "cer")))
	if format == "pem" {
		pemBytes, err := mitmctl.Default().CACertPEM()
		if err != nil {
			c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
			return
		}
		c.Header("Content-Disposition", `attachment; filename="rocket-mitm-ca.pem"`)
		c.Data(http.StatusOK, "application/x-pem-file", pemBytes)
		return
	}
	der, err := mitmctl.Default().CACertDER()
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	// iOS 隔空投送 / 设置安装认 DER .cer；带 bag 头的 PEM 会报「无效的描述文件」
	c.Header("Content-Disposition", `attachment; filename="rocket-mitm-ca.cer"`)
	c.Data(http.StatusOK, "application/x-x509-ca-cert", der)
}

type mitmCAInfoResp struct {
	Status *mitmctl.CATrustStatus   `json:"status"`
	Guides mitmctl.RuntimeEnvGuides `json:"guides"`
	Portal mitmctl.CAPortalStatus   `json:"portal"`
}

func buildMitmCAInfoResp(st *mitmctl.CATrustStatus) mitmCAInfoResp {
	return mitmCAInfoResp{
		Status: st,
		Guides: mitmctl.BuildRuntimeEnvGuides(st.PEMPath, st.AndroidHash),
		Portal: mitmctl.Default().CAPortalStatus(),
	}
}

func (h *Handler) GetMitmCAInfo(c *gin.Context) {
	st, err := mitmctl.Default().CAInfo()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, buildMitmCAInfoResp(st))
}

func (h *Handler) PostMitmCAInstall(c *gin.Context) {
	st, err := mitmctl.Default().InstallCATrust()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, buildMitmCAInfoResp(st))
}

func (h *Handler) PostMitmCAUninstall(c *gin.Context) {
	st, err := mitmctl.Default().UninstallCATrust()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, buildMitmCAInfoResp(st))
}

func (h *Handler) GetMitmCAMobileConfig(c *gin.Context) {
	data, err := mitmctl.Default().MobileConfig()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.Header("Content-Disposition", `attachment; filename="rocket-mitm-ca.mobileconfig"`)
	c.Data(http.StatusOK, "application/x-apple-aspen-config", data)
}

func (h *Handler) GetMitmCAAndroid(c *gin.Context) {
	name, pemBytes, err := mitmctl.Default().AndroidCertPEM()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	c.Data(http.StatusOK, "application/x-pem-file", pemBytes)
}

func (h *Handler) PostMitmCAPortalStart(c *gin.Context) {
	st, err := mitmctl.Default().StartCAPortal(0)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, st)
}

func (h *Handler) PostMitmCAPortalStop(c *gin.Context) {
	c.JSON(http.StatusOK, mitmctl.Default().StopCAPortal())
}

type mitmIgnoreHostReq struct {
	Host string `json:"host"`
}

func (h *Handler) PostMitmIgnoreHost(c *gin.Context) {
	var req mitmIgnoreHostReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	rawHost := strings.TrimSpace(req.Host)
	if rawHost == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "host 不能为空"})
		return
	}
	if hh, _, err := net.SplitHostPort(rawHost); err == nil && strings.TrimSpace(hh) != "" {
		rawHost = hh
	}
	host := strings.ToLower(strings.TrimSpace(rawHost))

	profile, err := h.store.LoadMitmProfile()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	exists := false
	for _, existing := range profile.IgnoreHosts {
		if strings.EqualFold(strings.TrimSpace(existing), host) {
			exists = true
			break
		}
	}
	if !exists {
		profile.IgnoreHosts = append(profile.IgnoreHosts, host)
	}
	if err := h.persistMitmProfile(profile); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	saved, err := h.store.LoadMitmProfile()
	if err != nil {
		saved = profile
	}
	c.JSON(http.StatusOK, h.mitmProfileResponse(saved, mitmctl.Default().Status()))
}

func (h *Handler) GetMitmCABase64(c *gin.Context) {
	kind := c.DefaultQuery("kind", "cert")
	content, err := mitmctl.Default().ExportCABase64(kind)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"kind": kind, "content": content})
}

type mitmCAImportReq struct {
	Content  string `json:"content"`
	Password string `json:"password"`
}

func (h *Handler) PostMitmCAImport(c *gin.Context) {
	var req mitmCAImportReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := mitmctl.Default().ImportCAContent(req.Content, req.Password); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	profile, _ := h.store.LoadMitmProfile()
	c.JSON(http.StatusOK, h.mitmProfileResponse(profile, mitmctl.Default().Status()))
}

func (h *Handler) PostMitmCAReset(c *gin.Context) {
	if err := mitmctl.Default().ResetCA(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	profile, _ := h.store.LoadMitmProfile()
	c.JSON(http.StatusOK, h.mitmProfileResponse(profile, mitmctl.Default().Status()))
}

type mitmHostCertParseReq struct {
	Content  string `json:"content"`
	Password string `json:"password"`
}

func (h *Handler) PostMitmHostCertParse(c *gin.Context) {
	var req mitmHostCertParseReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	certPEM, keyPEM, err := mitmctl.ParseHostCertMaterial(req.Content, req.Password)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"cert_pem": certPEM, "key_pem": keyPEM})
}

func parseFlowFilter(c *gin.Context) mitmctl.FlowFilter {
	minDur, _ := strconv.ParseInt(c.Query("min_duration_ms"), 10, 64)
	limit, _ := strconv.Atoi(c.Query("limit"))
	offset, _ := strconv.Atoi(c.Query("offset"))
	onlyMatched := c.Query("only_matched") == "1" || strings.EqualFold(c.Query("only_matched"), "true")
	return mitmctl.FlowFilter{
		Q:             c.Query("q"),
		Host:          c.Query("host"),
		Path:          c.Query("path"),
		Method:        c.Query("method"),
		Status:        c.Query("status"),
		OutboundTag:   c.Query("outbound_tag"),
		ContentType:   c.Query("content_type"),
		MinDurationMs: minDur,
		OnlyMatched:   onlyMatched,
		Limit:         limit,
		Offset:        offset,
	}
}

func (h *Handler) GetMitmFlows(c *gin.Context) {
	flows, total, filtered := mitmctl.Default().Flows().Filter(parseFlowFilter(c))
	c.JSON(http.StatusOK, gin.H{
		"flows":    flows,
		"total":    total,
		"filtered": filtered,
	})
}

func (h *Handler) GetMitmFlow(c *gin.Context) {
	id := c.Param("id")
	full := c.Query("full") == "1" || strings.EqualFold(c.Query("full"), "true")
	detail, ok := mitmctl.Default().Flows().GetWithOptions(id, full)
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "flow not found"})
		return
	}
	c.JSON(http.StatusOK, detail)
}

func (h *Handler) GetMitmFlowBody(c *gin.Context) {
	id := c.Param("id")
	side := c.DefaultQuery("side", "resp")
	body, ct, ok := mitmctl.Default().Flows().RawBody(id, side)
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "flow not found"})
		return
	}
	if ct == "" {
		ct = "application/octet-stream"
	}
	if c.Query("download") == "1" {
		c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-%s.bin"`, id, side))
	}
	c.Data(http.StatusOK, ct, body)
}

func (h *Handler) GetMitmFlowCurl(c *gin.Context) {
	id := c.Param("id")
	shell := c.DefaultQuery("shell", "bash")
	fs := mitmctl.Default().Flows()
	detail, ok := fs.GetWithOptions(id, true)
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "flow not found"})
		return
	}
	rawReq, _, _ := fs.RawBody(id, "req")
	c.JSON(http.StatusOK, gin.H{
		"shell": shell,
		"curl":  mitmctl.BuildCurl(detail, rawReq, shell),
	})
}

func (h *Handler) GetMitmFlowsHAR(c *gin.Context) {
	snaps := mitmctl.Default().Flows().Snapshots(parseFlowFilter(c))
	raw, err := mitmctl.BuildHAR(snaps)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.Header("Content-Disposition", `attachment; filename="rocket-mitm-flows.har"`)
	c.Data(http.StatusOK, "application/json; charset=utf-8", raw)
}

func (h *Handler) PostMitmReplay(c *gin.Context) {
	var req mitmctl.ReplayRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	detail, err := mitmctl.Default().Replay(c.Request.Context(), req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "flow": detail})
		return
	}
	c.JSON(http.StatusOK, detail)
}

func (h *Handler) DeleteMitmFlows(c *gin.Context) {
	mitmctl.Default().Flows().Clear()
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (h *Handler) persistMitmProfile(profile rvstore.MitmProfile) error {
	if err := h.store.SaveMitmProfile(profile); err != nil {
		return err
	}
	return mitmctl.Default().Apply(profile)
}

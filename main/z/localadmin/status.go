package localadmin

import (
	"runtime"
	"sort"
	"time"

	"github.com/v2fly/v2ray-core/v5/app/tun/singtun"
	"github.com/v2fly/v2ray-core/v5/main/z/applog"
	"github.com/v2fly/v2ray-core/v5/main/z/connlog"
	"github.com/v2fly/v2ray-core/v5/main/z/mitmctl"
	pb "github.com/v2fly/v2ray-core/v5/main/z/proto"
	"github.com/v2fly/v2ray-core/v5/main/z/regService"
	"github.com/v2fly/v2ray-core/v5/main/z/rocket"
	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
	"github.com/v2fly/v2ray-core/v5/main/z/tunctl"
)

// ServerInstanceStatus 单个 v2ray 实例健康快照。
type ServerInstanceStatus struct {
	Key           string `json:"key"`
	Status        string `json:"status"`
	Version       int32  `json:"version"`
	Healthy       bool   `json:"healthy"`
	LastHeartbeat string `json:"last_heartbeat,omitempty"`
	LastError     string `json:"last_error,omitempty"`
}

// StatusSnapshot 本地后台状态 API 响应。
type StatusSnapshot struct {
	Mode            string                    `json:"mode"`
	WireConnected   bool                      `json:"wire_connected"`
	TokenVersion    int32                     `json:"token_version"`
	ServerKeys      []string                  `json:"server_keys"`
	ServerCount     int                       `json:"server_count"`
	HealthyCount    int                       `json:"healthy_count"`
	Servers         []ServerInstanceStatus    `json:"servers"`
	LastError       string                    `json:"last_error"`
	ConnectedAt     string                    `json:"connected_at,omitempty"`
	StartedAt       string                    `json:"started_at,omitempty"`
	ConfigPath      string                    `json:"config_path"`
	AgentReady      bool                      `json:"agent_ready"`
	AgentPID        int                       `json:"agent_pid"`
	AdminPort       int                       `json:"admin_port"`
	Addr            string                    `json:"addr,omitempty"`
	TunEnabled      bool                      `json:"tun_enabled"`
	TunHelper       bool                      `json:"tun_helper_installed"`
	TunIfName       string                    `json:"tun_if_name,omitempty"`
	TunInConfig     bool                      `json:"tun_in_config"`
	TunLocalUse     bool                      `json:"tun_local_use"`
	TunOwnerKey     string                    `json:"tun_owner_key,omitempty"`
	TunActive       bool                      `json:"tun_active"`
	TunDegraded     string                    `json:"tun_degraded_reason,omitempty"`
	TunHijack       bool                      `json:"tun_hijack"`
	TunHijackPaused string                    `json:"tun_hijack_paused,omitempty"`
	TunBindIface    string                    `json:"tun_bind_interface,omitempty"`
	TunBindAuto     bool                      `json:"tun_bind_auto"`
	Elevated              bool                      `json:"elevated"`
	Autostart             bool                      `json:"autostart_installed"`
	ProcessPriority       string                    `json:"process_priority,omitempty"`
	ProcessPriorityLow    bool                      `json:"process_priority_low,omitempty"`
	ProcessPriorityTarget string                    `json:"process_priority_target,omitempty"`
	EcoQoSDisabled        bool                      `json:"ecoqos_disabled,omitempty"`
	ClientBuild           string                    `json:"client_build,omitempty"`
	ExePath         string                    `json:"exe_path,omitempty"`
	OS              string                    `json:"os"`
	Features        PlatformFeatures          `json:"features"`
	Outbounds       []rocket.OutboundSnapshot `json:"outbounds"`
	Inbounds        []rocket.InboundSnapshot  `json:"inbounds"`
	Goroutines          int                       `json:"goroutines"`
	HeapMB              uint64                    `json:"heap_mb"`
	UDPFlows            int                       `json:"udp_flows"`
	TCPFlows            int                       `json:"tcp_flows"`
	ActiveConns         int                       `json:"active_conns"`
	UploadBytes         uint64                    `json:"upload_bytes"`
	DownloadBytes       uint64                    `json:"download_bytes"`
	UploadBPS           uint64                    `json:"upload_bps"`
	DownloadBPS         uint64                    `json:"download_bps"`
	TrafficHistory      []TrafficSample           `json:"traffic_history"`
	DirectUploadBytes   uint64                    `json:"direct_upload_bytes"`
	DirectDownloadBytes uint64                    `json:"direct_download_bytes"`
	DirectActiveConns   int                       `json:"direct_active_conns"`
	MitmRunning         bool                      `json:"mitm_running"`
	MitmTappedCount     uint64                    `json:"mitm_tapped_count"`
	Faults              []connlog.Fault           `json:"faults"`
}

// PlatformFeatures 管理后台按本机系统展示的能力开关。
type PlatformFeatures struct {
	PrivilegedHelper bool `json:"privileged_helper"` // macOS Privileged Helper
	ElevatedAuth     bool `json:"elevated_auth"`     // Windows 管理员 / UAC 提权自启
	LoginAutostart   bool `json:"login_autostart"`   // 登录自启（Win 计划任务 / Mac LaunchAgent）
}

func serverHealthy(srv *rocket.ServerInstance) bool {
	return srv != nil &&
		srv.Status == pb.ServerStatus_STARTED &&
		srv.V2flyServer != nil
}

func buildServerStatuses(rs *rocket.RS) []ServerInstanceStatus {
	if rs == nil {
		return nil
	}
	servers := rs.ServerSnapshot()
	out := make([]ServerInstanceStatus, 0, len(servers))
	for key, srv := range servers {
		if srv == nil {
			continue
		}
		inst := ServerInstanceStatus{
			Key:       key,
			Status:    srv.Status.String(),
			Version:   srv.Version,
			Healthy:   serverHealthy(srv),
			LastError: srv.LastError,
		}
		if !srv.LastHeartbeat.IsZero() {
			inst.LastHeartbeat = srv.LastHeartbeat.UTC().Format(time.RFC3339)
		}
		out = append(out, inst)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

func platformFeatures() PlatformFeatures {
	switch runtime.GOOS {
	case "windows":
		return PlatformFeatures{ElevatedAuth: true, LoginAutostart: true}
	case "darwin":
		return PlatformFeatures{PrivilegedHelper: true, LoginAutostart: true}
	default:
		return PlatformFeatures{}
	}
}

func BuildStatus(rs *rocket.RS, cfg AgentConfig, rt rvstore.Runtime) StatusSnapshot {
	snap := StatusSnapshot{
		Mode:        cfg.EffectiveMode(),
		ConfigPath:  AgentConfigPath(),
		AgentReady:  cfg.IsComplete(),
		Addr:        cfg.ResolvedAddr(),
		Servers:     []ServerInstanceStatus{},
		Outbounds:   []rocket.OutboundSnapshot{},
		Inbounds:    []rocket.InboundSnapshot{},
		AgentPID:    rt.PID,
		AdminPort:   rt.AdminPort,
		Elevated:    tunctl.IsElevated(),
		Autostart:   regService.AutoStartInstalled(),
		ClientBuild: ClientBuild,
		ExePath:     selfExePath(),
		OS:          runtime.GOOS,
		Features:    platformFeatures(),
	}
	snap.ProcessPriority, snap.ProcessPriorityLow, snap.EcoQoSDisabled = tunctl.CurrentProcessPriority()
	snap.Goroutines = runtime.NumGoroutine()
	snap.HeapMB = applog.HeapInuseMB()
	snap.UDPFlows = singtun.LiveUDP()
	snap.TCPFlows = int(singtun.LiveTCP.Load())
	tel := currentTrafficTelemetry()
	snap.ActiveConns = tel.activeConns
	snap.UploadBytes = tel.upBytes
	snap.DownloadBytes = tel.downBytes
	snap.UploadBPS = tel.upBPS
	snap.DownloadBPS = tel.downBPS
	snap.TrafficHistory = tel.history
	if snap.TrafficHistory == nil {
		snap.TrafficHistory = []TrafficSample{}
	}
	mitmSt := mitmctl.Default().Status()
	snap.MitmRunning = mitmSt.Running
	snap.MitmTappedCount = mitmSt.TappedCount
	snap.Faults = connlog.Faults()
	if rs == nil {
		return snap
	}
	st := rs.Status()
	snap.WireConnected = st.WireConnected
	snap.TokenVersion = rs.Version()
	snap.LastError = st.LastWireError
	if !st.ConnectedSince.IsZero() {
		snap.ConnectedAt = st.ConnectedSince.UTC().Format(time.RFC3339)
	}
	if !st.StartedAt.IsZero() {
		snap.StartedAt = st.StartedAt.UTC().Format(time.RFC3339)
	}
	snap.Servers = buildServerStatuses(rs)
	snap.ServerCount = len(snap.Servers)
	for _, inst := range snap.Servers {
		if inst.Healthy {
			snap.HealthyCount++
		}
		snap.ServerKeys = append(snap.ServerKeys, inst.Key)
	}
	tunSt := tunctl.Default().Status()
	snap.TunEnabled = tunSt.Enabled
	snap.TunHelper = tunSt.HelperInstalled
	snap.TunIfName = tunSt.IfName
	snap.TunInConfig = rocket.ConfigHasTUN(rs, nil)
	snap.TunOwnerKey = st.TunOwnerKey
	snap.TunActive = st.TunActive
	snap.TunDegraded = st.TunDegradedReason
	snap.TunBindIface = tunctl.CurrentBindInterface()
	if snap.TunBindIface == "" {
		snap.TunBindIface = st.TunBindInterface
	}
	snap.TunBindAuto = tunctl.BindInterfaceAuto() || st.TunBindAuto
	hs := tunctl.HijackSnapshotNow()
	snap.TunHijack = hs.Wanted
	snap.TunHijackPaused = hs.Paused
	allOutbounds := rocket.ListOutbounds(rs)
	snap.DirectUploadBytes, snap.DirectDownloadBytes, snap.DirectActiveConns = rocket.DirectTrafficSummary(allOutbounds)
	snap.Outbounds = rocket.RemoteOnly(allOutbounds)
	if snap.Outbounds == nil {
		snap.Outbounds = []rocket.OutboundSnapshot{}
	}
	snap.Inbounds = rocket.ListInbounds(rs)
	if snap.Inbounds == nil {
		snap.Inbounds = []rocket.InboundSnapshot{}
	}
	return snap
}

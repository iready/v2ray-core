package rocket

import (
	"context"
	"log"
	"strconv"
	"time"
)

const maxReportSummary = 500
const maxReportError = 1000

func truncateReport(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return s[:limit]
}

func serverInstanceHealthy(srv *ServerInstance) bool {
	return srv != nil && srv.V2flyServer != nil
}

func buildServerStatusList(servers map[string]*ServerInstance) []map[string]any {
	if len(servers) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(servers))
	for key, srv := range servers {
		if srv == nil {
			continue
		}
		ok := serverInstanceHealthy(srv)
		item := map[string]any{
			"key": key,
			"ok":  ok,
		}
		if !ok && srv.LastError != "" {
			item["error"] = truncateReport(srv.LastError, maxReportError)
		}
		out = append(out, item)
	}
	return out
}

// ReportAgentStatus 向 Rocket 上报 agent 运行状态（异步，不阻塞调用方）。
func (rs *RS) ReportAgentStatus(healthy bool, summary string, servers map[string]*ServerInstance) {
	if rs == nil {
		return
	}
	client := rs.currentWire()
	if client == nil {
		return
	}
	payload := map[string]any{
		"version": rs.Version(),
		"healthy": healthy,
		"summary": truncateReport(summary, maxReportSummary),
	}
	if list := buildServerStatusList(servers); len(list) > 0 {
		payload["servers"] = list
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := client.ReportStatus(ctx, payload); err != nil {
			log.Printf("状态上报失败: %v", err)
		}
	}()
}

func (rs *RS) reportAfterStart(attempted map[string]*ServerInstance, startedCount, total int) {
	if startedCount == 0 {
		rs.ReportAgentStatus(false, "failed to start any server instances", attempted)
		return
	}
	if startedCount < total {
		summary := truncateReport(
			"failed to start "+strconv.Itoa(total-startedCount)+"/"+strconv.Itoa(total)+" server instances",
			maxReportSummary,
		)
		rs.ReportAgentStatus(false, summary, attempted)
		return
	}
	rs.ReportAgentStatus(true, "", rs.ServerSnapshot())
}

// ReportRuntimeHealth 按当前在跑实例向控制台同步健康（wire 重连后 hub 新会话默认 healthy=false）。
func (rs *RS) ReportRuntimeHealth() {
	if rs == nil {
		return
	}
	servers := rs.ServerSnapshot()
	running := 0
	for _, srv := range servers {
		if serverInstanceHealthy(srv) {
			running++
		}
	}
	expected := rs.expectedConfigItems()
	if expected == 0 {
		expected = len(servers)
	}
	if running == 0 {
		rs.ReportAgentStatus(false, "failed to start any server instances", servers)
		return
	}
	if expected > 0 && running < expected {
		summary := truncateReport(
			"failed to start "+strconv.Itoa(expected-running)+"/"+strconv.Itoa(expected)+" server instances",
			maxReportSummary,
		)
		rs.ReportAgentStatus(false, summary, servers)
		return
	}
	rs.ReportAgentStatus(true, "", servers)
}

func (rs *RS) expectedConfigItems() int {
	rs.lifecycleMu.Lock()
	defer rs.lifecycleMu.Unlock()
	if rs.latestConfig != nil && len(rs.latestConfig.Config) > 0 {
		return len(rs.latestConfig.Config)
	}
	return 0
}

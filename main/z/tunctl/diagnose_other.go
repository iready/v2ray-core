//go:build !windows && !darwin

package tunctl

import (
	"os"
	"strings"
	"time"
)

func staleLoopbackDNSInterfaces() []string { return nil }

func collectPlatformTunDiag(tunIPv4 string, snap *TunDiagSnapshot) {
	if data, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			if strings.HasPrefix(t, "nameserver") || strings.HasPrefix(t, "search") {
				snap.OSDNSTakeover = append(snap.OSDNSTakeover, strings.Join(strings.Fields(t), " "))
			}
		}
	} else {
		snap.OSNotes = append(snap.OSNotes, "/etc/resolv.conf: "+err.Error())
	}

	if out4, err := runDiagCmd(2*time.Second, "ip", "-4", "route", "show"); err == nil {
		for _, line := range strings.Split(string(out4), "\n") {
			trimmed := strings.TrimSpace(line)
			if isFakeDNSRouteLine(trimmed) {
				snap.FakeDNSRoutePresent = true
			}
			if isKeyIPv4RouteLine(trimmed, tunIPv4) && len(snap.IPv4KeyRoutes) < 24 {
				snap.IPv4KeyRoutes = append(snap.IPv4KeyRoutes, strings.Join(strings.Fields(trimmed), " "))
			}
		}
	}
	if out6, err := runDiagCmd(2*time.Second, "ip", "-6", "route", "show", "default"); err == nil {
		for _, line := range strings.Split(string(out6), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed != "" && len(snap.IPv6DefaultRoutes) < 12 {
				snap.IPv6DefaultRoutes = append(snap.IPv6DefaultRoutes, strings.Join(strings.Fields(trimmed), " "))
			}
		}
	}

	entries := collectLinuxPort53()
	snap.Port53Listeners = formatPort53Entries(entries)
	snap.Port53Conflict = findPort53Conflict(entries, os.Getpid())
}

func collectLinuxPort53() []port53Entry {
	var entries []port53Entry
	for _, spec := range []struct {
		proto string
		flag  string
	}{
		{"UDP", "-ulnp"},
		{"TCP", "-tlnp"},
	} {
		out, err := runDiagCmd(2*time.Second, "ss", "-H", spec.flag, "sport", "=", ":53")
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			addr := fields[3]
			if !isPort53BindAddr(addr) {
				continue
			}
			proc, pid := parseSSUsers(line)
			entries = append(entries, port53Entry{Proto: spec.proto, Addr: addr, PID: pid, Proc: proc})
		}
	}
	return entries
}

func parseSSUsers(line string) (proc string, pid int) {
	if start := strings.Index(line, `(("`); start >= 0 {
		rest := line[start+3:]
		if end := strings.Index(rest, `"`); end >= 0 {
			proc = rest[:end]
		}
	}
	if idx := strings.Index(line, "pid="); idx >= 0 {
		rest := line[idx+4:]
		if comma := strings.IndexAny(rest, ",)"); comma > 0 {
			pid = parsePort53Int(rest[:comma])
		}
	}
	return proc, pid
}

//go:build darwin

package regService

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
)

const (
	launchDaemonDir        = "/Library/LaunchDaemons"
	menubarAgentLabel      = "rocket.menubar"
	launchctlTimeout       = 10 * time.Second
	launchctlProbeTimeout  = 3 * time.Second
	launchctlBootoutWait   = 5 * time.Second
	launchctlBootstrapWait = 500 * time.Millisecond
	autostartCacheTTL      = 10 * time.Second
)

var autostartCache struct {
	mu      sync.Mutex
	checked time.Time
	value   bool
}

func invalidateAutostartCache() {
	autostartCache.mu.Lock()
	autostartCache.checked = time.Time{}
	autostartCache.mu.Unlock()
}

func launchctlRun(timeout time.Duration, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return exec.CommandContext(ctx, "launchctl", args...).CombinedOutput()
}

func resolveSelfExecutable() (string, error) {
	if exe, err := os.Executable(); err == nil && strings.TrimSpace(exe) != "" {
		return filepath.Abs(exe)
	}
	return filepath.Abs(os.Args[0])
}

func launchDaemonLabel(execPath string) string {
	return launchAgentLabelPrefix + filepath.Base(execPath)
}

func launchDaemonPlistPath(execPath string) string {
	return filepath.Join(launchDaemonDir, launchDaemonLabel(execPath)+".plist")
}

func xmlEscapeString(s string) (string, error) {
	var buf bytes.Buffer
	if err := xml.EscapeText(&buf, []byte(s)); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func buildLaunchDaemonPlist(label, execPath, workDir, baseName, dataDir, loginUser string, uid, gid int) (string, error) {
	xLabel, err := xmlEscapeString(label)
	if err != nil {
		return "", fmt.Errorf("escape label: %w", err)
	}
	xExec, err := xmlEscapeString(execPath)
	if err != nil {
		return "", fmt.Errorf("escape execPath: %w", err)
	}
	xWorkDir, err := xmlEscapeString(workDir)
	if err != nil {
		return "", fmt.Errorf("escape workDir: %w", err)
	}
	xBase, err := xmlEscapeString(baseName)
	if err != nil {
		return "", fmt.Errorf("escape baseName: %w", err)
	}
	xDataDir, err := xmlEscapeString(dataDir)
	if err != nil {
		return "", fmt.Errorf("escape dataDir: %w", err)
	}
	xUser, err := xmlEscapeString(loginUser)
	if err != nil {
		return "", fmt.Errorf("escape loginUser: %w", err)
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>%s</string>
    <key>ProgramArguments</key>
    <array>
        <string>%s</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>ThrottleInterval</key>
    <integer>3</integer>
    <key>WorkingDirectory</key>
    <string>%s</string>
    <key>ProcessType</key>
    <string>Interactive</string>
    <key>StandardErrorPath</key>
    <string>/tmp/%s.err</string>
    <key>StandardOutPath</key>
    <string>/tmp/%s.out</string>
    <key>EnvironmentVariables</key>
    <dict>
        <key>PATH</key>
        <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
        <key>ROCKET_DATA_DIR</key>
        <string>%s</string>
        <key>ROCKET_USER</key>
        <string>%s</string>
        <key>ROCKET_UID</key>
        <string>%d</string>
        <key>ROCKET_GID</key>
        <string>%d</string>
    </dict>
</dict>
</plist>
`, xLabel, xExec, xWorkDir, xBase, xBase, xDataDir, xUser, uid, gid), nil
}

// buildMenubarAgentPlist 生成当前登录用户会话（Aqua）下的菜单栏状态图标 LaunchAgent plist。
func buildMenubarAgentPlist(execPath, workDir string) (string, error) {
	xLabel, err := xmlEscapeString(menubarAgentLabel)
	if err != nil {
		return "", fmt.Errorf("escape label: %w", err)
	}
	xExec, err := xmlEscapeString(execPath)
	if err != nil {
		return "", fmt.Errorf("escape execPath: %w", err)
	}
	xWorkDir, err := xmlEscapeString(workDir)
	if err != nil {
		return "", fmt.Errorf("escape workDir: %w", err)
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>%s</string>
    <key>ProgramArguments</key>
    <array>
        <string>%s</string>
        <string>-menubar</string>
    </array>
    <key>LimitLoadToSessionType</key>
    <string>Aqua</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>ThrottleInterval</key>
    <integer>3</integer>
    <key>WorkingDirectory</key>
    <string>%s</string>
    <key>StandardErrorPath</key>
    <string>/tmp/rocket-menubar.err</string>
    <key>StandardOutPath</key>
    <string>/tmp/rocket-menubar.out</string>
</dict>
</plist>
`, xLabel, xExec, xWorkDir), nil
}

func menubarAgentPlistPath(loginHome string) string {
	return filepath.Join(loginHome, "Library", "LaunchAgents", menubarAgentLabel+".plist")
}

func installMenubarAgent(execPath, loginHome string, uid, gid int) {
	if loginHome == "" || uid <= 0 {
		return
	}
	plistContent, err := buildMenubarAgentPlist(execPath, filepath.Dir(execPath))
	if err != nil {
		log.Printf("build menubar plist: %v", err)
		return
	}
	agentsDir := filepath.Join(loginHome, "Library", "LaunchAgents")
	if err := os.MkdirAll(agentsDir, 0o755); err != nil {
		log.Printf("mkdir LaunchAgents for menubar: %v", err)
		return
	}
	plistPath := menubarAgentPlistPath(loginHome)
	if err := writePlistAtomic(plistPath, []byte(plistContent)); err != nil {
		log.Printf("write menubar plist: %v", err)
		return
	}
	if os.Geteuid() == 0 {
		_ = os.Chown(agentsDir, uid, gid)
		_ = os.Chown(plistPath, uid, gid)
	}
	domain := fmt.Sprintf("gui/%d", uid)
	service := domain + "/" + menubarAgentLabel
	_, _ = launchctlRun(launchctlProbeTimeout, "bootout", service)
	_, _ = launchctlRun(launchctlProbeTimeout, "bootout", domain, plistPath)
	_, _ = launchctlRun(launchctlProbeTimeout, "enable", service)
	if out, err := launchctlRun(launchctlTimeout, "bootstrap", domain, plistPath); err != nil {
		msg := strings.TrimSpace(string(out))
		if !strings.Contains(msg, "already bootstrapped") {
			log.Printf("bootstrap menubar LaunchAgent skipped: %v (%s)", err, msg)
			return
		}
	}
	_, _ = launchctlRun(launchctlProbeTimeout, "kickstart", "-k", service)
}

func uninstallMenubarAgent(loginHome string, uid int) {
	if uid > 0 {
		_, _ = launchctlRun(launchctlProbeTimeout, "bootout", fmt.Sprintf("gui/%d/%s", uid, menubarAgentLabel))
	}
	if loginHome != "" {
		plistPath := menubarAgentPlistPath(loginHome)
		if uid > 0 {
			_, _ = launchctlRun(launchctlProbeTimeout, "bootout", fmt.Sprintf("gui/%d", uid), plistPath)
		}
		_ = os.Remove(plistPath)
	}
}

func privilegedHookScript(execPath string) string {
	try := filepath.Join(filepath.Dir(execPath), "..", ".cursor", "hooks", "helper-privileged.sh")
	abs, err := filepath.Abs(try)
	if err != nil {
		return ""
	}
	if st, err := os.Stat(abs); err == nil && !st.IsDir() {
		return abs
	}
	return ""
}

func escapeAppleScript(shell string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(shell)
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func runPrivilegedDarwinAction(execPath string, hookArgs []string, fallbackShell string) error {
	if script := privilegedHookScript(execPath); script != "" {
		args := append([]string{"-n", script}, hookArgs...)
		if out, err := exec.Command("sudo", args...).CombinedOutput(); err == nil {
			return nil
		} else if _, statErr := os.Stat(script); statErr == nil {
			_ = out
		}
	}
	if out, err := exec.Command("sudo", "-n", "sh", "-c", fallbackShell).CombinedOutput(); err == nil {
		_ = out
		return nil
	}
	as := fmt.Sprintf(`do shell script "%s" with administrator privileges`, escapeAppleScript(fallbackShell))
	if out, err := exec.Command("osascript", "-e", as).CombinedOutput(); err != nil {
		return fmt.Errorf("%w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func waitLaunchDaemonBootout(service string, maxWait time.Duration) {
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		if _, err := launchctlRun(launchctlProbeTimeout, "print", service); err != nil {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func writePlistAtomic(targetFile string, data []byte) error {
	dir := filepath.Dir(targetFile)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(targetFile)+".*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetFile); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func cleanupLegacyUserAgentAndHelper(uid int, homeDir, label string) {
	if uid > 0 {
		_, _ = launchctlRun(launchctlProbeTimeout, "bootout", fmt.Sprintf("gui/%d/%s", uid, label))
		if homeDir != "" {
			agentPlist := filepath.Join(homeDir, "Library", "LaunchAgents", "rocket.plist")
			_, _ = launchctlRun(launchctlProbeTimeout, "bootout", fmt.Sprintf("gui/%d", uid), agentPlist)
			_ = os.Remove(agentPlist)
		}
	}
	_, _ = launchctlRun(launchctlProbeTimeout, "bootout", "system/com.v2ray.helper")
	_, _ = launchctlRun(launchctlProbeTimeout, "bootout", "system", "/Library/LaunchDaemons/com.v2ray.helper.plist")
	_, _ = launchctlRun(launchctlProbeTimeout, "disable", "system/com.v2ray.helper")
	for _, p := range []string{
		"/Library/LaunchDaemons/com.v2ray.helper.plist",
		"/Library/PrivilegedHelperTools/com.v2ray.helper",
		"/var/run/com.v2ray.helper.sock",
		"/var/run/com.v2ray.helper.uid",
		"/var/db/com.v2ray.helper.uid",
		"/var/log/com.v2ray.helper.log",
		"/var/log/com.v2ray.helper.err.log",
	} {
		_ = os.Remove(p)
	}
}

// InstallAutoStart 注册当前可执行文件为系统级提权登录自启（LaunchDaemon，无需独立 Helper）。
func InstallAutoStart() error {
	return installAutoStart(false)
}

// InstallAutoStartKeepCaller 与 InstallAutoStart 相同，但在停止残留普通进程时跳过当前调用进程，
// 以便 Web UI 返回 HTTP 200 后由调用方自行平滑退出并交给 LaunchDaemon 接管。
func InstallAutoStartKeepCaller() error {
	return installAutoStart(true)
}

func installAutoStart(keepCaller bool) error {
	execPath, err := resolveSelfExecutable()
	if err != nil {
		return fmt.Errorf("resolve executable: %w", err)
	}
	loginUser, loginHome, uid, gid, _ := rvstore.LoginUserInfo()
	stablePath, err := ensureStableAutoStartExecutable(execPath, loginHome)
	if err != nil {
		return fmt.Errorf("relocate executable: %w", err)
	}
	if stablePath != execPath && os.Geteuid() == 0 && uid > 0 {
		_ = os.Chown(filepath.Join(loginHome, ".rv"), uid, gid)
		_ = os.Chown(filepath.Dir(stablePath), uid, gid)
		_ = os.Chown(stablePath, uid, gid)
	}
	execPath = stablePath
	dataDir := rvstore.ConfigDir()
	baseName := filepath.Base(execPath)
	label := launchDaemonLabel(execPath)
	targetFile := launchDaemonPlistPath(execPath)
	workDir := filepath.Dir(execPath)

	plistContent, err := buildLaunchDaemonPlist(label, execPath, workDir, baseName, dataDir, loginUser, uid, gid)
	if err != nil {
		return fmt.Errorf("build plist: %w", err)
	}
	newPlist := []byte(plistContent)
	service := "system/" + label

	if ManagedByLaunchAgent() && os.Geteuid() == 0 {
		if old, err := os.ReadFile(targetFile); err == nil && string(old) == string(newPlist) {
			if _, err := launchctlRun(launchctlProbeTimeout, "print", service); err == nil {
				installMenubarAgent(execPath, loginHome, uid, gid)
				return nil
			}
		}
	}

	if os.Geteuid() == 0 {
		cleanupLegacyUserAgentAndHelper(uid, loginHome, label)
		_, _ = launchctlRun(launchctlTimeout, "bootout", service)
		_, _ = launchctlRun(launchctlTimeout, "bootout", "system", targetFile)
		waitLaunchDaemonBootout(service, launchctlBootoutWait)

		if err := os.MkdirAll(launchDaemonDir, 0o755); err != nil {
			return fmt.Errorf("mkdir LaunchDaemons: %w", err)
		}
		if err := writePlistAtomic(targetFile, newPlist); err != nil {
			return fmt.Errorf("write plist: %w", err)
		}
		_ = os.Chown(targetFile, 0, 0)

		var bootstrapErr error
		var bootstrapMsg string
		for attempt := 0; attempt < 3; attempt++ {
			if attempt > 0 {
				time.Sleep(launchctlBootstrapWait)
			}
			out, err := launchctlRun(launchctlTimeout, "bootstrap", "system", targetFile)
			if err == nil {
				bootstrapErr = nil
				break
			}
			msg := strings.TrimSpace(string(out))
			if strings.Contains(msg, "already bootstrapped") {
				bootstrapErr = nil
				break
			}
			if _, printErr := launchctlRun(launchctlProbeTimeout, "print", service); printErr == nil {
				bootstrapErr = nil
				break
			}
			bootstrapErr = err
			bootstrapMsg = msg
		}
		if bootstrapErr != nil {
			return fmt.Errorf("launchctl bootstrap: %w (%s)", bootstrapErr, bootstrapMsg)
		}
		_, _ = launchctlRun(launchctlTimeout, "enable", service)
		if out, err := launchctlRun(launchctlTimeout, "kickstart", service); err != nil {
			msg := strings.TrimSpace(string(out))
			if !strings.Contains(msg, "already running") {
				return fmt.Errorf("launchctl kickstart: %w (%s)", err, msg)
			}
		}
		installMenubarAgent(execPath, loginHome, uid, gid)
		invalidateAutostartCache()
		return nil
	}

	tmp, err := os.CreateTemp("", "rocket-daemon-*.plist")
	if err != nil {
		return fmt.Errorf("create temp plist: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(newPlist); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	uidStr := strconv.Itoa(uid)
	skipPID := ""
	killLoop := "pids=$(pgrep -x rocket 2>/dev/null || true); if [ -n \"$pids\" ]; then for p in $pids; do kill -TERM \"$p\" 2>/dev/null || true; done; for i in $(seq 1 15); do alive=0; for p in $pids; do kill -0 \"$p\" 2>/dev/null && alive=1 && break; done; [ $alive -eq 0 ] && break; sleep 1; done; for p in $pids; do kill -KILL \"$p\" 2>/dev/null || true; done; fi"
	if keepCaller {
		skipPID = strconv.Itoa(os.Getpid())
		killLoop = fmt.Sprintf("pids=$(pgrep -x rocket 2>/dev/null || true); if [ -n \"$pids\" ]; then targets=\"\"; for p in $pids; do [ \"$p\" = %s ] && continue; targets=\"$targets $p\"; kill -TERM \"$p\" 2>/dev/null || true; done; if [ -n \"$(echo $targets)\" ]; then for i in $(seq 1 15); do alive=0; for p in $targets; do kill -0 \"$p\" 2>/dev/null && alive=1 && break; done; [ $alive -eq 0 ] && break; sleep 1; done; for p in $targets; do kill -KILL \"$p\" 2>/dev/null || true; done; fi; fi", skipPID)
	}
	fallbackShell := strings.Join([]string{
		"set -e",
		fmt.Sprintf("launchctl bootout gui/%s/%s 2>/dev/null || true", uidStr, label),
		fmt.Sprintf("rm -f %s", shellQuote(filepath.Join(loginHome, "Library", "LaunchAgents", "rocket.plist"))),
		"launchctl bootout system/com.v2ray.helper 2>/dev/null || true",
		"rm -f /Library/LaunchDaemons/com.v2ray.helper.plist /Library/PrivilegedHelperTools/com.v2ray.helper /var/run/com.v2ray.helper.sock /var/run/com.v2ray.helper.uid /var/db/com.v2ray.helper.uid /var/log/com.v2ray.helper.log /var/log/com.v2ray.helper.err.log",
		fmt.Sprintf("launchctl bootout %s 2>/dev/null || true", service),
		fmt.Sprintf("launchctl bootout system %s 2>/dev/null || true", shellQuote(targetFile)),
		fmt.Sprintf("for i in $(seq 1 25); do launchctl print %s >/dev/null 2>&1 || break; sleep 0.2; done", service),
		killLoop,
		"mkdir -p /Library/LaunchDaemons",
		fmt.Sprintf("install -o root -g wheel -m 0644 %s %s", shellQuote(tmpPath), shellQuote(targetFile)),
		fmt.Sprintf("for i in 1 2 3; do launchctl bootstrap system %s >/dev/null 2>&1 && break; launchctl print %s >/dev/null 2>&1 && break; sleep 0.5; done; launchctl print %s >/dev/null 2>&1 || launchctl bootstrap system %s", shellQuote(targetFile), service, service, shellQuote(targetFile)),
		fmt.Sprintf("launchctl enable %s 2>/dev/null || true", service),
		fmt.Sprintf("launchctl kickstart %s 2>/dev/null || true", service),
	}, "; ")

	hookArgs := []string{"install-daemon", tmpPath, label, uidStr, loginHome}
	if skipPID != "" {
		hookArgs = append(hookArgs, skipPID)
	}
	if err := runPrivilegedDarwinAction(
		execPath,
		hookArgs,
		fallbackShell,
	); err != nil {
		return fmt.Errorf("install LaunchDaemon: %w", err)
	}
	installMenubarAgent(execPath, loginHome, uid, gid)
	invalidateAutostartCache()
	return nil
}

// UninstallAutoStart 取消系统级提权登录自启并删除 plist。
func UninstallAutoStart() error {
	execPath, err := resolveSelfExecutable()
	if err != nil {
		return err
	}
	_, loginHome, uid, _, _ := rvstore.LoginUserInfo()
	label := launchDaemonLabel(execPath)
	targetFile := launchDaemonPlistPath(execPath)
	service := "system/" + label

	if os.Geteuid() == 0 {
		if ManagedByLaunchAgent() {
			// 在 LaunchDaemon 自身进程内被 Web UI 触发卸载时，若对自身执行 launchctl bootout 会立即收到 SIGTERM 导致 HTTP 断连；
			// 先删除 plist 并 disable，保留当前运行中的实例，下次登录/重启即不再拉起。
			_, _ = launchctlRun(launchctlTimeout, "disable", service)
			_ = os.Remove(targetFile)
		} else {
			_, _ = launchctlRun(launchctlTimeout, "bootout", service)
			_, _ = launchctlRun(launchctlTimeout, "bootout", "system", targetFile)
			waitLaunchDaemonBootout(service, launchctlBootoutWait)
			_, _ = launchctlRun(launchctlTimeout, "disable", service)
			_ = os.Remove(targetFile)
		}
		if uid > 0 && loginHome != "" {
			agentPlist := filepath.Join(loginHome, "Library", "LaunchAgents", "rocket.plist")
			_, _ = launchctlRun(launchctlProbeTimeout, "bootout", fmt.Sprintf("gui/%d/%s", uid, label))
			_ = os.Remove(agentPlist)
		}
		uninstallMenubarAgent(loginHome, uid)
		invalidateAutostartCache()
		return nil
	}

	uidStr := strconv.Itoa(uid)
	fallbackShell := strings.Join([]string{
		fmt.Sprintf("launchctl bootout %s 2>/dev/null || true", service),
		fmt.Sprintf("launchctl bootout system %s 2>/dev/null || true", shellQuote(targetFile)),
		fmt.Sprintf("launchctl disable %s 2>/dev/null || true", service),
		fmt.Sprintf("rm -f %s", shellQuote(targetFile)),
		fmt.Sprintf("launchctl bootout gui/%s/%s 2>/dev/null || true", uidStr, label),
		fmt.Sprintf("rm -f %s", shellQuote(filepath.Join(loginHome, "Library", "LaunchAgents", "rocket.plist"))),
	}, "; ")

	err = runPrivilegedDarwinAction(
		execPath,
		[]string{"uninstall-daemon", label, uidStr, loginHome},
		fallbackShell,
	)
	uninstallMenubarAgent(loginHome, uid)
	invalidateAutostartCache()
	return err
}

// AutoStartInstalled 当前可执行文件是否已注册系统级 LaunchDaemon。
func AutoStartInstalled() bool {
	execPath, err := resolveSelfExecutable()
	if err != nil {
		return false
	}
	if _, err := os.Stat(launchDaemonPlistPath(execPath)); err != nil {
		return false
	}
	if os.Geteuid() == 0 && ManagedByLaunchAgent() {
		return true
	}
	autostartCache.mu.Lock()
	if !autostartCache.checked.IsZero() && time.Since(autostartCache.checked) < autostartCacheTTL {
		v := autostartCache.value
		autostartCache.mu.Unlock()
		return v
	}
	autostartCache.mu.Unlock()

	label := launchDaemonLabel(execPath)
	_, err = launchctlRun(launchctlProbeTimeout, "print", "system/"+label)
	ok := err == nil
	autostartCache.mu.Lock()
	autostartCache.checked = time.Now()
	autostartCache.value = ok
	autostartCache.mu.Unlock()
	return ok
}

// RunAutoStart macOS 非 root 且已装 LaunchDaemon 时，通过提权 kickstart 拉起 root 服务。
func RunAutoStart() error {
	if os.Geteuid() == 0 {
		return nil
	}
	execPath, err := resolveSelfExecutable()
	if err != nil {
		return err
	}
	label := launchDaemonLabel(execPath)
	targetFile := launchDaemonPlistPath(execPath)
	service := "system/" + label
	fallbackShell := strings.Join([]string{
		fmt.Sprintf("launchctl print %s >/dev/null 2>&1 || launchctl bootstrap system %s", service, shellQuote(targetFile)),
		fmt.Sprintf("launchctl enable %s 2>/dev/null || true", service),
		fmt.Sprintf("launchctl kickstart -k %s", service),
	}, "; ")
	return runPrivilegedDarwinAction(
		execPath,
		[]string{"kickstart-daemon", label},
		fallbackShell,
	)
}

//go:build windows

package regService

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows/registry"
)

const (
	autoStartTaskName = "RocketClient"
	createNoWindow    = 0x08000000
)

func execPathAbs() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Abs(p)
}

func schtasks(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "schtasks", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	return cmd.CombinedOutput()
}

func buildAutoStartTaskXML(exePath string) (string, error) {
	var escapedExe, escapedDir bytes.Buffer
	if err := xml.EscapeText(&escapedExe, []byte(exePath)); err != nil {
		return "", fmt.Errorf("escape executable path: %w", err)
	}
	if err := xml.EscapeText(&escapedDir, []byte(filepath.Dir(exePath))); err != nil {
		return "", fmt.Errorf("escape working directory: %w", err)
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>4</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>%s</Command>
      <WorkingDirectory>%s</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
`, escapedExe.String(), escapedDir.String()), nil
}

// cleanLegacyStartupItems 清理早期 Startup 文件夹自启残留，避免与计划任务双拉起冲突。
func cleanLegacyStartupItems(currentExe string) {
	appdata := strings.TrimSpace(os.Getenv("APPDATA"))
	if appdata == "" {
		return
	}
	startupDir := filepath.Join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
	_ = os.Remove(filepath.Join(startupDir, "rocket.lnk"))
	_ = os.Remove(filepath.Join(startupDir, "rocket.exe"))
	legacyDir := filepath.Join(startupDir, "rocket")
	if currentExe == "" || !strings.EqualFold(filepath.Clean(filepath.Dir(currentExe)), filepath.Clean(legacyDir)) {
		_ = os.RemoveAll(legacyDir)
	}
}

// InstallAutoStart 注册登录自启计划任务（最高权限、Priority=4、不限运行时长、电池模式不停止）。
func InstallAutoStart() error {
	exe, err := execPathAbs()
	if err != nil {
		return fmt.Errorf("resolve executable: %w", err)
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if stable, relErr := ensureStableAutoStartExecutable(exe, home); relErr != nil {
			return fmt.Errorf("relocate executable: %w", relErr)
		} else {
			exe = stable
		}
	}
	xmlBody, err := buildAutoStartTaskXML(exe)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp("", "rocket-task-*.xml")
	if err != nil {
		return fmt.Errorf("create temp task xml: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.WriteString(xmlBody); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp task xml: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp task xml: %w", err)
	}
	out, err := schtasks(
		"/Create",
		"/TN", autoStartTaskName,
		"/XML", tmpPath,
		"/F",
	)
	if err != nil {
		return fmt.Errorf("schtasks create: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	cleanLegacyStartupItems(exe)
	return nil
}

// UninstallAutoStart 删除登录自启计划任务。
func UninstallAutoStart() error {
	out, err := schtasks("/Delete", "/TN", autoStartTaskName, "/F")
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if strings.Contains(strings.ToLower(msg), "cannot find") ||
			strings.Contains(msg, "不存在") ||
			strings.Contains(msg, "cannot find the file") {
			cleanLegacyStartupItems("")
			return nil
		}
		return fmt.Errorf("schtasks delete: %w (%s)", err, msg)
	}
	cleanLegacyStartupItems("")
	return nil
}

// AutoStartInstalled 是否已注册提权自启任务。
// 读注册表，避免 schtasks RPC 在 TUN/DNS 卡死时把 /api/status 一起拖死。
func AutoStartInstalled() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\`+autoStartTaskName,
		registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	_ = k.Close()
	return true
}

// RunAutoStart 立即运行已注册的提权任务（供非提权进程自拉起）。
func RunAutoStart() error {
	out, err := schtasks("/Run", "/TN", autoStartTaskName)
	if err != nil {
		return fmt.Errorf("schtasks run: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

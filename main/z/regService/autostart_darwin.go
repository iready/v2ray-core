//go:build darwin

package regService

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const launchAgentLabelPrefix = "rocket."

func launchAgentLabel(execPath string) string {
	return launchAgentLabelPrefix + filepath.Base(execPath)
}

func launchAgentPlistPath(homeDir, execPath string) string {
	return filepath.Join(homeDir, "Library", "LaunchAgents", filepath.Base(execPath)+".plist")
}

func launchAgentDomain() string {
	gui, err := darwinGUIUserForLaunchAgent()
	if err != nil {
		return "gui/" + strconv.Itoa(os.Getuid())
	}
	return gui.domain
}

type darwinGUIUser struct {
	home   string
	uid    int
	domain string
}

// darwinGUIUserForLaunchAgent 登录自启必须进当前图形用户 gui/UID；sudo 下用 SUDO_USER/SUDO_UID。
func darwinGUIUserForLaunchAgent() (darwinGUIUser, error) {
	uid := os.Getuid()
	home, err := os.UserHomeDir()
	if err != nil {
		return darwinGUIUser{}, fmt.Errorf("home dir: %w", err)
	}
	if os.Geteuid() == 0 {
		if sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER")); sudoUser != "" {
			if u, lookupErr := user.Lookup(sudoUser); lookupErr == nil {
				home = u.HomeDir
				if id, convErr := strconv.Atoi(u.Uid); convErr == nil && id > 0 {
					uid = id
				}
			}
		}
		if sudoUID := strings.TrimSpace(os.Getenv("SUDO_UID")); sudoUID != "" {
			if id, convErr := strconv.Atoi(sudoUID); convErr == nil && id > 0 {
				uid = id
			}
		}
		if uid == 0 {
			return darwinGUIUser{}, fmt.Errorf("LaunchAgent 不能注册到 root；请用登录用户执行，或 sudo 时保留 SUDO_USER")
		}
	}
	return darwinGUIUser{home: home, uid: uid, domain: "gui/" + strconv.Itoa(uid)}, nil
}

// InstallAutoStart 注册当前可执行文件为登录自启（LaunchAgent）。
func InstallAutoStart() error {
	execPath, err := filepath.Abs(os.Args[0])
	if err != nil {
		return fmt.Errorf("resolve executable: %w", err)
	}
	gui, err := darwinGUIUserForLaunchAgent()
	if err != nil {
		return err
	}
	homeDir := gui.home
	launchAgentsDir := filepath.Join(homeDir, "Library", "LaunchAgents")
	if err := os.MkdirAll(launchAgentsDir, 0o755); err != nil {
		return fmt.Errorf("mkdir LaunchAgents: %w", err)
	}

	baseName := filepath.Base(execPath)
	label := launchAgentLabel(execPath)
	targetFile := launchAgentPlistPath(homeDir, execPath)
	workDir := filepath.Dir(execPath)

	plistContent := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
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
    <true/>
    <key>ThrottleInterval</key>
    <integer>10</integer>
    <key>WorkingDirectory</key>
    <string>%s</string>
    <key>ProcessType</key>
    <string>Background</string>
    <key>StandardErrorPath</key>
    <string>/tmp/%s.err</string>
    <key>StandardOutPath</key>
    <string>/tmp/%s.out</string>
    <key>EnvironmentVariables</key>
    <dict>
        <key>PATH</key>
        <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string>
    </dict>
</dict>
</plist>`, label, execPath, workDir, baseName, baseName)

	newPlist := []byte(plistContent)
	domain := gui.domain
	service := domain + "/" + label
	if old, err := os.ReadFile(targetFile); err == nil && string(old) == string(newPlist) {
		if _, err := exec.Command("launchctl", "print", service).CombinedOutput(); err == nil {
			return nil
		}
	}

	if err := os.WriteFile(targetFile, newPlist, 0o644); err != nil {
		if pe, ok := err.(*os.PathError); ok && os.IsPermission(pe.Err) {
			return fmt.Errorf("write plist: %w（若曾用 sudo 注册自启，先执行: sudo chown %s %q，或 sudo rm %q 后再试 -install-autostart）", err, os.Getenv("USER"), targetFile, targetFile)
		}
		return fmt.Errorf("write plist: %w", err)
	}

	_ = exec.Command("launchctl", "bootout", service).Run()
	_ = exec.Command("launchctl", "bootout", domain, targetFile).Run()
	time.Sleep(300 * time.Millisecond)

	if out, err := exec.Command("launchctl", "bootstrap", domain, targetFile).CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if !strings.Contains(msg, "already bootstrapped") {
			if _, printErr := exec.Command("launchctl", "print", service).CombinedOutput(); printErr != nil {
				return fmt.Errorf("launchctl bootstrap: %w (%s)", err, msg)
			}
		}
	}
	_ = exec.Command("launchctl", "enable", service).Run()
	if out, err := exec.Command("launchctl", "kickstart", service).CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if !strings.Contains(msg, "already running") {
			return fmt.Errorf("launchctl kickstart: %w (%s)", err, msg)
		}
	}
	return nil
}

// UninstallAutoStart 取消登录自启并删除 plist。
func UninstallAutoStart() error {
	execPath, err := filepath.Abs(os.Args[0])
	if err != nil {
		return err
	}
	gui, err := darwinGUIUserForLaunchAgent()
	if err != nil {
		return err
	}
	label := launchAgentLabel(execPath)
	targetFile := launchAgentPlistPath(gui.home, execPath)
	domain := gui.domain
	service := domain + "/" + label
	_ = exec.Command("launchctl", "bootout", service).Run()
	_ = exec.Command("launchctl", "bootout", domain, targetFile).Run()
	_ = exec.Command("launchctl", "disable", service).Run()
	_ = os.Remove(targetFile)
	return nil
}

// AutoStartInstalled 当前可执行文件是否已注册登录自启。
func AutoStartInstalled() bool {
	execPath, err := filepath.Abs(os.Args[0])
	if err != nil {
		return false
	}
	gui, err := darwinGUIUserForLaunchAgent()
	if err != nil {
		return false
	}
	if _, err := os.Stat(launchAgentPlistPath(gui.home, execPath)); err != nil {
		return false
	}
	label := launchAgentLabel(execPath)
	_, err = exec.Command("launchctl", "print", gui.domain+"/"+label).CombinedOutput()
	return err == nil
}

// RunAutoStart macOS 由 launchctl 管理，无需手动 Run。
func RunAutoStart() error { return nil }

//go:build windows

package mitmctl

import (
	"crypto/x509"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
)

func checkCATrust(_ *x509.Certificate, sha1Hex, _ string) (installed bool, store string, canAuto bool, detail string) {
	if certutilVerifyStore(true, sha1Hex) {
		return true, `CurrentUser\Root`, true, "已信任（当前用户受信任的根证书颁发机构）"
	}
	if certutilVerifyStore(false, sha1Hex) {
		return true, `LocalMachine\Root`, true, "已信任（本机计算机受信任的根证书颁发机构）"
	}
	return false, `CurrentUser\Root`, true, "未在当前用户受信任根存储找到此 CA，浏览器和系统应用将拦截或拒签证书"
}

func installCATrust(cerPath string) error {
	out, err := runHiddenCertutil("-user", "-addstore", "Root", cerPath)
	if err != nil {
		msg := strings.TrimSpace(out)
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("安装根证书失败（如系统弹窗被取消，请重试并点「是」）: %s", msg)
	}
	return nil
}

func uninstallCATrust(sha1Hex string) error {
	out, err := runHiddenCertutil("-user", "-delstore", "Root", sha1Hex)
	if err != nil {
		msg := strings.TrimSpace(out)
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("卸载根证书失败: %s", msg)
	}
	return nil
}

func certutilVerifyStore(user bool, sha1Hex string) bool {
	args := []string{}
	if user {
		args = append(args, "-user")
	}
	args = append(args, "-verifystore", "Root", sha1Hex)
	_, err := runHiddenCertutil(args...)
	return err == nil
}

func runHiddenCertutil(args ...string) (string, error) {
	cmd := exec.Command("certutil", args...)
	// 隐藏黑色控制台窗口，保留 Windows 自身的图形安全确认对话框（若有）。
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func checkSystemCATrust(_ *x509.Certificate, sha1Hex, _ string) (bool, string) {
	return certutilVerifyStore(false, sha1Hex), ""
}

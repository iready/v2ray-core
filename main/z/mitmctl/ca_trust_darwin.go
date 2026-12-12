//go:build darwin

package mitmctl

import (
	"crypto/x509"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func loginKeychainPath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "login.keychain-db"
	}
	return filepath.Join(home, "Library", "Keychains", "login.keychain-db")
}

func checkCATrust(rootCert *x509.Certificate, sha1Hex, cerPath string) (installed bool, store string, canAuto bool, detail string) {
	cn := strings.TrimSpace(rootCert.Subject.CommonName)
	keychain := loginKeychainPath()

	args := []string{"find-certificate", "-a", "-Z"}
	if cn != "" {
		args = append(args, "-c", cn)
	}
	out, err := exec.Command("security", args...).CombinedOutput()
	if err == nil && strings.Contains(strings.ToUpper(string(out)), sha1Hex) {
		if cerPath != "" {
			if verr := exec.Command("security", "verify-cert", "-c", cerPath).Run(); verr == nil {
				return true, "login.keychain-db", true, "已信任（macOS 钥匙串受信任根证书）"
			}
			return false, "login.keychain-db", true, "钥匙串中存在该证书但尚未设为「始终信任」"
		}
		return true, "login.keychain-db", true, "已导入钥匙串"
	}
	_ = keychain
	return false, "login.keychain-db", true, "未在 macOS 登录钥匙串找到受信任的抓包根 CA"
}

func installCATrust(cerPath string) error {
	keychain := loginKeychainPath()
	out, err := exec.Command("security", "add-trusted-cert", "-r", "trustRoot", "-k", keychain, cerPath).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("macOS 钥匙串安装根证书失败: %s", msg)
	}
	return nil
}

func uninstallCATrust(sha1Hex string) error {
	keychain := loginKeychainPath()
	out, err := exec.Command("security", "delete-certificate", "-Z", sha1Hex, keychain).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("macOS 钥匙串卸载根证书失败: %s", msg)
	}
	return nil
}

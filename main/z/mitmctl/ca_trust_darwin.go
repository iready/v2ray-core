//go:build darwin

package mitmctl

import (
	"crypto/x509"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
)

const systemKeychainPath = "/Library/Keychains/System.keychain"

func loginKeychainPath() string {
	home := rvstore.UserHomeDir()
	if home == "" {
		return "login.keychain-db"
	}
	return filepath.Join(home, "Library", "Keychains", "login.keychain-db")
}

func checkCATrust(rootCert *x509.Certificate, sha1Hex, cerPath string) (installed bool, store string, canAuto bool, detail string) {
	cn := strings.TrimSpace(rootCert.Subject.CommonName)
	keychain := loginKeychainPath()

	if os.Geteuid() == 0 {
		sysArgs := []string{"find-certificate", "-a", "-Z"}
		if cn != "" {
			sysArgs = append(sysArgs, "-c", cn)
		}
		sysArgs = append(sysArgs, systemKeychainPath)
		if out, err := exec.Command("security", sysArgs...).CombinedOutput(); err == nil && strings.Contains(strings.ToUpper(string(out)), sha1Hex) {
			if cerPath != "" {
				if verr := exec.Command("security", "verify-cert", "-c", cerPath).Run(); verr == nil {
					return true, "System.keychain", true, "已信任（macOS 系统钥匙串受信任根证书）"
				}
			} else {
				return true, "System.keychain", true, "已导入系统钥匙串"
			}
		}
	}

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
	if os.Geteuid() == 0 {
		out, err := exec.Command("security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", systemKeychainPath, cerPath).CombinedOutput()
		if err != nil {
			msg := strings.TrimSpace(string(out))
			if msg == "" {
				msg = err.Error()
			}
			return fmt.Errorf("macOS 系统钥匙串安装根证书失败: %s", msg)
		}
		return nil
	}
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
	if os.Geteuid() == 0 {
		if out, err := exec.Command("security", "delete-certificate", "-Z", sha1Hex, systemKeychainPath).CombinedOutput(); err == nil {
			return nil
		} else if _, errLogin := exec.Command("security", "delete-certificate", "-Z", sha1Hex, loginKeychainPath()).CombinedOutput(); errLogin == nil {
			return nil
		} else {
			msg := strings.TrimSpace(string(out))
			if msg == "" {
				msg = err.Error()
			}
			return fmt.Errorf("macOS 系统钥匙串卸载根证书失败: %s", msg)
		}
	}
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

// checkSystemCATrust 检测 macOS 系统级钥匙串（/Library/Keychains/System.keychain）是否已信任该根 CA。
// macOS 上 Siri 的 BlackPowderInferenceExtension 以 _modelmanagerd 系统账户运行，必须信任到系统级。
func checkSystemCATrust(rootCert *x509.Certificate, sha1Hex, pemPath string) (bool, string) {
	cmdStr := fmt.Sprintf("sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain %q", pemPath)
	cn := strings.TrimSpace(rootCert.Subject.CommonName)
	args := []string{"find-certificate", "-a", "-Z"}
	if cn != "" {
		args = append(args, "-c", cn)
	}
	args = append(args, "/Library/Keychains/System.keychain")
	out, err := exec.Command("security", args...).CombinedOutput()
	if err != nil || !strings.Contains(strings.ToUpper(string(out)), sha1Hex) {
		return false, cmdStr
	}
	trustOut, err := exec.Command("security", "dump-trust-settings", "-d").CombinedOutput()
	if err == nil && (cn == "" || strings.Contains(string(trustOut), cn)) {
		return true, cmdStr
	}
	return false, cmdStr
}

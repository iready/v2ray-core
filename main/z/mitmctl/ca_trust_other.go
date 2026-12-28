//go:build !windows && !darwin

package mitmctl

import (
	"crypto/x509"
	"fmt"
)

func checkCATrust(_ *x509.Certificate, _, _ string) (installed bool, store string, canAuto bool, detail string) {
	return false, "system-ca", false, "Linux 请手动复制到 /usr/local/share/ca-certificates/ 并执行 update-ca-certificates（或参考下方环境变量配置）"
}

func installCATrust(_ string) error {
	return fmt.Errorf("当前平台不支持自动安装系统根证书，请手动安装 PEM 公钥或配置环境变量")
}

func uninstallCATrust(_ string) error {
	return fmt.Errorf("当前平台不支持自动卸载系统根证书")
}

func checkSystemCATrust(_ *x509.Certificate, _, _ string) (bool, string) {
	return false, ""
}

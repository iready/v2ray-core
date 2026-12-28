package mitmctl

import (
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// CATrustStatus 描述当前 MITM 根 CA 的公钥指纹、落地路径与本机系统受信任状态。
type CATrustStatus struct {
	Installed      bool   `json:"installed"`
	Store          string `json:"store,omitempty"`
	Subject        string `json:"subject,omitempty"`
	SHA1           string `json:"sha1,omitempty"`
	SHA256         string `json:"sha256,omitempty"`
	AndroidHash    string `json:"android_hash,omitempty"`
	NotAfter       string `json:"not_after,omitempty"`
	PEMPath        string `json:"pem_path,omitempty"`
	CERPath        string `json:"cer_path,omitempty"`
	CanAutoInstall bool   `json:"can_auto_install"`
	Detail         string `json:"detail,omitempty"`
	SystemTrusted  bool   `json:"system_trusted"`
	SystemTrustCmd string `json:"system_trust_cmd,omitempty"`
}

// CAInfo 返回当前根 CA 状态及公钥衍生路径（仅公钥文件，不含私钥）。
func (m *Manager) CAInfo() (*CATrustStatus, error) {
	rootCert, err := m.loadCACertificate()
	if err != nil {
		return nil, err
	}
	if err := writeCertOnlyFiles(rootCert.Raw); err != nil {
		return nil, fmt.Errorf("写出 CA 公钥文件失败: %w", err)
	}
	return buildCATrustStatus(rootCert), nil
}

// InstallCATrust 将当前 MITM 根 CA 安装到当前用户/系统受信任根证书存储，并刷新状态。
func (m *Manager) InstallCATrust() (*CATrustStatus, error) {
	rootCert, err := m.loadCACertificate()
	if err != nil {
		return nil, err
	}
	if err := validateMITMRootCA(rootCert); err != nil {
		return nil, fmt.Errorf("当前 CA 不可用于安装: %w", err)
	}
	if err := writeCertOnlyFiles(rootCert.Raw); err != nil {
		return nil, fmt.Errorf("写出 CA 公钥文件失败: %w", err)
	}
	cerPath := filepath.Join(CertDir(), caCertCER)
	if err := installCATrust(cerPath); err != nil {
		return nil, err
	}
	return buildCATrustStatus(rootCert), nil
}

// UninstallCATrust 从当前用户/系统受信任根证书存储卸载当前 MITM 根 CA，并刷新状态。
func (m *Manager) UninstallCATrust() (*CATrustStatus, error) {
	rootCert, err := m.loadCACertificate()
	if err != nil {
		return nil, err
	}
	sha1Hex := certSHA1Hex(rootCert)
	if err := uninstallCATrust(sha1Hex); err != nil {
		return nil, err
	}
	return buildCATrustStatus(rootCert), nil
}

func buildCATrustStatus(rootCert *x509.Certificate) *CATrustStatus {
	sha1Hex := certSHA1Hex(rootCert)
	sha256Sum := sha256.Sum256(rootCert.Raw)
	sha256Hex := strings.ToUpper(hex.EncodeToString(sha256Sum[:]))
	subject := strings.TrimSpace(rootCert.Subject.CommonName)
	if subject == "" && len(rootCert.Subject.Organization) > 0 {
		subject = rootCert.Subject.Organization[0]
	}
	if subject == "" {
		subject = rootCert.Subject.String()
	}

	cerPath := filepath.Join(CertDir(), caCertCER)
	pemPath := CACertPath()
	installed, store, canAuto, detail := checkCATrust(rootCert, sha1Hex, cerPath)
	sysTrusted, sysCmd := checkSystemCATrust(rootCert, sha1Hex, pemPath)
	return &CATrustStatus{
		Installed:      installed,
		Store:          store,
		Subject:        subject,
		SHA1:           sha1Hex,
		SHA256:         sha256Hex,
		AndroidHash:    AndroidSubjectHashOld(rootCert),
		NotAfter:       rootCert.NotAfter.UTC().Format(time.RFC3339),
		PEMPath:        pemPath,
		CERPath:        cerPath,
		CanAutoInstall: canAuto,
		Detail:         detail,
		SystemTrusted:  sysTrusted,
		SystemTrustCmd: sysCmd,
	}
}

func certSHA1Hex(cert *x509.Certificate) string {
	sum := sha1.Sum(cert.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

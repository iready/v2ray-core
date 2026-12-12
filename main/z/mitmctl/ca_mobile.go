package mitmctl

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"strings"
)

// RuntimeEnvGuides 面向开发运行时/CLI/Android 的证书信任指引（只引用纯公钥 PEM，绝不泄露私钥）。
type RuntimeEnvGuides struct {
	PowerShell string `json:"powershell"`
	Bash       string `json:"bash"`
	Java       string `json:"java"`
	Android    string `json:"android"`
}

// AndroidSubjectHashOld 计算 OpenSSL X509_NAME_hash_old（即 Android 系统证书文件名 <hash>.0）。
func AndroidSubjectHashOld(cert *x509.Certificate) string {
	if cert == nil {
		return "00000000"
	}
	sum := md5.Sum(cert.RawSubject)
	v := binary.LittleEndian.Uint32(sum[:4])
	return fmt.Sprintf("%08x", v)
}

// BuildIOSMobileConfig 生成适用于 iOS Safari 一键下载的 Apple .mobileconfig 描述文件（com.apple.security.root）。
func BuildIOSMobileConfig(cert *x509.Certificate) ([]byte, error) {
	if err := validateMITMRootCA(cert); err != nil {
		return nil, fmt.Errorf("当前 CA 不可用于生成 iOS 描述文件: %w", err)
	}
	cn := strings.TrimSpace(cert.Subject.CommonName)
	if cn == "" && len(cert.Subject.Organization) > 0 {
		cn = cert.Subject.Organization[0]
	}
	if cn == "" {
		cn = "Rocket MITM Root CA"
	}

	digest := sha256.Sum256(cert.Raw)
	rootUUID := deterministicUUID(digest[:16], 1)
	certUUID := deterministicUUID(digest[:16], 2)
	certB64 := wrapBase64(base64.StdEncoding.EncodeToString(cert.Raw), 76)

	var buf bytes.Buffer
	buf.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	buf.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	buf.WriteString(`<plist version="1.0">` + "\n<dict>\n")
	buf.WriteString("\t<key>PayloadContent</key>\n\t<array>\n\t\t<dict>\n")
	buf.WriteString("\t\t\t<key>PayloadCertificateFileName</key>\n\t\t\t<string>rocket-mitm-ca.cer</string>\n")
	buf.WriteString("\t\t\t<key>PayloadContent</key>\n\t\t\t<data>\n")
	buf.WriteString(certB64)
	buf.WriteString("\n\t\t\t</data>\n")
	buf.WriteString("\t\t\t<key>PayloadDescription</key>\n\t\t\t<string>Rocket 出口抓包根 CA 证书</string>\n")
	buf.WriteString("\t\t\t<key>PayloadDisplayName</key>\n\t\t\t<string>")
	buf.WriteString(xmlEscapeString(cn))
	buf.WriteString("</string>\n")
	buf.WriteString("\t\t\t<key>PayloadIdentifier</key>\n\t\t\t<string>com.rocket.mitm.ca.root</string>\n")
	buf.WriteString("\t\t\t<key>PayloadType</key>\n\t\t\t<string>com.apple.security.root</string>\n")
	buf.WriteString("\t\t\t<key>PayloadUUID</key>\n\t\t\t<string>" + certUUID + "</string>\n")
	buf.WriteString("\t\t\t<key>PayloadVersion</key>\n\t\t\t<integer>1</integer>\n")
	buf.WriteString("\t\t</dict>\n\t</array>\n")
	buf.WriteString("\t<key>PayloadDescription</key>\n\t\t<string>安装后请到「设置 → 通用 → 关于本机 → 证书信任设置」开启对此根证书的完全信任</string>\n")
	buf.WriteString("\t<key>PayloadDisplayName</key>\n\t<string>Rocket MITM CA (" + xmlEscapeString(cn) + ")</string>\n")
	buf.WriteString("\t<key>PayloadIdentifier</key>\n\t<string>com.rocket.mitm.ca.profile</string>\n")
	buf.WriteString("\t<key>PayloadOrganization</key>\n\t<string>Rocket</string>\n")
	buf.WriteString("\t<key>PayloadRemovalDisallowed</key>\n\t<false/>\n")
	buf.WriteString("\t<key>PayloadType</key>\n\t<string>Configuration</string>\n")
	buf.WriteString("\t<key>PayloadUUID</key>\n\t<string>" + rootUUID + "</string>\n")
	buf.WriteString("\t<key>PayloadVersion</key>\n\t<integer>1</integer>\n")
	buf.WriteString("</dict>\n</plist>\n")
	return buf.Bytes(), nil
}

// BuildRuntimeEnvGuides 返回各 CLI/语言运行时的证书环境变量与导入指令。
func BuildRuntimeEnvGuides(pemPath, androidHash string) RuntimeEnvGuides {
	if androidHash == "" {
		androidHash = "<hash>"
	}
	androidFile := androidHash + ".0"
	return RuntimeEnvGuides{
		PowerShell: strings.Join([]string{
			fmt.Sprintf(`$env:SSL_CERT_FILE = "%s"`, pemPath),
			fmt.Sprintf(`$env:NODE_EXTRA_CA_CERTS = "%s"`, pemPath),
			fmt.Sprintf(`$env:REQUESTS_CA_BUNDLE = "%s"`, pemPath),
			fmt.Sprintf(`$env:CURL_CA_BUNDLE = "%s"`, pemPath),
		}, "\n"),
		Bash: strings.Join([]string{
			fmt.Sprintf(`export SSL_CERT_FILE="%s"`, pemPath),
			fmt.Sprintf(`export NODE_EXTRA_CA_CERTS="%s"`, pemPath),
			fmt.Sprintf(`export REQUESTS_CA_BUNDLE="%s"`, pemPath),
			fmt.Sprintf(`export CURL_CA_BUNDLE="%s"`, pemPath),
		}, "\n"),
		Java: fmt.Sprintf(
			`keytool -importcert -trustcacerts -noprompt -alias rocket-mitm -file "%s" -keystore "$JAVA_HOME/lib/security/cacerts" -storepass changeit`,
			pemPath,
		),
		Android: strings.Join([]string{
			fmt.Sprintf(`# 用户证书（部分 App 需配置 network_security_config）：下载 ca.cer 后在「设置 → 安全 → 加密与凭据 → 安装证书」选择 CA 证书`),
			fmt.Sprintf(`# 系统证书（Root / Magisk）：将下载的 %s 推入系统证书目录（权限 644）`, androidFile),
			fmt.Sprintf(`adb push %s /sdcard/%s`, androidFile, androidFile),
			fmt.Sprintf(`# Android < 14: /system/etc/security/cacerts/%s；Android 14+ 建议使用 Magisk Conscrypt / MoveCertificates 模块`, androidFile),
		}, "\n"),
	}
}

// MobileConfig 返回 iOS .mobileconfig 描述文件字节流。
func (m *Manager) MobileConfig() ([]byte, error) {
	rootCert, err := m.loadCACertificate()
	if err != nil {
		return nil, err
	}
	return BuildIOSMobileConfig(rootCert)
}

// AndroidCertPEM 返回 Android 系统证书规范文件名（<hash>.0）和公钥 PEM 内容。
func (m *Manager) AndroidCertPEM() (filename string, pemBytes []byte, err error) {
	rootCert, err := m.loadCACertificate()
	if err != nil {
		return "", nil, err
	}
	if err := validateMITMRootCA(rootCert); err != nil {
		return "", nil, fmt.Errorf("当前 CA 不可用于安装到 Android: %w", err)
	}
	filename = AndroidSubjectHashOld(rootCert) + ".0"
	return filename, encodeCertPEM(rootCert), nil
}

func deterministicUUID(seed []byte, salt byte) string {
	var b [16]byte
	copy(b[:], seed)
	b[15] ^= salt
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08X-%04X-%04X-%04X-%012X", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func xmlEscapeString(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

func wrapBase64(s string, width int) string {
	if width <= 0 || len(s) <= width {
		return "\t\t\t" + s
	}
	var b strings.Builder
	for i := 0; i < len(s); i += width {
		end := i + width
		if end > len(s) {
			end = len(s)
		}
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString("\t\t\t")
		b.WriteString(s[i:end])
	}
	return b.String()
}

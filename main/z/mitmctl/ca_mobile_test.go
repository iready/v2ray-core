package mitmctl

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	gocert "github.com/lqqyt2423/go-mitmproxy/cert"
)

func TestMobileCertFormatsAndRuntimeGuides(t *testing.T) {
	ca, err := gocert.NewSelfSignCA(t.TempDir())
	if err != nil {
		t.Fatalf("NewSelfSignCA: %v", err)
	}
	root := ca.GetRootCA()

	hash := AndroidSubjectHashOld(root)
	if len(hash) != 8 {
		t.Fatalf("expected 8-char hex android hash, got %q", hash)
	}
	for _, ch := range hash {
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
			t.Fatalf("non-lowercase-hex char in android hash %q", hash)
		}
	}

	mc, err := BuildIOSMobileConfig(root)
	if err != nil {
		t.Fatalf("BuildIOSMobileConfig: %v", err)
	}
	var doc any
	if err := xml.Unmarshal(mc, &doc); err != nil {
		t.Fatalf("mobileconfig is invalid XML: %v", err)
	}
	mcStr := string(mc)
	if !strings.Contains(mcStr, "com.apple.security.root") {
		t.Fatalf("mobileconfig missing com.apple.security.root payload")
	}
	b64Want := base64.StdEncoding.EncodeToString(root.Raw)
	if !strings.Contains(strings.ReplaceAll(strings.ReplaceAll(mcStr, "\n", ""), "\t", ""), b64Want) {
		t.Fatalf("mobileconfig does not embed expected DER base64")
	}

	guides := BuildRuntimeEnvGuides(`C:\cert\mitmproxy-ca-cert.pem`, hash)
	if !strings.Contains(guides.PowerShell, `$env:NODE_EXTRA_CA_CERTS = "C:\cert\mitmproxy-ca-cert.pem"`) {
		t.Fatalf("unexpected powershell guide: %s", guides.PowerShell)
	}
	if strings.Contains(guides.Bash, caBundleFile) {
		t.Fatalf("runtime guide must never reference private key bundle %s", caBundleFile)
	}
	if !strings.Contains(guides.Android, hash+".0") {
		t.Fatalf("android guide missing %s.0: %s", hash, guides.Android)
	}
}

func TestCAPortalHandlersNeverServePrivateKey(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("HOME", tmp)

	mgr := &Manager{flows: NewFlowStore(10)}
	st, err := mgr.StartCAPortal(2 * time.Minute)
	if err != nil {
		t.Fatalf("StartCAPortal: %v", err)
	}
	defer mgr.StopCAPortal()
	if !st.Running || st.Port <= 0 {
		t.Fatalf("expected running portal with non-zero port, got %+v", st)
	}

	portal := mgr.portalInstance()
	for _, path := range []string{"/", "/ca.mobileconfig", "/ca.cer", "/ca.pem", "/ca.android"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		switch path {
		case "/":
			portal.handleIndex(rec, req)
		case "/ca.mobileconfig":
			portal.handleMobileConfig(rec, req)
		case "/ca.cer":
			portal.handleCER(rec, req)
		case "/ca.pem":
			portal.handlePEM(rec, req)
		case "/ca.android":
			portal.handleAndroid(rec, req)
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("%s returned %d: %s", path, rec.Code, rec.Body.String())
		}
		body, _ := io.ReadAll(rec.Body)
		if strings.Contains(string(body), "PRIVATE KEY") {
			t.Fatalf("%s leaked private key!", path)
		}
		if path == "/ca.cer" {
			cert, err := x509.ParseCertificate(body)
			if err != nil || !cert.IsCA {
				t.Fatalf("/ca.cer did not return valid CA cert: %v", err)
			}
		}
	}

	stopped := mgr.StopCAPortal()
	if stopped.Running {
		t.Fatalf("expected portal stopped")
	}
}

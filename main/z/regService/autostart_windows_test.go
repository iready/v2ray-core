//go:build windows

package regService

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildAutoStartTaskXML(t *testing.T) {
	exe := `C:\Tools\R&D\rocket.exe`
	raw, err := buildAutoStartTaskXML(exe)
	if err != nil {
		t.Fatalf("buildAutoStartTaskXML: %v", err)
	}
	var parsed any
	if err := xml.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf("invalid xml: %v\n%s", err, raw)
	}
	for _, want := range []string{
		`<Command>C:\Tools\R&amp;D\rocket.exe</Command>`,
		`<WorkingDirectory>C:\Tools\R&amp;D</WorkingDirectory>`,
		`<RunLevel>HighestAvailable</RunLevel>`,
		`<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>`,
		`<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>`,
		`<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>`,
		`<Priority>4</Priority>`,
	} {
		if !strings.Contains(raw, want) {
			t.Fatalf("task XML missing %q:\n%s", want, raw)
		}
	}
}

func TestCleanLegacyStartupItems(t *testing.T) {
	appdata := t.TempDir()
	t.Setenv("APPDATA", appdata)

	startupDir := filepath.Join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
	legacyDir := filepath.Join(startupDir, "rocket")
	if err := os.MkdirAll(legacyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	lnk := filepath.Join(startupDir, "rocket.lnk")
	rootExe := filepath.Join(startupDir, "rocket.exe")
	legacyExe := filepath.Join(legacyDir, "rocket.exe")
	for _, p := range []string{lnk, rootExe, legacyExe} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// 当前 exe 位于 legacyDir 内时，只删 lnk 与根目录 exe，保留自身目录。
	cleanLegacyStartupItems(legacyExe)
	if _, err := os.Stat(lnk); !os.IsNotExist(err) {
		t.Fatalf("expected rocket.lnk removed, err=%v", err)
	}
	if _, err := os.Stat(rootExe); !os.IsNotExist(err) {
		t.Fatalf("expected root rocket.exe removed, err=%v", err)
	}
	if _, err := os.Stat(legacyExe); err != nil {
		t.Fatalf("expected legacyExe preserved when running from legacyDir, err=%v", err)
	}

	// 迁出 legacyDir 后（或空字符串），整个 rocket/ 目录一并清理。
	otherExe := filepath.Join(t.TempDir(), ".rv", "bin", "rocket.exe")
	cleanLegacyStartupItems(otherExe)
	if _, err := os.Stat(legacyDir); !os.IsNotExist(err) {
		t.Fatalf("expected legacyDir removed, err=%v", err)
	}
}

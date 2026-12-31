package rvstore

import (
	"path/filepath"
	"testing"
)

func TestConfigDirAndUserHomeOverride(t *testing.T) {
	wantData := filepath.Join(t.TempDir(), ".rv")
	t.Setenv("ROCKET_DATA_DIR", wantData)
	if got := ConfigDir(); got != wantData {
		t.Fatalf("ConfigDir() = %q, want %q", got, wantData)
	}
	if got := AgentPath(); got != filepath.Join(wantData, agentFileName) {
		t.Fatalf("AgentPath() = %q", got)
	}
	if got := UserHomeDir(); got != filepath.Dir(wantData) {
		t.Fatalf("UserHomeDir() = %q, want %q", got, filepath.Dir(wantData))
	}
}

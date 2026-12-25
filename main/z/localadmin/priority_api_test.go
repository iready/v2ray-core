//go:build windows

package localadmin

import (
	"bytes"
	"embed"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/v2fly/v2ray-core/v5/main/z/rocket"
	"golang.org/x/sys/windows"
)

func TestPostProcessPriorityPersistsAndApplies(t *testing.T) {
	t.Setenv("USERPROFILE", t.TempDir())

	proc := windows.CurrentProcess()
	orig, err := windows.GetPriorityClass(proc)
	if err != nil {
		t.Fatalf("GetPriorityClass: %v", err)
	}
	t.Cleanup(func() {
		_ = windows.SetPriorityClass(proc, orig)
	})

	store := NewStore()
	h := NewHandler(store, Hooks{
		GetConfig: func() AgentConfig { return DefaultConfig() },
		GetRS:     func() *rocket.RS { return nil },
	})
	r := NewRouter(h, embed.FS{}, []byte("ok"))

	// Reject unsupported priority
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19527/api/process/priority", bytes.NewBufferString(`{"priority":"realtime"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Rocket-CSRF", h.csrfToken)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid priority status=%d want 400 body=%s", w.Code, w.Body.String())
	}

	// Switch to above_normal
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19527/api/process/priority", bytes.NewBufferString(`{"priority":"above_normal"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Rocket-CSRF", h.csrfToken)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("above_normal status=%d body=%s", w.Code, w.Body.String())
	}
	var resp struct {
		OK       bool   `json:"ok"`
		Priority string `json:"priority"`
		Current  string `json:"current"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.Priority != "above_normal" || resp.Current != "AboveNormal" {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if got := store.LoadProcessPriority(); got != "above_normal" {
		t.Fatalf("saved priority=%q want above_normal", got)
	}

	// Verify /api/status reflects both current OS priority and persisted target
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19527/api/status", nil)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var snap StatusSnapshot
	if err := json.Unmarshal(w.Body.Bytes(), &snap); err != nil {
		t.Fatal(err)
	}
	if snap.ProcessPriority != "AboveNormal" || snap.ProcessPriorityTarget != "above_normal" {
		t.Fatalf("status priority=%q target=%q", snap.ProcessPriority, snap.ProcessPriorityTarget)
	}
}

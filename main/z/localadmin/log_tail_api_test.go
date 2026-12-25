package localadmin

import (
	"embed"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/v2fly/v2ray-core/v5/main/z/applog"
	"github.com/v2fly/v2ray-core/v5/main/z/rocket"
)

func TestGetLogTailEndpoint(t *testing.T) {
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)

	logDir := filepath.Join(home, ".rv", "logs")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		t.Fatal(err)
	}
	content := "pid=1 2026/12/25 10:00:01.000000 perf ok\npid=1 2026/12/25 10:00:02.000000 dial err=boom\n"
	if err := os.WriteFile(filepath.Join(logDir, "rocket-2026-12-25.log"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	h := NewHandler(NewStore(), Hooks{
		GetConfig: func() AgentConfig { return DefaultConfig() },
		GetRS:     func() *rocket.RS { return nil },
	})
	r := NewRouter(h, embed.FS{}, []byte("ok"))

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19527/api/logs/tail?lines=10", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var res applog.TailResult
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Lines) != 2 {
		t.Fatalf("lines=%d want 2: %+v", len(res.Lines), res.Lines)
	}
	if res.Lines[0].Category != "perf" || res.Lines[1].Category != "error" {
		t.Fatalf("unexpected categories: %+v", res.Lines)
	}
}

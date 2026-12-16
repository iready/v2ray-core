package localadmin

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/v2fly/v2ray-core/v5/app/tun/singtun"
	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
)

func TestPostTunEnableUsesReloadLocalAndRollsBackOnError(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("HOME", t.TempDir())
	store := NewStore()

	reloadCalls := 0
	rebootstrapCalls := 0
	h := NewHandler(store, Hooks{
		OnReloadLocal: func() error {
			reloadCalls++
			return nil
		},
		OnRebootstrap: func() error {
			rebootstrapCalls++
			return errors.New("should not reconnect control plane")
		},
	})

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/tun/enable", nil)
	h.PostTunEnable(c)
	if w.Code != http.StatusOK {
		t.Fatalf("PostTunEnable status = %d, body = %s", w.Code, w.Body.String())
	}
	if reloadCalls != 1 || rebootstrapCalls != 0 {
		t.Fatalf("expected reloadCalls=1 rebootstrapCalls=0, got %d / %d", reloadCalls, rebootstrapCalls)
	}
	p, err := store.LoadTunProfile()
	if err != nil || !p.Use {
		t.Fatalf("expected persisted Use=true, got %+v err=%v", p, err)
	}

	// 失败时应回滚 Use 状态。
	hFail := NewHandler(store, Hooks{
		OnReloadLocal: func() error {
			return errors.New("rebuild failed")
		},
	})
	w2 := httptest.NewRecorder()
	c2, _ := gin.CreateTestContext(w2)
	c2.Request = httptest.NewRequest(http.MethodPost, "/api/tun/disable", nil)
	hFail.PostTunDisable(c2)
	if w2.Code != http.StatusInternalServerError || !strings.Contains(w2.Body.String(), "rebuild failed") {
		t.Fatalf("expected 500 rebuild failed, got %d %s", w2.Code, w2.Body.String())
	}
	pAfter, err := store.LoadTunProfile()
	if err != nil || !pAfter.Use {
		t.Fatalf("expected rollback to Use=true after failure, got %+v err=%v", pAfter, err)
	}
}

func TestGetTunProfileIncludesDefaultTunAddressAndPutLogProfileRollsBack(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Setenv("HOME", t.TempDir())
	store := NewStore()

	h := NewHandler(store, Hooks{})
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/tun/profile", nil)
	h.GetTunProfile(c)
	if w.Code != http.StatusOK {
		t.Fatalf("GetTunProfile status = %d, body = %s", w.Code, w.Body.String())
	}
	var resp TunProfileResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if resp.DefaultTunIPv4 != singtun.DefaultTunIPv4 || resp.DefaultTunPrefix != singtun.DefaultTunPrefix {
		t.Fatalf("default tun = %s/%d, want %s/%d",
			resp.DefaultTunIPv4, resp.DefaultTunPrefix, singtun.DefaultTunIPv4, singtun.DefaultTunPrefix)
	}

	prevLevel := "warning"
	if err := store.SaveLogProfile(rvstore.LogProfile{Use: true, Loglevel: &prevLevel}); err != nil {
		t.Fatalf("seed log profile: %v", err)
	}
	hFail := NewHandler(store, Hooks{
		OnReloadLocal: func() error {
			return errors.New("reload failed")
		},
	})
	body := bytes.NewBufferString(`{"use":false,"loglevel":"debug"}`)
	w2 := httptest.NewRecorder()
	c2, _ := gin.CreateTestContext(w2)
	c2.Request = httptest.NewRequest(http.MethodPut, "/api/log/profile", body)
	c2.Request.Header.Set("Content-Type", "application/json")
	hFail.PutLogProfile(c2)
	if w2.Code != http.StatusInternalServerError {
		t.Fatalf("PutLogProfile status = %d, want 500", w2.Code)
	}
	got, err := store.LoadLogProfile()
	if err != nil {
		t.Fatalf("LoadLogProfile: %v", err)
	}
	if !got.Use || got.Loglevel == nil || *got.Loglevel != prevLevel {
		t.Fatalf("expected rollback to Use=true Loglevel=%q, got %+v", prevLevel, got)
	}
}

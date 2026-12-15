package localadmin

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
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

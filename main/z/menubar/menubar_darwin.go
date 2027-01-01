//go:build darwin && cgo

package menubar

/*
#cgo darwin CFLAGS: -fobjc-arc
#cgo darwin LDFLAGS: -framework Cocoa
#include <stdlib.h>
#include "menubar_darwin.h"
*/
import "C"

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/v2fly/v2ray-core/v5/main/z/regService"
	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
)

const (
	actionOpenConsole    = 1
	actionToggleTun      = 2
	actionReconnect      = 3
	actionServiceRestart = 4
	actionHide           = 5
)

type apiStatus struct {
	Mode          string `json:"mode"`
	WireConnected bool   `json:"wire_connected"`
	ServerCount   int    `json:"server_count"`
	HealthyCount  int    `json:"healthy_count"`
	AgentReady    bool   `json:"agent_ready"`
	TunEnabled    bool   `json:"tun_enabled"`
	TunIfName     string `json:"tun_if_name"`
	Elevated      bool   `json:"elevated"`
}

var (
	baseURL    string
	httpClient = &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
		},
	}
	actionClient = &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
		},
	}

	stateMu     sync.Mutex
	lastStatus  apiStatus
	lastRunning bool
)

func acquireMenubarLock() (*os.File, bool) {
	home := rvstore.UserHomeDir()
	if home == "" {
		return nil, true
	}
	dir := filepath.Join(home, ".rv")
	_ = os.MkdirAll(dir, 0o755)
	lockPath := filepath.Join(dir, "menubar.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, true
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, false
	}
	return f, true
}

func boolInt(b bool) C.int {
	if b {
		return 1
	}
	return 0
}

func pushStatusUpdate() {
	st, running := fetchStatus()

	stateMu.Lock()
	lastStatus = st
	lastRunning = running
	stateMu.Unlock()

	var state C.int
	var summary string
	if !running {
		state = 0
		summary = "Rocket: 未运行"
	} else if !st.AgentReady {
		state = 1
		summary = "Rocket: 待配置（点击打开控制台）"
	} else if st.Mode != "local" && !st.WireConnected {
		state = 1
		summary = "Rocket: 远程未连接"
	} else if st.TunEnabled {
		state = 3
		if st.TunIfName != "" {
			summary = fmt.Sprintf("Rocket: 已连接 · TUN (%s)", st.TunIfName)
		} else {
			summary = "Rocket: 已连接 · TUN 开启"
		}
	} else {
		state = 2
		summary = fmt.Sprintf("Rocket: 已连接 (%d/%d) · TUN 关闭", st.HealthyCount, st.ServerCount)
	}

	tooltip := summary
	canToggleTun := running && st.AgentReady && st.Elevated
	canReconnect := running && st.AgentReady

	cSummary := C.CString(summary)
	cTooltip := C.CString(tooltip)
	defer C.free(unsafe.Pointer(cSummary))
	defer C.free(unsafe.Pointer(cTooltip))

	C.rocketMenubarUpdate(
		state,
		cSummary,
		cTooltip,
		boolInt(st.TunEnabled),
		boolInt(canToggleTun),
		boolInt(canReconnect),
		boolInt(running),
	)
}

func fetchStatus() (apiStatus, bool) {
	var st apiStatus
	resp, err := httpClient.Get(baseURL + "/api/status")
	if err != nil {
		return st, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return st, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return st, false
	}
	if err := json.Unmarshal(body, &st); err != nil {
		return st, false
	}
	return st, true
}

func postAPI(path string) {
	resp, err := actionClient.Post(baseURL+path, "application/json", nil)
	if err == nil {
		_ = resp.Body.Close()
	}
}

//export goMenubarRefreshNow
func goMenubarRefreshNow() {
	pushStatusUpdate()
}

//export goMenubarAction
func goMenubarAction(action C.int) {
	switch int(action) {
	case actionOpenConsole:
		_ = exec.Command("open", baseURL).Start()
	case actionToggleTun:
		stateMu.Lock()
		tunOn := lastStatus.TunEnabled
		stateMu.Unlock()
		if tunOn {
			postAPI("/api/tun/disable")
		} else {
			postAPI("/api/tun/enable")
		}
		pushStatusUpdate()
	case actionReconnect:
		postAPI("/api/reconnect")
		pushStatusUpdate()
	case actionServiceRestart:
		stateMu.Lock()
		running := lastRunning
		stateMu.Unlock()
		if running {
			postAPI("/api/restart")
			for i := 0; i < 12; i++ {
				time.Sleep(500 * time.Millisecond)
				if _, ok := fetchStatus(); ok && i >= 2 {
					break
				}
			}
		} else {
			_ = regService.RunAutoStart()
			for i := 0; i < 12; i++ {
				time.Sleep(500 * time.Millisecond)
				if _, ok := fetchStatus(); ok {
					break
				}
			}
		}
		pushStatusUpdate()
	case actionHide:
		C.rocketMenubarTerminate()
	}
}

// Run 以 macOS 菜单栏状态图标模式运行（独占主线程 AppKit RunLoop）。
func Run(adminPort int) error {
	runtime.LockOSThread()
	lockFile, ok := acquireMenubarLock()
	if !ok {
		return nil
	}
	if lockFile != nil {
		defer lockFile.Close()
	}
	if adminPort <= 0 {
		adminPort = 19527
	}
	baseURL = fmt.Sprintf("http://127.0.0.1:%d", adminPort)

	done := make(chan struct{})
	defer close(done)
	go func() {
		// 等 AppKit 就绪后首次刷新，再每 4s 轮询
		time.Sleep(250 * time.Millisecond)
		pushStatusUpdate()
		ticker := time.NewTicker(4 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				pushStatusUpdate()
			}
		}
	}()

	C.rocketMenubarRun(C.int(adminPort))
	return nil
}

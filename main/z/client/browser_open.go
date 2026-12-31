package main

import (
	"os"
	"os/exec"
	goruntime "runtime"

	"github.com/v2fly/v2ray-core/v5/main/z/regService"
)

func shouldAutoOpenBrowser(noBrowser bool, adminMode string) bool {
	if noBrowser || adminMode == "off" {
		return false
	}
	if regService.ManagedByLaunchAgent() {
		return false
	}
	if os.Getenv("ROCKET_NO_BROWSER") != "" {
		return false
	}
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return false
	}
	if goruntime.GOOS == "linux" && os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return false
	}
	return true
}

func openBrowser(url string) {
	if url == "" {
		return
	}
	var cmd *exec.Cmd
	switch goruntime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}

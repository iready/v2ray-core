package regService

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// shouldRelocateExecutable 判断当前可执行文件是否位于易失/TCC受限目录
// （如 Downloads / Desktop / Documents / 临时目录 / 挂载 DMG），
// 若是，则在注册自启时迁移到 ~/.rv/bin/rocket(.exe)。
func shouldRelocateExecutable(execPath string) bool {
	if execPath == "" {
		return false
	}
	clean := filepath.Clean(execPath)
	lower := strings.ToLower(strings.ReplaceAll(filepath.ToSlash(clean), "\\", "/"))

	// 已在目标稳定目录中，无需迁移
	if strings.Contains(lower, "/.rv/bin/") {
		return false
	}

	// 常见临时目录 / DMG 挂载卷
	for _, prefix := range []string{"/tmp/", "/private/tmp/", "/var/folders/", "/volumes/"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	if tmpDir := os.TempDir(); tmpDir != "" {
		tmpLower := strings.ToLower(filepath.ToSlash(filepath.Clean(tmpDir)))
		if !strings.HasSuffix(tmpLower, "/") {
			tmpLower += "/"
		}
		if strings.HasPrefix(lower, tmpLower) {
			return true
		}
	}

	// macOS / Windows 易受 TCC 保护或用户常清理的目录
	for _, seg := range []string{"/downloads/", "/desktop/", "/documents/", "/appdata/local/temp/"} {
		if strings.Contains(lower, seg) {
			return true
		}
	}

	return false
}

// ensureStableAutoStartExecutable 若 execPath 处于易失/TCC受限目录，
// 则将其复制到 <homeDir>/.rv/bin/rocket(.exe) 并返回新路径；否则原样返回 execPath。
func ensureStableAutoStartExecutable(execPath, homeDir string) (string, error) {
	if !shouldRelocateExecutable(execPath) || homeDir == "" {
		return execPath, nil
	}

	binName := "rocket"
	if runtime.GOOS == "windows" {
		binName = "rocket.exe"
	}
	dstDir := filepath.Join(homeDir, ".rv", "bin")
	if err := os.MkdirAll(dstDir, 0755); err != nil {
		return execPath, fmt.Errorf("create stable bin dir: %w", err)
	}
	dstPath := filepath.Join(dstDir, binName)

	srcClean := filepath.Clean(execPath)
	dstClean := filepath.Clean(dstPath)
	if strings.EqualFold(srcClean, dstClean) {
		return dstPath, nil
	}

	srcFile, err := os.Open(srcClean)
	if err != nil {
		return execPath, fmt.Errorf("open source executable: %w", err)
	}
	defer srcFile.Close()

	tmpPath := dstPath + ".tmp"
	dstFile, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return execPath, fmt.Errorf("create temp executable: %w", err)
	}
	if _, err := io.Copy(dstFile, srcFile); err != nil {
		_ = dstFile.Close()
		_ = os.Remove(tmpPath)
		return execPath, fmt.Errorf("copy executable: %w", err)
	}
	if err := dstFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return execPath, fmt.Errorf("close temp executable: %w", err)
	}
	if err := os.Chmod(tmpPath, 0755); err != nil {
		_ = os.Remove(tmpPath)
		return execPath, fmt.Errorf("chmod temp executable: %w", err)
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		_ = os.Remove(tmpPath)
		return execPath, fmt.Errorf("rename executable: %w", err)
	}
	return dstPath, nil
}

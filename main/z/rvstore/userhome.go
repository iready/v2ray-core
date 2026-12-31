package rvstore

import (
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

type cachedLoginUser struct {
	envKey   string
	username string
	homeDir  string
	uid      int
	gid      int
	ok       bool
}

var (
	loginUserMu    sync.RWMutex
	loginUserCache cachedLoginUser
)

func loginUserEnvKey() string {
	return strings.Join([]string{
		strconv.Itoa(os.Geteuid()),
		os.Getenv("ROCKET_USER"),
		os.Getenv("ROCKET_UID"),
		os.Getenv("ROCKET_GID"),
		os.Getenv("ROCKET_DATA_DIR"),
		os.Getenv("SUDO_USER"),
		os.Getenv("SUDO_UID"),
	}, "|")
}

// LoginUserInfo 返回实际桌面登录用户的用户名、Home 目录与 UID/GID。
// 当进程以 root（例如 macOS LaunchDaemon）运行时，依次从 ROCKET_* 环境变量、
// SUDO_* 环境变量或既有数据目录属主推断；无法识别时回退当前进程用户。
func LoginUserInfo() (username, homeDir string, uid, gid int, ok bool) {
	envKey := loginUserEnvKey()
	loginUserMu.RLock()
	if loginUserCache.ok && loginUserCache.envKey == envKey {
		c := loginUserCache
		loginUserMu.RUnlock()
		return c.username, c.homeDir, c.uid, c.gid, c.ok
	}
	loginUserMu.RUnlock()
	uName := strings.TrimSpace(os.Getenv("ROCKET_USER"))
	uIDStr := strings.TrimSpace(os.Getenv("ROCKET_UID"))
	gIDStr := strings.TrimSpace(os.Getenv("ROCKET_GID"))
	if uName == "" && os.Geteuid() == 0 {
		uName = strings.TrimSpace(os.Getenv("SUDO_USER"))
	}
	if uIDStr == "" && os.Geteuid() == 0 {
		uIDStr = strings.TrimSpace(os.Getenv("SUDO_UID"))
	}

	if uName != "" {
		if u, err := user.Lookup(uName); err == nil {
			uid, _ = strconv.Atoi(u.Uid)
			gid, _ = strconv.Atoi(u.Gid)
			homeDir = u.HomeDir
			username = u.Username
			ok = true
		}
	}
	if !ok && uIDStr != "" {
		if parsedUID, err := strconv.Atoi(uIDStr); err == nil && parsedUID > 0 {
			if u, err := user.LookupId(strconv.Itoa(parsedUID)); err == nil {
				uid = parsedUID
				gid, _ = strconv.Atoi(u.Gid)
				homeDir = u.HomeDir
				username = u.Username
				ok = true
			}
		}
	}
	if !ok && os.Geteuid() == 0 {
		if dataDir := strings.TrimSpace(os.Getenv("ROCKET_DATA_DIR")); dataDir != "" {
			if ownerUID, ownerGID, found := statOwnerIDs(dataDir); found && ownerUID > 0 {
				if u, err := user.LookupId(strconv.Itoa(ownerUID)); err == nil {
					uid = ownerUID
					gid = ownerGID
					homeDir = u.HomeDir
					username = u.Username
					ok = true
				}
			}
		}
	}
	if !ok {
		if cur, err := user.Current(); err == nil {
			uid, _ = strconv.Atoi(cur.Uid)
			gid, _ = strconv.Atoi(cur.Gid)
			homeDir = cur.HomeDir
			username = cur.Username
			ok = true
		}
	}

	if parsedUID, err := strconv.Atoi(uIDStr); err == nil && parsedUID > 0 {
		uid = parsedUID
	}
	if parsedGID, err := strconv.Atoi(gIDStr); err == nil && parsedGID > 0 {
		gid = parsedGID
	}
	if dataDir := strings.TrimSpace(os.Getenv("ROCKET_DATA_DIR")); dataDir != "" {
		clean := filepath.Clean(dataDir)
		if filepath.Base(clean) == dirName {
			homeDir = filepath.Dir(clean)
		}
	}
	if ok {
		loginUserMu.Lock()
		loginUserCache = cachedLoginUser{
			envKey:   envKey,
			username: username,
			homeDir:  homeDir,
			uid:      uid,
			gid:      gid,
			ok:       ok,
		}
		loginUserMu.Unlock()
	}
	return username, homeDir, uid, gid, ok
}

// UserHomeDir 返回配置与钥匙串应使用的用户主目录。
// macOS 上以 root LaunchDaemon 运行时返回桌面登录用户的 Home，而非 /var/root。
func UserHomeDir() string {
	if runtime.GOOS == "darwin" && os.Geteuid() == 0 {
		if _, home, uid, _, ok := LoginUserInfo(); ok && uid > 0 && strings.TrimSpace(home) != "" {
			return home
		}
	}
	if dataDir := strings.TrimSpace(os.Getenv("ROCKET_DATA_DIR")); dataDir != "" {
		clean := filepath.Clean(dataDir)
		if filepath.Base(clean) == dirName {
			return filepath.Dir(clean)
		}
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return home
	}
	if _, home, _, _, ok := LoginUserInfo(); ok && strings.TrimSpace(home) != "" {
		return home
	}
	return ""
}

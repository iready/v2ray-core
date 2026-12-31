package localadmin

import (
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
)

const existingInstanceDialTimeout = 1500 * time.Millisecond

var (
	existingInstanceProcessAlive = ProcessAlive
	existingInstanceDial         = func(addr string, timeout time.Duration) (net.Conn, error) {
		return net.DialTimeout("tcp", addr, timeout)
	}
)

// ExistingInstance 若已有存活实例占用本地后台，返回其 PID/端口。
// 判定：runtime.pid 存活，且 AdminPort（或 preferred）可 TCP 连通；
// 若进程存活但回环连接因系统过载超时，保守视为仍在运行，避免误起双实例。
func ExistingInstance(rt rvstore.Runtime, preferredPort int) (pid, port int, ok bool) {
	pid = rt.PID
	if pid <= 0 || pid == os.Getpid() {
		return 0, 0, false
	}
	alive, err := existingInstanceProcessAlive(pid)
	if err != nil || !alive {
		return 0, 0, false
	}
	port = rt.AdminPort
	if port <= 0 {
		port = preferredPort
	}
	if port <= 0 {
		return 0, 0, false
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	conn, err := existingInstanceDial(addr, existingInstanceDialTimeout)
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return pid, port, true
		}
		return 0, 0, false
	}
	_ = conn.Close()
	return pid, port, true
}

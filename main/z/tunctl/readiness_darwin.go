//go:build darwin

package tunctl

import (
	"context"
	"fmt"
)

// WaitReady 单进程模式下立即检查是否具备 root 权限。
func WaitReady(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("tun readiness canceled: %w", err)
	}
	if !IsElevated() {
		return fmt.Errorf("rocket 需要以 root 提权运行才能开启 TUN（设置 → 权限与自启 → 开启提权自启，或 sudo 运行）")
	}
	return nil
}

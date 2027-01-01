//go:build darwin

package tunctl

import (
	"context"
	"time"
)

const (
	wakePollInterval       = 3 * time.Second
	wakeMinWallJump        = 15 * time.Second
	wakeMinMonoDrift       = 10 * time.Second
	wakeDebounceMinSpacing = 10 * time.Second
)

// detectSleepWakeJump 通过比较系统挂钟（wall clock）与单调时钟差值判断是否刚经历系统休眠唤醒。
// 忽略负向时间跳变（如 NTP 回拨）。
func detectSleepWakeJump(prevWall, nowWall time.Time, monoElapsed time.Duration) (slept time.Duration, woke bool) {
	wallDelta := nowWall.Round(0).Sub(prevWall.Round(0))
	if wallDelta <= 0 {
		return 0, false
	}
	if wallDelta-monoElapsed >= wakeMinMonoDrift || wallDelta >= wakeMinWallJump {
		return wallDelta, true
	}
	return 0, false
}

// StartWakeWatch 定期检测 macOS 休眠唤醒；即便唤醒后连回同一 Wi-Fi（网关与 IP 未变），
// 也会强制重置 DoH 缓存、补装绕行/TUN 路由与系统 DNS，并回调通知上层重连控制面。
func StartWakeWatch(ctx context.Context, onWake func(slept time.Duration)) {
	if ctx == nil {
		ctx = context.Background()
	}
	go func() {
		ticker := time.NewTicker(wakePollInterval)
		defer ticker.Stop()

		prev := time.Now()
		var lastWake time.Time

		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				monoElapsed := now.Sub(prev)
				slept, woke := detectSleepWakeJump(prev, now, monoElapsed)
				prev = now
				if !woke {
					continue
				}
				if !lastWake.IsZero() && now.Sub(lastWake) < wakeDebounceMinSpacing {
					continue
				}
				lastWake = now
				ForceWakeReconcile()
				if onWake != nil {
					onWake(slept)
				}
			}
		}
	}()
}

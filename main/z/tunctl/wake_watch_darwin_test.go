//go:build darwin

package tunctl

import (
	"testing"
	"time"
)

func TestDetectSleepWakeJump(t *testing.T) {
	base := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)

	// 正常 3s tick
	if slept, woke := detectSleepWakeJump(base, base.Add(3*time.Second), 3*time.Second); woke || slept != 0 {
		t.Fatalf("normal tick should not trigger wake: slept=%v woke=%v", slept, woke)
	}

	// NTP 负向回拨
	if slept, woke := detectSleepWakeJump(base, base.Add(-20*time.Second), 3*time.Second); woke || slept != 0 {
		t.Fatalf("negative NTP step should not trigger wake: slept=%v woke=%v", slept, woke)
	}

	// 挂钟跳变 45s 而单调时钟只走 3s -> 休眠唤醒
	slept, woke := detectSleepWakeJump(base, base.Add(45*time.Second), 3*time.Second)
	if !woke || slept != 45*time.Second {
		t.Fatalf("sleep jump = (%v, %v), want (45s, true)", slept, woke)
	}

	// Go runtime 单调时钟在 macOS 含睡眠时（假设 wallDelta 和 monoElapsed 同时为 20s）也应触发
	slept, woke = detectSleepWakeJump(base, base.Add(20*time.Second), 20*time.Second)
	if !woke || slept != 20*time.Second {
		t.Fatalf("wallDelta >= 15s should trigger wake: (%v, %v)", slept, woke)
	}
}

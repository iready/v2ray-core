// Package notify 跨平台桌面通知（仅 Windows / macOS；失败仅打日志，不阻断业务）。
package notify

import "log"

var notifySem = make(chan struct{}, 2)

// Info 异步弹出桌面通知；非桌面平台或队列已满时直接跳过，绝不阻塞启动/关闭主链路。
func Info(title, body string) {
	if !desktopEnabled() {
		return
	}
	if title == "" {
		title = "Rocket"
	}
	select {
	case notifySem <- struct{}{}:
		go func() {
			defer func() { <-notifySem }()
			if err := show(title, body); err != nil {
				log.Printf("桌面通知失败: %v (%s: %s)", err, title, body)
				return
			}
			log.Printf("桌面通知: %s — %s", title, body)
		}()
	default:
	}
}

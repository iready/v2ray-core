package rvstore

import (
	"strings"

	"github.com/v2fly/v2ray-core/v5/main/z/wire"
)

// EnsureMTLSForWSS 当控制面地址为 wss:// 且 tls.mode 未开启时，自动修正为 embed。
func EnsureMTLSForWSS(c Connection) (Connection, bool) {
	ok := c.ensureMTLSForWSS()
	return c, ok
}

func (c *Connection) ensureMTLSForWSS() bool {
	if !wire.IsWSS(c.ResolvedAddr()) {
		return false
	}
	mode := strings.TrimSpace(c.TLS.Mode)
	if mode != "" && mode != "off" {
		return false
	}
	c.TLS.Mode = "embed"
	return true
}

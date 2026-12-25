package outbound

import (
	"github.com/v2fly/v2ray-core/v5/main/z/connlog"
	"github.com/v2fly/v2ray-core/v5/transport/internet"
)

// TrafficStats returns cumulative upload/download bytes and current active connections for this handler.
func (h *Handler) TrafficStats() (upBytes, downBytes uint64, activeConns int32) {
	return h.upBytes.Load(), h.downBytes.Load(), h.activeConns.Load()
}

func (h *Handler) wrapConnection(conn internet.Connection, countGlobal bool) internet.Connection {
	if conn == nil {
		return nil
	}
	h.activeConns.Add(1)
	if countGlobal {
		connlog.AddGlobalActiveConns(1)
	}
	return &internet.StatCouterConnection{
		Connection:   conn,
		ReadCounter:  h.downlinkCounter,
		WriteCounter: h.uplinkCounter,
		OnRead: func(n int) {
			h.downBytes.Add(uint64(n))
			if countGlobal {
				connlog.AddGlobalDownload(uint64(n))
			}
		},
		OnWrite: func(n int) {
			h.upBytes.Add(uint64(n))
			if countGlobal {
				connlog.AddGlobalUpload(uint64(n))
			}
		},
		OnClose: func() {
			h.activeConns.Add(-1)
			if countGlobal {
				connlog.AddGlobalActiveConns(-1)
			}
		},
	}
}

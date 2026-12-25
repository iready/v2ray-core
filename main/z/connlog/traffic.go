package connlog

import "sync/atomic"

var (
	globalUploadBytes   atomic.Uint64
	globalDownloadBytes atomic.Uint64
	globalActiveConns   atomic.Int32
)

// AddGlobalUpload 累加全局物理出站上行字节数（仅由物理套接字包装器调用）。
func AddGlobalUpload(n uint64) {
	if n == 0 {
		return
	}
	globalUploadBytes.Add(n)
}

// AddGlobalDownload 累加全局物理出站下行字节数（仅由物理套接字包装器调用）。
func AddGlobalDownload(n uint64) {
	if n == 0 {
		return
	}
	globalDownloadBytes.Add(n)
}

// AddGlobalActiveConns 调整全局物理出站活跃连接计数。
func AddGlobalActiveConns(delta int32) {
	if delta == 0 {
		return
	}
	globalActiveConns.Add(delta)
}

// GlobalTrafficTotals 返回全局物理出站累计上下行字节数与当前活跃连接数。
func GlobalTrafficTotals() (upBytes, downBytes uint64, activeConns int32) {
	return globalUploadBytes.Load(), globalDownloadBytes.Load(), globalActiveConns.Load()
}

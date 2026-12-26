package applog

import (
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
)

const (
	defaultTailBytes = 192 << 10
	maxTailBytes     = 512 << 10
	defaultTailLines = 400
	maxTailLines     = 1000
)

// TailLine 单条日志行解析与分类结果。
type TailLine struct {
	Raw      string `json:"raw"`
	Time     string `json:"time,omitempty"`
	Message  string `json:"message"`
	Category string `json:"category"`
}

// TailResult 日志尾部读取响应。
type TailResult struct {
	FilePath        string     `json:"file_path"`
	FileSize        int64      `json:"file_size"`
	Truncated       bool       `json:"truncated"`
	SuppressedTotal uint64     `json:"suppressed_total"`
	DroppedTotal    uint64     `json:"dropped_total"`
	Lines           []TailLine `json:"lines"`
}

// ReadTail 先刷出内存日志缓冲（无 fsync），再读取当前活动日志尾部；若未启动则回退到日志目录中最新的 rocket-*.log。
func ReadTail(maxBytes, maxLines int) (TailResult, error) {
	FlushBuffer()
	path := ActiveLogPath()
	if path == "" {
		path = newestLogFile(filepath.Join(rvstore.ConfigDir(), "logs"))
	}
	if path == "" {
		return TailResult{
			SuppressedTotal: Suppressed.Load(),
			DroppedTotal:    Dropped.Load(),
			Lines:           []TailLine{},
		}, nil
	}
	res, err := ReadTailFile(path, maxBytes, maxLines)
	res.SuppressedTotal = Suppressed.Load()
	res.DroppedTotal = Dropped.Load()
	return res, err
}

// ReadTailFile 读取指定日志文件尾部，按字节上限安全截断（不切半 UTF-8 行）并保留最后 maxLines 行。
func ReadTailFile(path string, maxBytes, maxLines int) (TailResult, error) {
	if maxBytes <= 0 {
		maxBytes = defaultTailBytes
	}
	if maxBytes > maxTailBytes {
		maxBytes = maxTailBytes
	}
	if maxLines <= 0 {
		maxLines = defaultTailLines
	}
	if maxLines > maxTailLines {
		maxLines = maxTailLines
	}

	res := TailResult{
		FilePath:        path,
		SuppressedTotal: Suppressed.Load(),
		DroppedTotal:    Dropped.Load(),
		Lines:           []TailLine{},
	}
	f, err := os.Open(path)
	if err != nil {
		return res, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return res, err
	}
	res.FileSize = st.Size()
	if st.Size() == 0 {
		return res, nil
	}

	var data []byte
	if st.Size() > int64(maxBytes) {
		res.Truncated = true
		if _, err := f.Seek(st.Size()-int64(maxBytes), io.SeekStart); err != nil {
			return res, err
		}
		data, err = io.ReadAll(f)
		if err != nil {
			return res, err
		}
		if idx := strings.IndexByte(string(data), '\n'); idx >= 0 {
			data = data[idx+1:]
		} else {
			return res, nil
		}
	} else {
		data, err = io.ReadAll(f)
		if err != nil {
			return res, err
		}
	}

	rawLines := strings.Split(string(data), "\n")
	if len(rawLines) > 0 && rawLines[len(rawLines)-1] == "" {
		rawLines = rawLines[:len(rawLines)-1]
	}
	if len(rawLines) > maxLines {
		rawLines = rawLines[len(rawLines)-maxLines:]
		res.Truncated = true
	}

	lines := make([]TailLine, 0, len(rawLines))
	for _, raw := range rawLines {
		raw = strings.TrimSuffix(raw, "\r")
		if raw == "" {
			continue
		}
		tm, msg := parseLogLine(raw)
		lines = append(lines, TailLine{
			Raw:      raw,
			Time:     tm,
			Message:  msg,
			Category: classifyLogMessage(msg),
		})
	}
	res.Lines = lines
	return res, nil
}

func newestLogFile(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, "rocket-") && strings.HasSuffix(name, ".log") {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return ""
	}
	sort.Strings(names)
	return filepath.Join(dir, names[len(names)-1])
}

// parseLogLine 提取标准前缀 "pid=1234 2026/12/25 10:00:00.123456 message..." 中的时间与正文。
func parseLogLine(raw string) (timeStr, msg string) {
	s := raw
	if strings.HasPrefix(s, "pid=") {
		if sp := strings.IndexByte(s, ' '); sp > 0 && sp+1 < len(s) {
			s = s[sp+1:]
		}
	}
	// Expect "YYYY/MM/DD HH:MM:SS..."
	if len(s) >= 19 && s[4] == '/' && s[7] == '/' && s[10] == ' ' && s[13] == ':' && s[16] == ':' {
		rest := s[11:]
		sp := strings.IndexByte(rest, ' ')
		if sp > 0 {
			clock := rest[:sp]
			if len(clock) > 8 {
				clock = clock[:8]
			}
			return clock, strings.TrimSpace(rest[sp+1:])
		}
	}
	return "", raw
}

func classifyLogMessage(msg string) string {
	if strings.HasPrefix(msg, "perf ") {
		return "perf"
	}
	if isErrorMessage(msg) {
		return "error"
	}
	if strings.Contains(msg, "tun tcp ") ||
		strings.Contains(msg, "tun udp ") ||
		strings.Contains(msg, "phase=tun") ||
		strings.Contains(msg, "wintun") ||
		strings.Contains(msg, "utun") {
		return "tun"
	}
	if strings.HasPrefix(msg, "dns ") ||
		strings.Contains(msg, "FakeDNS") ||
		strings.Contains(msg, "dns-out") ||
		strings.Contains(msg, "DNS") {
		return "dns"
	}
	return "system"
}

func isErrorMessage(msg string) bool {
	if strings.Contains(msg, "panic ") ||
		strings.Contains(msg, "panic:") ||
		strings.Contains(msg, "失败") ||
		strings.Contains(msg, "超时") ||
		strings.Contains(msg, "握手 ") ||
		strings.Contains(msg, "出站 ") {
		return true
	}
	cleaned := strings.ToLower(msg)
	cleaned = strings.ReplaceAll(cleaned, "err=<nil>", "")
	cleaned = strings.ReplaceAll(cleaned, "err=empty response", "")
	if strings.Contains(cleaned, "segfault") ||
		strings.Contains(cleaned, "unexpected fault") ||
		strings.Contains(cleaned, "fault:") {
		return true
	}
	if strings.Contains(cleaned, "err=") {
		return true
	}
	if strings.HasPrefix(msg, "tun tcp ") ||
		strings.HasPrefix(msg, "tun udp ") ||
		strings.HasPrefix(msg, "dns ") {
		return false
	}
	return strings.Contains(cleaned, "[error]") ||
		strings.Contains(cleaned, "error:") ||
		strings.Contains(cleaned, "error ") ||
		strings.HasPrefix(cleaned, "error") ||
		strings.HasSuffix(cleaned, " error")
}

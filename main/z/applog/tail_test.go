package applog

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"
)

func TestParseAndClassifyLogLines(t *testing.T) {
	cases := []struct {
		raw     string
		wantTm  string
		wantMsg string
		wantCat string
	}{
		{
			raw:     "pid=1234 2026/12/25 10:11:12.345678 perf goroutines=42 heap=12MB",
			wantTm:  "10:11:12",
			wantMsg: "perf goroutines=42 heap=12MB",
			wantCat: "perf",
		},
		{
			raw:     "pid=1234 2026/12/25 10:11:13.000001 dial tcp err=<nil> done",
			wantTm:  "10:11:13",
			wantMsg: "dial tcp err=<nil> done",
			wantCat: "system",
		},
		{
			raw:     "pid=1234 2026/12/25 10:11:14.000001 dial tcp err=connection refused",
			wantTm:  "10:11:14",
			wantMsg: "dial tcp err=connection refused",
			wantCat: "error",
		},
		{
			raw:     "pid=1234 2026/12/25 10:11:15.000001 tun tcp 1.2.3.4:443 -> proxy err=<nil>",
			wantTm:  "10:11:15",
			wantMsg: "tun tcp 1.2.3.4:443 -> proxy err=<nil>",
			wantCat: "tun",
		},
		{
			raw:     "pid=1234 2026/12/25 10:11:16.000001 dns query example.com -> FakeDNS",
			wantTm:  "10:11:16",
			wantMsg: "dns query example.com -> FakeDNS",
			wantCat: "dns",
		},
		{
			raw:     "pid=1234 2026/12/25 10:11:17.000001 握手 超时 example.com",
			wantTm:  "10:11:17",
			wantMsg: "握手 超时 example.com",
			wantCat: "error",
		},
		{
			raw:     "pid=782 2026/12/25 19:25:28.245261 dns 1-courier.push.apple.com. TypeAAAA 用时 0s ips=0 err=empty response",
			wantTm:  "19:25:28",
			wantMsg: "dns 1-courier.push.apple.com. TypeAAAA 用时 0s ips=0 err=empty response",
			wantCat: "dns",
		},
		{
			raw:     "pid=782 2026/12/25 19:25:28.245261 dns slow.example.com. TypeAAAA 用时 420ms ips=0 err=empty response",
			wantTm:  "19:25:28",
			wantMsg: "dns slow.example.com. TypeAAAA 用时 420ms ips=0 err=empty response",
			wantCat: "dns",
		},
		{
			raw:     "pid=782 2026/12/25 19:25:28.245261 dns broken.example.com. TypeA 用时 12ms ips=0 err=i/o timeout",
			wantTm:  "19:25:28",
			wantMsg: "dns broken.example.com. TypeA 用时 12ms ips=0 err=i/o timeout",
			wantCat: "error",
		},
		{
			raw:     "pid=782 2026/12/25 19:34:35.012821 tun tcp tcp:clouderrorreporting.googleapis.com:443 via=sr_jiang up=2170 down=16728 用时 1.5s",
			wantTm:  "19:34:35",
			wantMsg: "tun tcp tcp:clouderrorreporting.googleapis.com:443 via=sr_jiang up=2170 down=16728 用时 1.5s",
			wantCat: "tun",
		},
		{
			raw:     "pid=782 2026/12/25 19:25:27.837422 phase=instance_start owner=true key=\"default\" version=1 elapsed=12ms err=<nil>",
			wantTm:  "19:25:27",
			wantMsg: "phase=instance_start owner=true key=\"default\" version=1 elapsed=12ms err=<nil>",
			wantCat: "system",
		},
		{
			raw:     "pid=782 2026/12/25 19:25:27.837422 unexpected fault address 0x0",
			wantTm:  "19:25:27",
			wantMsg: "unexpected fault address 0x0",
			wantCat: "error",
		},
		{
			raw:     "plain line without prefix",
			wantTm:  "",
			wantMsg: "plain line without prefix",
			wantCat: "system",
		},
	}

	for _, tc := range cases {
		tm, msg := parseLogLine(tc.raw)
		if tm != tc.wantTm || msg != tc.wantMsg {
			t.Fatalf("parseLogLine(%q) = (%q, %q), want (%q, %q)", tc.raw, tm, msg, tc.wantTm, tc.wantMsg)
		}
		if got := classifyLogMessage(msg); got != tc.wantCat {
			t.Fatalf("classify(%q) = %q, want %q", msg, got, tc.wantCat)
		}
	}
}

func TestReadTailFileTruncationAndMaxLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rocket-2026-12-25.log")
	var sb strings.Builder
	for i := 0; i < 20; i++ {
		sb.WriteString("pid=9 2026/12/25 10:00:00.000000 中文日志line-")
		sb.WriteString(strings.Repeat("x", 30))
		sb.WriteByte('\n')
	}
	if err := os.WriteFile(path, []byte(sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	// Byte truncation drops partial leading line cleanly.
	res, err := ReadTailFile(path, 300, 100)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated {
		t.Fatal("expected Truncated=true")
	}
	if len(res.Lines) == 0 {
		t.Fatal("expected non-empty lines")
	}
	for _, ln := range res.Lines {
		if !strings.HasPrefix(ln.Raw, "pid=9 ") {
			t.Fatalf("leading partial line not discarded: %q", ln.Raw)
		}
	}

	// Line limit keeps last 3 lines.
	res, err = ReadTailFile(path, 192<<10, 3)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated || len(res.Lines) != 3 {
		t.Fatalf("truncated=%v len=%d want true, 3", res.Truncated, len(res.Lines))
	}
}

func TestDailyFileFlushBufferAndActivePath(t *testing.T) {
	dir := t.TempDir()
	w := newDailyFile(dir)
	if err := w.open(defaultTestTime()); err != nil {
		t.Fatal(err)
	}
	w.startWriter()
	prev := activeLog.Swap(w)
	t.Cleanup(func() {
		activeLog.Store(prev)
		w.flush()
		_ = debug.SetCrashOutput(nil, debug.CrashOptions{})
		w.mu.Lock()
		if w.f != nil {
			_ = w.f.Close()
			w.f = nil
		}
		w.mu.Unlock()
	})

	if _, err := w.Write([]byte("pid=1 2026/12/25 10:00:00.000000 perf ok\n")); err != nil {
		t.Fatal(err)
	}
	FlushBuffer()
	p := ActiveLogPath()
	if p == "" {
		t.Fatal("expected non-empty ActiveLogPath")
	}
	res, err := ReadTailFile(p, 192<<10, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Lines) != 1 || res.Lines[0].Category != "perf" {
		t.Fatalf("unexpected lines: %+v", res.Lines)
	}
}

func defaultTestTime() time.Time { return time.Date(2026, 12, 25, 10, 0, 0, 0, time.Local) }

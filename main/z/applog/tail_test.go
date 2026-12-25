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

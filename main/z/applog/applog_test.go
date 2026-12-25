package applog

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"
)

func TestDailyFileAsyncWriteAndFlush(t *testing.T) {
	dir := t.TempDir()
	w := newDailyFile(dir)
	now := time.Now()
	if err := w.open(now); err != nil {
		t.Fatal(err)
	}
	w.startWriter()
	t.Cleanup(func() {
		w.flush()
		_ = debug.SetCrashOutput(nil, debug.CrashOptions{})
		w.mu.Lock()
		if w.f != nil {
			_ = w.f.Close()
		}
		w.mu.Unlock()
	})

	if _, err := w.Write([]byte("async-line-1\n")); err != nil {
		t.Fatal(err)
	}
	w.flush()

	raw, err := os.ReadFile(filepath.Join(dir, "rocket-"+now.Format(dayFmt)+".log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "async-line-1") {
		t.Fatalf("log file missing written line: %q", string(raw))
	}
}

func TestLimitedPrintfPrunesExpiredOnly(t *testing.T) {
	repeats.Lock()
	clear(repeats.entries)
	old := time.Now().Add(-repeatWindow - time.Second)
	for i := 0; i < repeatCap; i++ {
		repeats.entries["expired-"+string(rune(i))] = repeatEntry{at: old}
	}
	repeats.entries["fresh-keep"] = repeatEntry{at: time.Now(), skipped: 3}
	repeats.Unlock()
	t.Cleanup(func() {
		repeats.Lock()
		clear(repeats.entries)
		repeats.Unlock()
	})

	LimitedPrintf("new-key", "hello %d", 1)

	repeats.Lock()
	_, kept := repeats.entries["fresh-keep"]
	repeats.Unlock()
	if !kept {
		t.Fatal("expected fresh entry to be preserved when pruning expired keys")
	}
}

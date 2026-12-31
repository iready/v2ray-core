package regService

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestShouldRelocateExecutable(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"/Users/zyq/code/v2ray/build/rocket", false},
		{"/Users/zyq/.rv/bin/rocket", false},
		{"/usr/local/bin/rocket", false},
		{"/Users/zyq/Downloads/rocket", true},
		{"/Users/zyq/Desktop/rocket", true},
		{"/Users/zyq/Documents/rocket", true},
		{"/tmp/rocket", true},
		{"/private/tmp/rocket", true},
		{"/var/folders/xx/yy/T/rocket", true},
		{"/Volumes/Rocket/rocket", true},
		{"C:\\Users\\alice\\Downloads\\rocket.exe", true},
		{"C:\\Users\\alice\\AppData\\Local\\Temp\\rocket.exe", true},
		{"C:\\Users\\alice\\.rv\\bin\\rocket.exe", false},
	}
	for _, tc := range cases {
		if got := shouldRelocateExecutable(tc.path); got != tc.want {
			t.Errorf("shouldRelocateExecutable(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestEnsureStableAutoStartExecutable(t *testing.T) {
	tmpHome := t.TempDir()
	downloadsDir := filepath.Join(tmpHome, "Downloads")
	if err := os.MkdirAll(downloadsDir, 0755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(downloadsDir, "rocket")
	if err := os.WriteFile(src, []byte("binary-payload"), 0755); err != nil {
		t.Fatal(err)
	}

	got, err := ensureStableAutoStartExecutable(src, tmpHome)
	if err != nil {
		t.Fatalf("ensureStableAutoStartExecutable failed: %v", err)
	}

	binName := "rocket"
	if runtime.GOOS == "windows" {
		binName = "rocket.exe"
	}
	want := filepath.Join(tmpHome, ".rv", "bin", binName)
	if got != want {
		t.Fatalf("got path %q, want %q", got, want)
	}
	data, err := os.ReadFile(got)
	if err != nil {
		t.Fatalf("read relocated file: %v", err)
	}
	if string(data) != "binary-payload" {
		t.Fatalf("unexpected payload %q", string(data))
	}

	// 非易失目录应保持原路径不迁移
	devBin := "/Users/alice/code/v2ray/build/rocket"
	kept, err := ensureStableAutoStartExecutable(devBin, tmpHome)
	if err != nil {
		t.Fatalf("unexpected error for dev path: %v", err)
	}
	if kept != devBin {
		t.Fatalf("dev path should not relocate: got %q, want %q", kept, devBin)
	}
}

package applog

import "testing"

func TestReadMemSnapshot(t *testing.T) {
	snap := ReadMemSnapshot()
	if snap.HeapInuseBytes < snap.HeapAllocBytes {
		t.Fatalf("HeapInuseBytes=%d < HeapAllocBytes=%d", snap.HeapInuseBytes, snap.HeapAllocBytes)
	}
	if snap.TotalAllocBytes == 0 {
		t.Fatal("expected TotalAllocBytes > 0")
	}
}

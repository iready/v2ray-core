package applog

import "runtime/metrics"

// MemSnapshot 无 STW 的运行时内存与 GC 快照（基于 runtime/metrics）。
type MemSnapshot struct {
	HeapAllocBytes  uint64
	HeapInuseBytes  uint64
	TotalAllocBytes uint64
	NumGC           uint64
	GCPauseTotalMs  float64
}

const (
	metricHeapObjects = "/memory/classes/heap/objects:bytes"
	metricHeapUnused  = "/memory/classes/heap/unused:bytes"
	metricTotalAlloc  = "/gc/heap/allocs:bytes"
	metricNumGC       = "/gc/cycles/total:gc-cycles"
	metricGCPauseCPU  = "/cpu/classes/gc/pause:cpu-seconds"
	metricGOMAXPROCS  = "/sched/gomaxprocs:threads"
)

// ReadMemSnapshot 读取运行时内存指标，不触发 Stop-The-World。
func ReadMemSnapshot() MemSnapshot {
	samples := [6]metrics.Sample{
		{Name: metricHeapObjects},
		{Name: metricHeapUnused},
		{Name: metricTotalAlloc},
		{Name: metricNumGC},
		{Name: metricGCPauseCPU},
		{Name: metricGOMAXPROCS},
	}
	metrics.Read(samples[:])

	var snap MemSnapshot
	var unused uint64
	var pauseCPU float64
	var procs uint64 = 1

	for _, s := range samples {
		switch s.Name {
		case metricHeapObjects:
			if s.Value.Kind() == metrics.KindUint64 {
				snap.HeapAllocBytes = s.Value.Uint64()
			}
		case metricHeapUnused:
			if s.Value.Kind() == metrics.KindUint64 {
				unused = s.Value.Uint64()
			}
		case metricTotalAlloc:
			if s.Value.Kind() == metrics.KindUint64 {
				snap.TotalAllocBytes = s.Value.Uint64()
			}
		case metricNumGC:
			if s.Value.Kind() == metrics.KindUint64 {
				snap.NumGC = s.Value.Uint64()
			}
		case metricGCPauseCPU:
			if s.Value.Kind() == metrics.KindFloat64 {
				pauseCPU = s.Value.Float64()
			}
		case metricGOMAXPROCS:
			if s.Value.Kind() == metrics.KindUint64 && s.Value.Uint64() > 0 {
				procs = s.Value.Uint64()
			}
		}
	}
	snap.HeapInuseBytes = snap.HeapAllocBytes + unused
	snap.GCPauseTotalMs = (pauseCPU / float64(procs)) * 1000
	return snap
}

// HeapInuseMB 返回当前堆占用 MB（无 STW）。
func HeapInuseMB() uint64 {
	return ReadMemSnapshot().HeapInuseBytes >> 20
}

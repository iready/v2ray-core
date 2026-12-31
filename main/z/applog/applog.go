// Package applog 默认把进程日志落盘：标准 log 与 Go 运行时崩溃输出都写到
// <ConfigDir>/logs/rocket-日期.log。Windows 用 -H windowsgui 编译后没有控制台，不落盘就什么都看不到。
package applog

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
)

const (
	keepDays     = 7
	maxBytes     = 64 << 20
	dayFmt       = "2006-01-02"
	logQueueSize = 2048
	logBufSize   = 32 << 10
	repeatCap    = 512
	repeatWindow = 30 * time.Second
)

type dailyFile struct {
	mu               sync.Mutex
	dir              string
	day              string
	nextMidnightUnix int64
	f                *os.File
	bw               *bufio.Writer
	size             int64
	queue            chan []byte
	flushReq         chan chan struct{}
	flushBufReq      chan chan struct{}
	startOnce        sync.Once
}

var (
	Suppressed atomic.Uint64
	Dropped    atomic.Uint64
	activeLog  atomic.Pointer[dailyFile]
)

var repeats = struct {
	sync.Mutex
	entries map[string]repeatEntry
}{entries: make(map[string]repeatEntry)}

type repeatEntry struct {
	at      time.Time
	skipped uint64
}

// Start 打开当天日志并接管标准 log；返回日志目录。
func Start() (string, error) {
	dir := filepath.Join(rvstore.ConfigDir(), "logs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	rvstore.EnsureUserOwned(dir)
	w := newDailyFile(dir)
	if err := w.open(time.Now()); err != nil {
		return "", err
	}
	w.startWriter()
	activeLog.Store(w)
	log.SetOutput(io.MultiWriter(w, os.Stderr))
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	log.SetPrefix(fmt.Sprintf("pid=%d ", os.Getpid()))
	return dir, nil
}

func newDailyFile(dir string) *dailyFile {
	return &dailyFile{
		dir:         dir,
		queue:       make(chan []byte, logQueueSize),
		flushReq:    make(chan chan struct{}, 4),
		flushBufReq: make(chan chan struct{}, 4),
	}
}

func (d *dailyFile) startWriter() {
	d.startOnce.Do(func() {
		go d.runWriter()
	})
}

func (d *dailyFile) runWriter() {
	for {
		select {
		case msg := <-d.queue:
			d.writeSync(msg)
			for len(d.queue) > 0 {
				select {
				case more := <-d.queue:
					d.writeSync(more)
				default:
				}
			}
			d.flushBufOnly()
		case ack := <-d.flushReq:
			d.drainQueue()
			d.flushAndSync()
			close(ack)
		case ack := <-d.flushBufReq:
			d.drainQueue()
			d.flushBufOnly()
			close(ack)
		}
	}
}

func (d *dailyFile) drainQueue() {
	for {
		select {
		case msg := <-d.queue:
			d.writeSync(msg)
		default:
			return
		}
	}
}

// Flush 等待异步日志队列落盘（进程退出或崩溃恢复时调用，最多等待 2s）。
func Flush() {
	w := activeLog.Load()
	if w == nil {
		return
	}
	w.flush()
}

// FlushBuffer 排空异步日志队列并刷入 OS 缓冲，不做 fsync，避免查询接口被磁盘同步阻塞。
func FlushBuffer() {
	w := activeLog.Load()
	if w == nil {
		return
	}
	w.flushBuf()
}

// ActiveLogPath 返回当前正在写入的日志文件路径；尚未启动时返回空字符串。
func ActiveLogPath() string {
	w := activeLog.Load()
	if w == nil {
		return ""
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.dir == "" || w.day == "" {
		return ""
	}
	return filepath.Join(w.dir, "rocket-"+w.day+".log")
}

func (d *dailyFile) flush() {
	ack := make(chan struct{})
	select {
	case d.flushReq <- ack:
		select {
		case <-ack:
		case <-time.After(2 * time.Second):
		}
	case <-time.After(2 * time.Second):
	}
}

func (d *dailyFile) flushBuf() {
	ack := make(chan struct{})
	select {
	case d.flushBufReq <- ack:
		select {
		case <-ack:
		case <-time.After(500 * time.Millisecond):
		}
	case <-time.After(500 * time.Millisecond):
	}
}

// Recover 放在协程 defer 里：记下 panic 与堆栈，不让一条连接拖垮整个进程。
func Recover(where string) {
	if r := recover(); r != nil {
		log.Printf("panic %s: %v\n%s", where, r, debug.Stack())
		Flush()
	}
}

// LimitedPrintf is opt-in for noisy connection events; file output never classifies text.
func LimitedPrintf(key, format string, args ...any) {
	repeats.Lock()
	item, exists := repeats.entries[key]
	now := time.Now()
	if exists && now.Sub(item.at) < repeatWindow {
		item.skipped++
		repeats.entries[key] = item
		repeats.Unlock()
		Suppressed.Add(1)
		return
	}
	if len(repeats.entries) >= repeatCap {
		for k, v := range repeats.entries {
			if now.Sub(v.at) >= repeatWindow {
				delete(repeats.entries, k)
			}
		}
		if len(repeats.entries) >= repeatCap {
			clear(repeats.entries)
		}
	}
	repeats.entries[key] = repeatEntry{at: now}
	repeats.Unlock()
	if item.skipped > 0 {
		format += " suppressed_duplicates=%d"
		args = append(args, item.skipped)
	}
	log.Printf(format, args...)
}

// Write 非阻塞拷贝入队，避免磁盘 I/O 抖动堵住转发与 DNS 协程。
func (d *dailyFile) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	msg := make([]byte, len(p))
	copy(msg, p)
	select {
	case d.queue <- msg:
	default:
		Dropped.Add(1)
	}
	return len(p), nil
}

func (d *dailyFile) flushBufOnly() {
	d.mu.Lock()
	if d.bw != nil {
		_ = d.bw.Flush()
	}
	d.mu.Unlock()
}

func (d *dailyFile) flushAndSync() {
	d.mu.Lock()
	if d.bw != nil {
		_ = d.bw.Flush()
	}
	if d.f != nil {
		_ = d.f.Sync()
	}
	d.mu.Unlock()
}

func (d *dailyFile) writeSync(p []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	if now.Unix() >= d.nextMidnightUnix {
		if err := d.open(now); err != nil {
			return
		}
	}
	if d.size >= maxBytes {
		if d.bw != nil {
			_ = d.bw.Flush()
		}
		// Release the runtime duplicate before rotating on Windows. If rename fails
		// (e.g. a second process has the log open), reopen the same file and keep logging.
		_ = debug.SetCrashOutput(nil, debug.CrashOptions{})
		if d.f != nil {
			_ = d.f.Close()
		}
		path := filepath.Join(d.dir, "rocket-"+d.day+".log")
		_ = os.Remove(path + ".2")
		_ = os.Rename(path+".1", path+".2")
		_ = os.Rename(path, path+".1")
		if err := d.open(now); err != nil {
			return
		}
	}
	if d.bw == nil {
		return
	}
	n, err := d.bw.Write(p)
	if err == nil {
		d.size += int64(n)
	}
}

func (d *dailyFile) open(now time.Time) error {
	day := now.Format(dayFmt)
	logPath := filepath.Join(d.dir, "rocket-"+day+".log")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	rvstore.EnsureUserOwned(logPath)
	// 运行时致命错误（未兜住的 panic、并发写 map）绕过 log，只能靠这里写进文件。
	_ = debug.SetCrashOutput(f, debug.CrashOptions{})
	if d.bw != nil {
		_ = d.bw.Flush()
	}
	if d.f != nil {
		_ = d.f.Close()
	}
	d.f = f
	d.bw = bufio.NewWriterSize(f, logBufSize)
	d.day = day
	d.size = 0
	y, m, dd := now.Date()
	d.nextMidnightUnix = time.Date(y, m, dd+1, 0, 0, 0, 0, now.Location()).Unix()
	if st, err := f.Stat(); err == nil {
		d.size = st.Size()
	}
	purge(d.dir, day)
	return nil
}

func purge(dir, today string) {
	t, err := time.Parse(dayFmt, today)
	if err != nil {
		return
	}
	cut := t.AddDate(0, 0, -keepDays).Format(dayFmt)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "rocket-") || (!strings.HasSuffix(name, ".log") && !strings.HasSuffix(name, ".log.1") && !strings.HasSuffix(name, ".log.2")) {
			continue
		}
		if day := strings.SplitN(strings.TrimPrefix(name, "rocket-"), ".log", 2)[0]; day < cut {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
}

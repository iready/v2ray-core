package localadmin

import (
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/v2fly/v2ray-core/v5/main/z/rvstore"
)

type timeoutNetError struct{}

func (timeoutNetError) Error() string   { return "i/o timeout" }
func (timeoutNetError) Timeout() bool   { return true }
func (timeoutNetError) Temporary() bool { return true }

func withInstanceStubs(t *testing.T, aliveFn func(int) (bool, error), dialFn func(string, time.Duration) (net.Conn, error)) {
	t.Helper()
	origAlive := existingInstanceProcessAlive
	origDial := existingInstanceDial
	existingInstanceProcessAlive = aliveFn
	existingInstanceDial = dialFn
	t.Cleanup(func() {
		existingInstanceProcessAlive = origAlive
		existingInstanceDial = origDial
	})
}

func TestExistingInstance(t *testing.T) {
	t.Run("self pid returns false", func(t *testing.T) {
		_, _, ok := ExistingInstance(rvstore.Runtime{PID: os.Getpid(), AdminPort: 19527}, 19527)
		if ok {
			t.Fatal("expected false for self pid")
		}
	})

	t.Run("dead pid returns false", func(t *testing.T) {
		withInstanceStubs(t,
			func(int) (bool, error) { return false, nil },
			func(string, time.Duration) (net.Conn, error) {
				t.Fatal("dial should not be called for dead pid")
				return nil, nil
			},
		)
		_, _, ok := ExistingInstance(rvstore.Runtime{PID: 99999, AdminPort: 19527}, 19527)
		if ok {
			t.Fatal("expected false for dead pid")
		}
	})

	t.Run("alive pid and listening port returns true", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c2.Close()
		withInstanceStubs(t,
			func(int) (bool, error) { return true, nil },
			func(addr string, timeout time.Duration) (net.Conn, error) {
				if addr != "127.0.0.1:19527" {
					t.Fatalf("unexpected addr %q", addr)
				}
				if timeout != existingInstanceDialTimeout {
					t.Fatalf("unexpected timeout %v", timeout)
				}
				return c1, nil
			},
		)
		pid, port, ok := ExistingInstance(rvstore.Runtime{PID: 12345, AdminPort: 19527}, 19527)
		if !ok || pid != 12345 || port != 19527 {
			t.Fatalf("got (%d, %d, %v), want (12345, 19527, true)", pid, port, ok)
		}
	})

	t.Run("alive pid and connection refused returns false", func(t *testing.T) {
		withInstanceStubs(t,
			func(int) (bool, error) { return true, nil },
			func(string, time.Duration) (net.Conn, error) {
				return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connect: connection refused")}
			},
		)
		_, _, ok := ExistingInstance(rvstore.Runtime{PID: 12345, AdminPort: 19527}, 19527)
		if ok {
			t.Fatal("expected false on connection refused")
		}
	})

	t.Run("alive pid and ECONNREFUSED returns false", func(t *testing.T) {
		withInstanceStubs(t,
			func(int) (bool, error) { return true, nil },
			func(string, time.Duration) (net.Conn, error) {
				return nil, syscall.ECONNREFUSED
			},
		)
		_, _, ok := ExistingInstance(rvstore.Runtime{PID: 12345, AdminPort: 19527}, 19527)
		if ok {
			t.Fatal("expected false on ECONNREFUSED")
		}
	})

	t.Run("alive pid and dial timeout conservatively returns true", func(t *testing.T) {
		withInstanceStubs(t,
			func(int) (bool, error) { return true, nil },
			func(string, time.Duration) (net.Conn, error) {
				return nil, timeoutNetError{}
			},
		)
		pid, port, ok := ExistingInstance(rvstore.Runtime{PID: 12345, AdminPort: 0}, 19527)
		if !ok || pid != 12345 || port != 19527 {
			t.Fatalf("got (%d, %d, %v), want (12345, 19527, true)", pid, port, ok)
		}
	})
}

package singtun

import (
	"context"
	"fmt"

	"github.com/sagernet/sing/common/logger"
	"github.com/v2fly/v2ray-core/v5/main/z/applog"
)

type nopLogger struct{}

func (nopLogger) Trace(args ...any)                             {}
func (nopLogger) Debug(args ...any)                             {}
func (nopLogger) Info(args ...any)                              {}
func (nopLogger) Warn(args ...any)                              {}
func (nopLogger) Error(args ...any)                             {}
func (nopLogger) Fatal(args ...any)                             {}
func (nopLogger) Panic(args ...any)                             {}
func (nopLogger) TraceContext(ctx context.Context, args ...any) {}
func (nopLogger) DebugContext(ctx context.Context, args ...any) {}
func (nopLogger) InfoContext(ctx context.Context, args ...any)  {}
func (nopLogger) WarnContext(ctx context.Context, args ...any)  {}
func (nopLogger) ErrorContext(ctx context.Context, args ...any) {}
func (nopLogger) FatalContext(ctx context.Context, args ...any) {}
func (nopLogger) PanicContext(ctx context.Context, args ...any) {}

var _ logger.ContextLogger = nopLogger{}

// monitorLogger forwards interface/network monitor warnings and errors to applog so
// transient route-change failures are not silently swallowed.
type monitorLogger struct {
	nopLogger
}

func (monitorLogger) Warn(args ...any) {
	msg := fmt.Sprint(args...)
	applog.LimitedPrintf("iface_mon_warn:"+msg, "iface monitor warn: %s", msg)
}

func (monitorLogger) Error(args ...any) {
	msg := fmt.Sprint(args...)
	applog.LimitedPrintf("iface_mon_err:"+msg, "iface monitor error: %s", msg)
}

func (l monitorLogger) WarnContext(_ context.Context, args ...any)  { l.Warn(args...) }
func (l monitorLogger) ErrorContext(_ context.Context, args ...any) { l.Error(args...) }

var _ logger.ContextLogger = monitorLogger{}

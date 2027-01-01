//go:build !darwin

package tunctl

import (
	"context"
	"time"
)

func StartWakeWatch(_ context.Context, _ func(slept time.Duration)) {}

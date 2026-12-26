//go:build !with_gvisor

package singtun

import (
	"fmt"

	stun "github.com/sagernet/sing-tun"
)

func newExternalGVisorStack(_ stun.StackOptions) (stun.Stack, error) {
	return nil, fmt.Errorf("gVisor stack is not built in")
}

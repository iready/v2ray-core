//go:build windows

package rocket

import "os/exec"

func applyNonRootCredential(*exec.Cmd) {}

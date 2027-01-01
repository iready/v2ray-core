//go:build !darwin || !cgo

package menubar

import "fmt"

func Run(adminPort int) error {
	return fmt.Errorf("menubar is only supported on macOS cgo builds")
}

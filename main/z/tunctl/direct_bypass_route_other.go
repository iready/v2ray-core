//go:build !darwin

package tunctl

func ensureDirectBypassRoute(network, address string) {}

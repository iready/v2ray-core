//go:build !darwin && !windows

package tunctl

func startGatewayWatch() {}

func stopGatewayWatch() {}

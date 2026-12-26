//go:build !linux

package main

import "errors"

func requestTunFD(abstractName string) (int, error) {
	return -1, errors.New("requestTunFD is only supported on linux")
}

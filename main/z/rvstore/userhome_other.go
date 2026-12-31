//go:build windows

package rvstore

func statOwnerIDs(string) (int, int, bool) { return 0, 0, false }

// EnsureUserOwned Windows 不使用 POSIX chown。
func EnsureUserOwned(string) {}

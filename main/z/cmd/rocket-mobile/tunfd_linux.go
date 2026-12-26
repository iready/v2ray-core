//go:build linux

package main

import (
	"fmt"
	"net"
	"strings"
	"syscall"
	"time"
)

func requestTunFD(abstractName string) (int, error) {
	name := strings.TrimPrefix(strings.TrimSpace(abstractName), "@")
	if name == "" {
		return -1, fmt.Errorf("empty tun socket name")
	}
	addr := &net.UnixAddr{Name: "@" + name, Net: "unix"}
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.Dial("unix", addr.Name)
	if err != nil {
		return -1, fmt.Errorf("dial tun socket @%s: %w", name, err)
	}
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		_ = conn.Close()
		return -1, fmt.Errorf("tun socket @%s returned unexpected conn type %T", name, conn)
	}
	defer unixConn.Close()

	_ = unixConn.SetDeadline(time.Now().Add(3 * time.Second))

	var buf [16]byte
	oob := make([]byte, syscall.CmsgSpace(4))
	_, oobn, _, _, err := unixConn.ReadMsgUnix(buf[:], oob[:])
	if err != nil {
		return -1, fmt.Errorf("read tun fd from @%s: %w", name, err)
	}
	msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return -1, fmt.Errorf("parse control message from @%s: %w", name, err)
	}
	var fds []int
	for _, msg := range msgs {
		parsed, err := syscall.ParseUnixRights(&msg)
		if err != nil {
			continue
		}
		fds = append(fds, parsed...)
	}
	if len(fds) == 0 {
		return -1, fmt.Errorf("no file descriptor received from @%s", name)
	}
	for _, extra := range fds[1:] {
		_ = syscall.Close(extra)
	}
	fd := fds[0]
	syscall.CloseOnExec(fd)
	return fd, nil
}

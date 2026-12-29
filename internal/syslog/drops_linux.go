package syslog

import (
	"encoding/binary"
	"net"
	"syscall"
)

// countDrops asks the kernel to send the number of datagrams that it had to drop
// along with each one that it delivers.
func countDrops(conn *net.UDPConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var failed error
	if err := raw.Control(func(fd uintptr) {
		failed = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RXQ_OVFL, 1)
	}); err != nil {
		return err
	}
	return failed
}

// drops returns the number of datagrams dropped since the socket was opened, if the
// kernel has sent it. It sends nothing as long as that is 0.
func drops(control []byte) (uint32, bool) {
	messages, err := syscall.ParseSocketControlMessage(control)
	if err != nil {
		return 0, false
	}
	for _, m := range messages {
		if m.Header.Level == syscall.SOL_SOCKET && m.Header.Type == syscall.SO_RXQ_OVFL && len(m.Data) >= 4 {
			return binary.NativeEndian.Uint32(m.Data), true
		}
	}
	return 0, false
}

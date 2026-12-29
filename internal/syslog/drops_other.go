//go:build !linux

package syslog

import (
	"errors"
	"net"
)

func countDrops(*net.UDPConn) error {
	return errors.New("this operating system doesn't tell")
}

func drops([]byte) (uint32, bool) { return 0, false }

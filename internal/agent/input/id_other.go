//go:build !windows

package input

import (
	"fmt"
	"os"
	"syscall"

	"sentrix/internal/agent/buffer"
)

func openShared(path string) (*os.File, error) {
	return os.Open(path) //nolint:gosec // the operator chooses the log files
}

func openID(f *os.File, info os.FileInfo) (buffer.FileID, error) { return pathID(f.Name(), info) }

func pathID(path string, info os.FileInfo) (buffer.FileID, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return buffer.FileID{}, fmt.Errorf("no inode number for %s", path)
	}
	return buffer.FileID{Device: uint64(st.Dev), Inode: st.Ino}, nil //nolint:unconvert // Dev has another type on some systems
}

package input

import (
	"os"
	"syscall"

	"sentrix/internal/agent/buffer"
)

// openShared lets other programs rename and delete the file while it is open,
// which os.Open doesn't. Otherwise the agent would block log rotation.
func openShared(path string) (*os.File, error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

func openID(f *os.File, _ os.FileInfo) (buffer.FileID, error) {
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info); err != nil {
		return buffer.FileID{}, &os.PathError{Op: "identify", Path: f.Name(), Err: err}
	}
	return buffer.FileID{
		Device: uint64(info.VolumeSerialNumber),
		Inode:  uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow),
	}, nil
}

func pathID(path string, info os.FileInfo) (buffer.FileID, error) {
	f, err := openShared(path)
	if err != nil {
		return buffer.FileID{}, err
	}
	defer f.Close() //nolint:errcheck // read-only file
	return openID(f, info)
}

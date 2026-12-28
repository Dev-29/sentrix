// Package buildinfo describes the running binary.
package buildinfo

import (
	"fmt"
	"runtime"
	"runtime/debug"
)

// String returns one line with the program name, version, Go version and platform.
// The Go toolchain derives the version from the git commit at build time.
func String(program string) string {
	version := "(devel)"
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		version = info.Main.Version
	}
	return fmt.Sprintf("%s %s %s %s/%s", program, version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

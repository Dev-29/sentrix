//go:build !windows

package main

import (
	"context"
	"io"
)

// asService does nothing: only Windows treats services differently.
func asService(func(ctx context.Context, messages io.Writer) int) (code int, ok bool) {
	return 0, false
}

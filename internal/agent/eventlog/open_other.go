//go:build !windows

package eventlog

import "errors"

// Open fails, because only Windows has an event log.
func Open(string) (Log, error) { return nil, errors.New("the Windows Event Log needs Windows") }

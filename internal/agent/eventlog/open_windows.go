package eventlog

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// golang.org/x/sys has no functions for reading the event log. These are described at
// https://learn.microsoft.com/windows/win32/api/winevt/.
var (
	wevtapi        = windows.NewLazySystemDLL("wevtapi.dll")
	evtSubscribe   = wevtapi.NewProc("EvtSubscribe")
	evtQuery       = wevtapi.NewProc("EvtQuery")
	evtNext        = wevtapi.NewProc("EvtNext")
	evtRender      = wevtapi.NewProc("EvtRender")
	evtCreateMark  = wevtapi.NewProc("EvtCreateBookmark")
	evtUpdateMark  = wevtapi.NewProc("EvtUpdateBookmark")
	evtCloseHandle = wevtapi.NewProc("EvtClose")
)

const (
	startAtOldest      = 2
	startAfterBookmark = 3
	strict             = 0x10000 // fail if the event of the bookmark is gone

	queryChannel = 0x1
	queryForward = 0x100
	queryReverse = 0x200

	renderXML      = 1
	renderBookmark = 2

	batchSize = 64
	// How long to wait for the signal before looking anyway, which also limits how long
	// it takes to stop.
	waitMillis = 500
	nextMillis = 1000
)

type evtHandle uintptr

func (h evtHandle) close() { _, _, _ = evtCloseHandle.Call(uintptr(h)) }

type channel struct{ path *uint16 }

// Open returns the channel with the given name. Whether it exists shows when it is read.
func Open(name string) (Log, error) {
	path, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, fmt.Errorf("the channel name: %w", err)
	}
	return channel{path}, nil
}

// Find implements Log.
func (c channel) Find(query string, newest bool) (*Event, error) {
	runtime.LockOSThread() // Windows wants a result to be read by the thread that asked
	defer runtime.UnlockOSThread()
	xpath, err := windows.UTF16PtrFromString(query)
	if err != nil {
		return nil, err
	}
	flags := uintptr(queryChannel | queryForward)
	if newest {
		flags = queryChannel | queryReverse
	}
	set, _, err := evtQuery.Call(0, uintptr(unsafe.Pointer(c.path)), uintptr(unsafe.Pointer(xpath)), flags)
	if set == 0 {
		if errors.Is(err, windows.ERROR_EVT_CHANNEL_NOT_FOUND) {
			return nil, errors.New("there is no channel with this name")
		}
		return nil, fmt.Errorf("search the channel: %w", err)
	}
	defer evtHandle(set).close()
	r, err := newRenderer()
	if err != nil {
		return nil, err
	}
	defer r.mark.close()

	var unreadable error
	for events := make([]evtHandle, 1); ; {
		_, err := next(evtHandle(set), events, windows.INFINITE)
		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			return nil, unreadable
		}
		if err != nil {
			return nil, fmt.Errorf("read what the search found: %w", err)
		}
		event, err := r.event(events[0])
		events[0].close()
		if err == nil {
			return &event, nil
		}
		unreadable = err
	}
}

// Read implements Log.
func (c channel) Read(ctx context.Context, bookmark string, handle func(Event)) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	signal, err := windows.CreateEvent(nil, 1, 1, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(signal) //nolint:errcheck // nothing depends on it

	var after evtHandle
	flags := uintptr(startAtOldest)
	if bookmark != "" {
		if after, err = newBookmark(bookmark); err != nil {
			return err
		}
		defer after.close()
		flags = startAfterBookmark | strict
	}
	set, _, err := evtSubscribe.Call(0, uintptr(signal), uintptr(unsafe.Pointer(c.path)), 0, uintptr(after), 0, 0, flags)
	if set == 0 {
		return fmt.Errorf("subscribe to the channel: %w", err)
	}
	defer evtHandle(set).close()
	r, err := newRenderer()
	if err != nil {
		return err
	}
	defer r.mark.close()

	events := make([]evtHandle, batchSize)
	for ctx.Err() == nil {
		if _, err := windows.WaitForSingleObject(signal, waitMillis); err != nil {
			return fmt.Errorf("wait for events: %w", err)
		}
		// Reset before reading: what is written from now on sets the signal again.
		if err := windows.ResetEvent(signal); err != nil {
			return fmt.Errorf("wait for events: %w", err)
		}
		for ctx.Err() == nil {
			n, err := next(evtHandle(set), events, nextMillis)
			if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) || errors.Is(err, windows.ERROR_TIMEOUT) ||
				errors.Is(err, windows.ERROR_INVALID_OPERATION) { // a subscription can also say this if there is nothing new
				break
			}
			if err != nil {
				return fmt.Errorf("read the channel: %w", err)
			}
			for _, h := range events[:n] {
				event, err := r.event(h)
				h.close()
				if err != nil {
					event = Event{} // counts as missing, because trying again wouldn't help
				}
				handle(event)
			}
		}
	}
	return ctx.Err()
}

// next fills events and returns how many there were, at least one.
func next(set evtHandle, events []evtHandle, timeoutMillis uint32) (int, error) {
	var n uint32
	ok, _, err := evtNext.Call(uintptr(set), uintptr(len(events)), uintptr(unsafe.Pointer(&events[0])), uintptr(timeoutMillis), 0, uintptr(unsafe.Pointer(&n)))
	if ok == 0 {
		return 0, err
	}
	return int(n), nil
}

// newBookmark makes a bookmark from its XML, or an empty one.
func newBookmark(xml string) (evtHandle, error) {
	var text *uint16
	if xml != "" {
		var err error
		if text, err = windows.UTF16PtrFromString(xml); err != nil {
			return 0, err
		}
	}
	mark, _, err := evtCreateMark.Call(uintptr(unsafe.Pointer(text)))
	if mark == 0 {
		return 0, fmt.Errorf("make a bookmark: %w", err)
	}
	return evtHandle(mark), nil
}

// renderer turns events into text.
type renderer struct {
	mark evtHandle
	buf  []uint16
}

func newRenderer() (*renderer, error) {
	mark, err := newBookmark("")
	return &renderer{mark: mark, buf: make([]uint16, 16<<10)}, err
}

func (r *renderer) event(h evtHandle) (Event, error) {
	xml, err := r.text(h, renderXML)
	if err != nil {
		return Event{}, err
	}
	if ok, _, err := evtUpdateMark.Call(uintptr(r.mark), uintptr(h)); ok == 0 {
		return Event{}, fmt.Errorf("move the bookmark: %w", err)
	}
	bookmark, err := r.text(r.mark, renderBookmark)
	if err != nil {
		return Event{}, err
	}
	return NewEvent(xml, bookmark), nil
}

func (r *renderer) text(h evtHandle, flags uintptr) (string, error) {
	for {
		var used, properties uint32 // used is in bytes
		ok, _, err := evtRender.Call(0, uintptr(h), flags, uintptr(len(r.buf)*2), uintptr(unsafe.Pointer(&r.buf[0])),
			uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&properties)))
		if ok != 0 {
			return windows.UTF16ToString(r.buf[:min(int(used+1)/2, len(r.buf))]), nil
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) || int(used) <= len(r.buf)*2 {
			return "", fmt.Errorf("render: %w", err)
		}
		r.buf = make([]uint16, used/2+1)
	}
}

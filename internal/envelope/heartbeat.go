package envelope

import (
	"encoding/json/v2"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

const maxHeartbeat = 4 << 10

// Heartbeat is what an agent reports about itself every 30 seconds. The agent
// ID comes from its certificate, as for events.
type Heartbeat struct {
	Version        string    `json:"version"`
	HostName       string    `json:"host_name"`
	BufferBytes    int64     `json:"buffer_bytes"`
	BufferMaxBytes int64     `json:"buffer_max_bytes"`
	LastEventAt    time.Time `json:"last_event_at,omitzero"` // zero before the first event
}

var printable = regexp.MustCompile(`^[\x20-\x7e]{1,64}$`)

// DecodeHeartbeat reads and validates a heartbeat from an untrusted client.
// Errors wrap ErrMalformed.
func DecodeHeartbeat(body io.Reader) (Heartbeat, error) {
	var h Heartbeat
	if err := json.UnmarshalRead(io.LimitReader(body, maxHeartbeat), &h); err != nil {
		return Heartbeat{}, fmt.Errorf("%w: not a valid heartbeat", ErrMalformed)
	}
	switch {
	case !printable.MatchString(h.Version):
		return Heartbeat{}, fmt.Errorf("%w: version must have 1 to 64 printable ASCII characters", ErrMalformed)
	case h.HostName == "" || len(h.HostName) > maxHostName || strings.ContainsRune(h.HostName, 0):
		return Heartbeat{}, fmt.Errorf("%w: host_name must have 1 to %d bytes", ErrMalformed, maxHostName)
	case h.BufferBytes < 0 || h.BufferMaxBytes < 0:
		return Heartbeat{}, fmt.Errorf("%w: sizes can't be negative", ErrMalformed)
	case !h.LastEventAt.IsZero() && (h.LastEventAt.Year() < 1970 || h.LastEventAt.Year() > 9999):
		return Heartbeat{}, fmt.Errorf("%w: last_event_at is out of range", ErrMalformed)
	}
	return h, nil
}

package envelope

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"time"
	"unicode/utf8"
)

// Limits of the ingest API.
const (
	MaxRaw          = 256 << 10
	MaxBatchEvents  = 1000
	MaxCompressed   = 2 << 20
	MaxDecompressed = 16 << 20

	maxHostName = 255
)

// Envelope is one log record as the agent sends it.
type Envelope struct {
	EventID     string
	SourceType  string
	SourceID    string
	HostName    string
	Timezone    string
	CollectedAt time.Time
	Truncated   bool
	Raw         []byte // exactly the bytes the source held
}

// Received is an envelope that the server accepted from an agent or by syslog. The
// envelope is nested, so nothing in it can overwrite the fields the server adds.
type Received struct {
	AgentID    string     `json:"agent_id"`
	ReceivedAt time.Time  `json:"received_at"`
	Sender     netip.Addr `json:"sender,omitzero"` // the address that sent it by syslog
	Envelope   Envelope   `json:"envelope"`
}

// Accept returns an envelope as the server stores it. It makes the ID depend on the
// agent and on the content too. The database keeps only the newest of the events with
// the same ID, so whoever controls an agent could otherwise replace stored events with
// changed ones. An event that is only delivered again still gets the same ID.
func Accept(agentID string, at time.Time, e Envelope) Received {
	e.EventID = eventID([]byte(agentID), []byte(e.EventID), e.Raw)
	return Received{AgentID: agentID, ReceivedAt: at, Envelope: e}
}

// wire is the JSON form. JSON strings can't hold arbitrary bytes, so a record
// that isn't valid UTF-8 travels in raw_base64 instead of raw.
type wire struct {
	EventID     string    `json:"event_id"`
	SourceType  string    `json:"source_type"`
	SourceID    string    `json:"source_id"`
	HostName    string    `json:"host_name"`
	Timezone    string    `json:"timezone"`
	CollectedAt time.Time `json:"collected_at"`
	Truncated   bool      `json:"truncated"`
	Raw         *string   `json:"raw,omitzero"`
	RawBase64   *[]byte   `json:"raw_base64,omitzero"`
}

// MarshalJSONTo implements json.MarshalerTo.
func (e Envelope) MarshalJSONTo(enc *jsontext.Encoder) error {
	w := wire{
		EventID: e.EventID, SourceType: e.SourceType, SourceID: e.SourceID, HostName: e.HostName,
		Timezone: e.Timezone, CollectedAt: e.CollectedAt, Truncated: e.Truncated,
	}
	if needsBase64(e.Raw) {
		w.RawBase64 = &e.Raw
	} else {
		s := string(e.Raw)
		w.Raw = &s
	}
	return json.MarshalEncode(enc, w)
}

// UnmarshalJSONFrom implements json.UnmarshalerFrom. Unknown members, such as a
// forged agent_id, are ignored.
func (e *Envelope) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	var w wire
	if err := json.UnmarshalDecode(dec, &w); err != nil {
		return err
	}
	*e = Envelope{
		EventID: w.EventID, SourceType: w.SourceType, SourceID: w.SourceID, HostName: w.HostName,
		Timezone: w.Timezone, CollectedAt: w.CollectedAt, Truncated: w.Truncated,
	}
	switch {
	case w.Raw != nil && w.RawBase64 == nil:
		e.Raw = []byte(*w.Raw)
	case w.Raw == nil && w.RawBase64 != nil:
		e.Raw = *w.RawBase64
	default:
		return errors.New("need exactly one of raw and raw_base64")
	}
	return nil
}

// needsBase64 reports whether raw can't travel as a JSON string, or would more
// than double in size: each control character takes 6 bytes when escaped, which
// could push a legal event past the queue's 1 MB message limit.
func needsBase64(raw []byte) bool {
	extra := 0
	for _, b := range raw {
		switch {
		case b == '"' || b == '\\' || b == '\n' || b == '\r' || b == '\t' || b == '\b' || b == '\f':
			extra++
		case b < 0x20:
			extra += 5
		}
	}
	return extra > len(raw) || !utf8.Valid(raw)
}

// Validate checks an envelope that arrived from the network.
func (e *Envelope) Validate() error {
	if len(e.Raw) > MaxRaw {
		return fmt.Errorf("%w: raw is over %d bytes", ErrTooLarge, MaxRaw)
	}
	if id, err := hex.DecodeString(e.EventID); err != nil || len(id) != sha256.Size {
		return fmt.Errorf("%w: event_id is not a sha256 in hex", ErrMalformed)
	}
	if e.CollectedAt.IsZero() {
		return fmt.Errorf("%w: collected_at is missing", ErrMalformed)
	}
	for _, f := range []struct {
		name, value string
		limit       int
	}{
		{"source_type", e.SourceType, 64},
		{"source_id", e.SourceID, 4096},
		{"host_name", e.HostName, maxHostName},
		{"timezone", e.Timezone, 64},
	} {
		if f.value == "" || len(f.value) > f.limit {
			return fmt.Errorf("%w: %s must have 1 to %d bytes", ErrMalformed, f.name, f.limit)
		}
	}
	return nil
}

// FileEventID returns the ID of a record read from a file. The same bytes at the
// same place in the same file always give the same ID.
func FileEventID(agentID, sourceID, generationID string, offset int64, raw []byte) string {
	at := binary.BigEndian.AppendUint64(nil, uint64(offset)) //nolint:gosec // offsets are never negative
	return eventID([]byte(agentID), []byte(sourceID), []byte(generationID), at, raw)
}

// RecordEventID returns the ID of a record from a log that names its records
// itself, such as the journal of systemd with its cursors.
func RecordEventID(agentID, sourceID, generationID, record string) string {
	return eventID([]byte(agentID), []byte(sourceID), []byte(generationID), []byte(record))
}

// eventID prefixes each part with its length, so two different sets of parts
// can't run together.
func eventID(parts ...[]byte) string {
	h := sha256.New()
	for _, b := range parts {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil))
}

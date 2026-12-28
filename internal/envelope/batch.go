package envelope

import (
	"bufio"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"

	"github.com/klauspost/compress/zstd"
)

// Errors that tell the agent to split the batch and retry.
var (
	ErrMalformed = errors.New("malformed batch")
	ErrTooLarge  = errors.New("batch too large")
)

const maxWindow = 8 << 20 // the largest window the encoder below uses

// EncodeBatch returns events as zstd-compressed NDJSON.
func EncodeBatch(events []Envelope) ([]byte, error) {
	var lines []byte
	for i := range events {
		line, err := json.Marshal(events[i])
		if err != nil {
			return nil, fmt.Errorf("encode event %d: %w", i, err)
		}
		lines = append(append(lines, line...), '\n')
	}
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1), zstd.WithWindowSize(maxWindow))
	if err != nil {
		return nil, err
	}
	defer enc.Close() //nolint:errcheck // nothing is streamed
	return enc.EncodeAll(lines, nil), nil
}

// DecodeBatch reads and validates a compressed batch from an untrusted client.
// It enforces the size limits while streaming, so a small body that expands
// hugely can't exhaust memory. Errors wrap ErrMalformed or ErrTooLarge and never
// contain log content.
func DecodeBatch(body io.Reader) ([]Envelope, error) {
	dec, err := zstd.NewReader(body, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(maxWindow))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	defer dec.Close()

	limited := &io.LimitedReader{R: dec, N: MaxDecompressed + 1}
	lines := bufio.NewReader(limited)
	var events []Envelope
	for {
		line, err := lines.ReadBytes('\n')
		if limited.N <= 0 {
			return nil, fmt.Errorf("%w: over %d bytes after decompression", ErrTooLarge, MaxDecompressed)
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
		}
		if len(line) > 0 {
			if len(events) == MaxBatchEvents {
				return nil, fmt.Errorf("%w: over %d events", ErrTooLarge, MaxBatchEvents)
			}
			var e Envelope
			if json.Unmarshal(line, &e) != nil {
				return nil, fmt.Errorf("%w: event %d is not a valid envelope", ErrMalformed, len(events))
			}
			if err := e.Validate(); err != nil {
				return nil, fmt.Errorf("event %d: %w", len(events), err)
			}
			events = append(events, e)
		}
		if err != nil { // io.EOF
			break
		}
	}
	if len(events) == 0 {
		return nil, fmt.Errorf("%w: no events", ErrMalformed)
	}
	return events, nil
}

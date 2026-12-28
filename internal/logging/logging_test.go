package logging

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestNewFiltersByLevel(t *testing.T) {
	var buf bytes.Buffer
	log, err := New(&buf, "warn")
	if err != nil {
		t.Fatal(err)
	}
	log.Info("hidden")
	log.Warn("shown", "key", "value")

	var entry map[string]any
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatalf("want exactly one JSON line, got %q: %v", buf.String(), err)
	}
	if entry["msg"] != "shown" || entry["key"] != "value" {
		t.Errorf("unexpected entry: %v", entry)
	}
}

func TestNewRejectsUnknownLevel(t *testing.T) {
	if _, err := New(&bytes.Buffer{}, "loud"); err == nil {
		t.Fatal("want an error for an unknown level")
	}
}

// A hostile value must not be able to forge a second log line or send a
// terminal escape sequence.
func TestHostileValueStaysOnOneLine(t *testing.T) {
	var buf bytes.Buffer
	log, err := New(&buf, "info")
	if err != nil {
		t.Fatal(err)
	}
	log.Info("event", "value", "a\n{\"msg\":\"forged\"}\x1b[2J")

	if n := strings.Count(buf.String(), "\n"); n != 1 {
		t.Errorf("want 1 line, got %d: %q", n, buf.String())
	}
	if strings.Contains(buf.String(), "\x1b") {
		t.Errorf("escape character was not escaped: %q", buf.String())
	}
}

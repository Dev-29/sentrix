package envelope

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

func sample(raw string) Envelope {
	return Envelope{
		EventID:    FileEventID("a", "/var/log/auth.log", "gen", 0, []byte(raw)),
		SourceType: "linux.auth", SourceID: "/var/log/auth.log", HostName: "web01", Timezone: "Asia/Dubai",
		CollectedAt: time.Date(2026, 12, 28, 16, 41, 8, 120e6, time.UTC), Raw: []byte(raw),
	}
}

// Invariant 3. The constant pins the algorithm: changing it would make every
// agent resend old lines under new IDs.
func TestFileEventIDIsStable(t *testing.T) {
	const want = "32369d44accae823b8d8256fd206df0efe7098b7575a53062f088cc07b3addbc"
	got := FileEventID("agent-1", "/var/log/auth.log", "3f0e7f0c-8f53-4c55-9f5e-0a1b2c3d4e5f", 4096, []byte("hello"))
	if got != want {
		t.Errorf("event ID = %s, want %s", got, want)
	}
}

func TestFileEventIDSeparatesParts(t *testing.T) {
	base := FileEventID("ab", "c", "g", 1, []byte("x"))
	for name, other := range map[string]string{
		"shifted boundary": FileEventID("a", "bc", "g", 1, []byte("x")),
		"offset":           FileEventID("ab", "c", "g", 2, []byte("x")),
		"generation":       FileEventID("ab", "c", "h", 1, []byte("x")),
		"raw":              FileEventID("ab", "c", "g", 1, []byte("y")),
	} {
		if other == base {
			t.Errorf("%s: IDs collide", name)
		}
	}
}

func TestRecordEventID(t *testing.T) {
	const want = "3901dd90332e518b9d388647d9c79a7719001d7f8320c56587b83548b1db0526"
	base := RecordEventID("agent-1", "journald", "g", "s=1;i=2")
	if base != want {
		t.Errorf("event ID = %s, want %s", base, want)
	}
	for name, other := range map[string]string{
		"agent":            RecordEventID("agent-2", "journald", "g", "s=1;i=2"),
		"generation":       RecordEventID("agent-1", "journald", "h", "s=1;i=2"),
		"record":           RecordEventID("agent-1", "journald", "g", "s=1;i=3"),
		"shifted boundary": RecordEventID("agent-1", "journald", "gs", "=1;i=2"),
	} {
		if other == base {
			t.Errorf("%s: IDs collide", name)
		}
	}
}

// Invariant 5: whatever bytes the log held must come out unchanged.
func TestBatchKeepsRawBytes(t *testing.T) {
	raws := []string{
		"plain", "", `quotes " and \ backslash`, "<script>&amp;", "tab\tand\rreturn", "nul\x00byte",
		"\x1b[31mred\x1b[0m", "latin1 \xe9\xff", "\xef\xbf\xbd real replacement character", "emoji 🔐 \u2028 sep",
		strings.Repeat("\x01", MaxRaw), strings.Repeat("\xff", MaxRaw), strings.Repeat(`"`, MaxRaw),
	}
	var in []Envelope
	for _, r := range raws {
		in = append(in, sample(r))
	}
	body, err := EncodeBatch(in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := DecodeBatch(bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != len(in) {
		t.Fatalf("got %d events, want %d", len(out), len(in))
	}
	for i := range in {
		if !bytes.Equal(in[i].Raw, out[i].Raw) {
			t.Errorf("raw %d changed: %.40q became %.40q", i, in[i].Raw, out[i].Raw)
		}
		if !in[i].CollectedAt.Equal(out[i].CollectedAt) || in[i].EventID != out[i].EventID {
			t.Errorf("metadata %d changed: %+v", i, out[i])
		}
	}
}

// NATS refuses messages over 1 MB, so no legal event may encode to more.
func TestEncodedEventFitsInAQueueMessage(t *testing.T) {
	for _, c := range []string{"\x01", "\xff", `"`, "<", "\t", "a\x01", "\u2028"} {
		e := sample(strings.Repeat(c, MaxRaw/len(c)))
		e.SourceID = strings.Repeat("\x01", 4096)
		data, err := json.Marshal(Received{AgentID: "a", ReceivedAt: time.Now(), Envelope: e})
		if err != nil {
			t.Fatal(err)
		}
		if len(data) > 1<<20 {
			t.Errorf("raw full of %q encodes to %d bytes", c, len(data))
		}
	}
}

func compress(t *testing.T, s string) []byte {
	t.Helper()
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	return enc.EncodeAll([]byte(s), nil)
}

func line(t *testing.T, e Envelope) string {
	t.Helper()
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n"
}

func TestDecodeBatchRejects(t *testing.T) {
	good := line(t, sample("x"))
	edit := func(f func(*Envelope)) string { e := sample("x"); f(&e); return line(t, e) }
	for name, tc := range map[string]struct {
		body []byte
		want error
	}{
		"not zstd":              {[]byte(good), ErrMalformed},
		"empty body":            {nil, ErrMalformed},
		"no events":             {compress(t, "\n"), ErrMalformed},
		"cut off":               {compress(t, strings.Repeat(good, 50))[:60], ErrMalformed},
		"not JSON":              {compress(t, "hello\n"), ErrMalformed},
		"invalid UTF-8":         {compress(t, strings.Replace(good, `"x"`, "\"\xff\"", 1)), ErrMalformed},
		"raw missing":           {compress(t, strings.Replace(good, `"raw"`, `"war"`, 1)), ErrMalformed},
		"raw given twice":       {compress(t, strings.Replace(good, `"raw"`, `"raw_base64":"eA==","raw"`, 1)), ErrMalformed},
		"bad event ID":          {compress(t, edit(func(e *Envelope) { e.EventID = "nope" })), ErrMalformed},
		"no source type":        {compress(t, edit(func(e *Envelope) { e.SourceType = "" })), ErrMalformed},
		"huge host name":        {compress(t, edit(func(e *Envelope) { e.HostName = strings.Repeat("h", 256) })), ErrMalformed},
		"second event bad":      {compress(t, good+"{}\n"), ErrMalformed},
		"raw too large":         {compress(t, line(t, sample(strings.Repeat("a", MaxRaw+1)))), ErrTooLarge},
		"too many events":       {compress(t, strings.Repeat(good, MaxBatchEvents+1)), ErrTooLarge},
		"decompression bomb":    {compress(t, strings.Repeat("a", 200<<20)), ErrTooLarge},
		"bomb of many newlines": {compress(t, good+strings.Repeat(" ", MaxDecompressed)), ErrTooLarge},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeBatch(bytes.NewReader(tc.body)); !errors.Is(err, tc.want) {
				t.Errorf("error = %v, want %v", err, tc.want)
			}
		})
	}
	if events, err := DecodeBatch(bytes.NewReader(compress(t, strings.Repeat(good, MaxBatchEvents)))); err != nil || len(events) != MaxBatchEvents {
		t.Errorf("a batch at the limit was refused: %d events, %v", len(events), err)
	}
}

// Invariant 4: identity fields in the body have no effect.
func TestForgedIdentityIsIgnored(t *testing.T) {
	forged := strings.Replace(line(t, sample("x")), "{", `{"agent_id":"victim","received_at":"2001-01-01T00:00:00Z",`, 1)
	events, err := DecodeBatch(bytes.NewReader(compress(t, forged)))
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(Received{AgentID: "real", Envelope: events[0]})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "victim") || strings.Contains(string(data), "2001") {
		t.Errorf("forged identity survived: %s", data)
	}
}

package parsers

import (
	"cmp"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"strconv"
	"strings"

	"sentrix/internal/envelope"
	"sentrix/internal/schema"
)

// caddyLogger is how the names of Caddy's access logs start.
const caddyLogger = "http.log.access"

// caddyAccess parses access logs of Caddy in JSON, which is its default.
func caddyAccess(e envelope.Envelope) (schema.Event, error) {
	var line struct {
		Time    jsontext.Value `json:"ts"`
		Logger  string         `json:"logger"`
		UserID  string         `json:"user_id"`
		Size    uint64         `json:"size"`
		Status  uint16         `json:"status"`
		Request struct {
			RemoteIP   string `json:"remote_ip"`
			RemotePort string `json:"remote_port"`
			ClientIP   string `json:"client_ip"`
			Protocol   string `json:"proto"`
			Method     string `json:"method"`
			Host       string `json:"host"`
			URI        string `json:"uri"`
			// A list of texts, unless a filter in Caddy's settings has replaced it.
			Headers map[string]jsontext.Value `json:"headers"`
		} `json:"request"`
	}
	r := &line.Request
	if err := json.Unmarshal(e.Raw, &line); err != nil || !strings.HasPrefix(line.Logger, caddyLogger) || r.Method == "" || r.URI == "" {
		return schema.Event{}, errFormat // the decoder's own error can quote the line
	}
	ev := webEvent(fmt.Sprintf("%03d", line.Status))
	if line.Status == 0 { // the visitor left before there was an answer
		ev.EventOutcome = unknown
		delete(ev.Attributes, "http.response.status_code")
	}
	if ev.Timestamp = jsonTime(line.Time, e.Timezone, e.CollectedAt); ev.Timestamp.IsZero() {
		ev.ParseStatus = schema.ParsePartial
	}
	// Caddy takes another address than that of the connection only from proxies that its
	// settings name.
	set(&ev, "ip", cmp.Or(r.ClientIP, r.RemoteIP))
	if r.ClientIP == r.RemoteIP {
		ev.SourcePort = parseUint[uint16](r.RemotePort)
	}
	ev.UserName = line.UserID
	setPresent(ev.Attributes, "http.request.method", r.Method)
	setAddress(&ev, r.URI, r.URI)
	setPresent(ev.Attributes, "url.domain", domain(r.Host))
	setPresent(ev.Attributes, "http.version", strings.TrimPrefix(r.Protocol, "HTTP/"))
	setPresent(ev.Attributes, "http.response.body.bytes", strconv.FormatUint(line.Size, 10))
	setPresent(ev.Attributes, "http.request.referrer", headerText(r.Headers["Referer"]))
	setPresent(ev.Attributes, "user_agent.original", headerText(r.Headers["User-Agent"]))
	setPresent(ev.Attributes, "http.request.forwarded_for", headerText(r.Headers["X-Forwarded-For"]))
	return ev, nil
}

// headerText returns the values of a header in one line.
func headerText(value jsontext.Value) string {
	var texts []string
	if value.Kind() == '[' && json.Unmarshal(value, &texts) == nil {
		return strings.Join(texts, ", ")
	}
	return jsonText(value)
}

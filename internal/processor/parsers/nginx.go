package parsers

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"sentrix/internal/envelope"
	"sentrix/internal/schema"
)

var (
	// The common and combined formats, and combined with $http_x_forwarded_for,
	// which nginx.conf calls main. nginx writes a quote from the client as \x22,
	// so a quoted field can't contain one. The user name isn't quoted and can
	// contain a false time in brackets: the true one stands before the first quote.
	nginxLine    = regexp.MustCompile(`^(\S+) \S+ ([^"]*) \[([^"\]]+)\] "([^"]*)" (\d{3}) (\d+|-)(?: "([^"]*)" "([^"]*)"(?: "([^"]*)")?)?$`)
	nginxRequest = regexp.MustCompile(`^([A-Za-z]{1,32}) (.+?)(?: HTTP/(\d(?:\.\d)?))?$`)
)

// nginxAccess parses access logs. Values stay escaped as nginx wrote them.
func nginxAccess(e envelope.Envelope) (schema.Event, error) {
	m := nginxLine.FindStringSubmatch(strings.TrimSuffix(string(e.Raw), "\r"))
	if m == nil {
		return schema.Event{}, errFormat
	}
	at, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[3])
	if err != nil {
		return schema.Event{}, fmt.Errorf("timestamp: %w", errFormat)
	}
	ev := schema.Event{
		Timestamp: at.UTC(), EventCategory: web, EventAction: "http_request", EventOutcome: success,
		Attributes: map[string]string{"http.response.status_code": m[5]},
	}
	if m[5] >= "400" {
		ev.EventOutcome = failure
	}
	set(&ev, "ip", m[1])
	if m[2] != "-" {
		ev.UserName = m[2]
	}
	// A request that isn't HTTP, such as a TLS handshake, has no method or path.
	if r := nginxRequest.FindStringSubmatch(m[4]); r != nil {
		path, query, _ := strings.Cut(r[2], "?")
		setPresent(ev.Attributes, "http.request.method", r[1])
		setPresent(ev.Attributes, "url.path", path)
		setPresent(ev.Attributes, "url.query", query)
		setPresent(ev.Attributes, "http.version", r[3])
	}
	setPresent(ev.Attributes, "http.response.body.bytes", m[6])
	setPresent(ev.Attributes, "http.request.referrer", m[7])
	setPresent(ev.Attributes, "user_agent.original", m[8])
	// Anyone can send this header, so it never becomes the source address.
	setPresent(ev.Attributes, "http.request.forwarded_for", m[9])
	return ev, nil
}

// setPresent leaves out empty values, which nginx also writes as "-".
func setPresent(attributes map[string]string, name, value string) {
	if value != "" && value != "-" {
		attributes[name] = value
	}
}

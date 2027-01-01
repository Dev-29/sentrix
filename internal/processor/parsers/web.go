package parsers

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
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
	nginxLine = regexp.MustCompile(`^(\S+) \S+ ([^"]*) \[([^"\]]+)\] "([^"]*)" (\d{3}) (\d+|-)(?: "([^"]*)" "([^"]*)"(?: "([^"]*)")?)?$`)
	// The same formats from Apache, which writes a quote as \" and an empty user name as
	// "". The lines of nginx fit too.
	apacheLine = regexp.MustCompile(`^(\S+) \S+ (""|` + apacheText + `) \[([^"\]]+)\] "(` + apacheText + `)" (\d{3}) (\d+|-)` +
		`(?: "(` + apacheText + `)" "(` + apacheText + `)"(?: "(` + apacheText + `)")?)?$`)
	// Debian's other_vhosts_access.log starts with the name of the site and its port.
	apacheSite = regexp.MustCompile(`^(\S+):\d+ `)

	webRequest = regexp.MustCompile(`^([A-Za-z]{1,32}) (.+?)(?: HTTP/(\d(?:\.\d)?))?$`)
)

const apacheText = `(?:[^"\\]|\\.)*`

// nginxAccess parses access logs of nginx. Values stay escaped as it wrote them.
func nginxAccess(e envelope.Envelope) (schema.Event, error) {
	return accessLine(nginxLine.FindStringSubmatch(strings.TrimSuffix(string(e.Raw), "\r")))
}

// apacheAccess parses access logs of Apache. Values stay escaped as it wrote them.
func apacheAccess(e envelope.Envelope) (schema.Event, error) {
	line, site := strings.TrimSuffix(string(e.Raw), "\r"), ""
	// An IPv6 address can look like a name with a port.
	if m := apacheSite.FindStringSubmatch(line); m != nil && parseIP(line[:len(m[0])-1]) == nil {
		line, site = line[len(m[0]):], m[1]
	}
	ev, err := accessLine(apacheLine.FindStringSubmatch(line))
	if err == nil {
		setPresent(ev.Attributes, "url.domain", strings.Trim(site, "[]"))
	}
	return ev, err
}

// accessLine reads the parts of a line: address, user, time, request, status, size,
// referrer, user agent and X-Forwarded-For.
func accessLine(m []string) (schema.Event, error) {
	if m == nil {
		return schema.Event{}, errFormat
	}
	at, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[3])
	if err != nil {
		return schema.Event{}, fmt.Errorf("timestamp: %w", errFormat)
	}
	ev := webEvent(m[5])
	ev.Timestamp = at.UTC()
	set(&ev, "ip", m[1])
	if m[2] != "-" && m[2] != `""` {
		ev.UserName = m[2]
	}
	// A request that isn't HTTP, such as a TLS handshake, has no method or path.
	if r := webRequest.FindStringSubmatch(m[4]); r != nil {
		setPresent(ev.Attributes, "http.request.method", r[1])
		setAddress(&ev, r[2], unescaped(r[2]))
		setPresent(ev.Attributes, "http.version", r[3])
	}
	setPresent(ev.Attributes, "http.response.body.bytes", m[6])
	setPresent(ev.Attributes, "http.request.referrer", m[7])
	setPresent(ev.Attributes, "user_agent.original", m[8])
	// Anyone can send this header, so it never becomes the source address.
	setPresent(ev.Attributes, "http.request.forwarded_for", m[9])
	return ev, nil
}

// webEvent is a request that was answered with the status, which has three digits.
func webEvent(status string) schema.Event {
	ev := schema.Event{
		EventCategory: web, EventAction: "http_request", EventOutcome: success,
		Attributes: map[string]string{"http.response.status_code": status},
	}
	if status >= "400" {
		ev.EventOutcome = failure
	}
	return ev
}

// setAddress stores the requested address as it is in the log, and once more for rules to
// search in. sent is the address without what the log itself escaped.
func setAddress(ev *schema.Event, logged, sent string) {
	path, query, _ := strings.Cut(logged, "?")
	setPresent(ev.Attributes, "url.path", path)
	setPresent(ev.Attributes, "url.query", query)
	setPresent(ev.Attributes, "url.decoded", decodedAddress(sent))
}

// setPresent leaves out empty values, which web servers also write as "-".
func setPresent(attributes map[string]string, name, value string) {
	if value != "" && value != "-" {
		attributes[name] = value
	}
}

// domain returns the name from the header Host, which can have a port.
func domain(host string) string {
	if name, _, err := net.SplitHostPort(host); err == nil {
		return name
	}
	return strings.Trim(host, "[]")
}

var logEscape = regexp.MustCompile(`\\(?:x[0-9A-Fa-f]{2}|.)`)

// unescaped undoes what nginx and Apache do to characters that could break a line.
func unescaped(text string) string {
	return logEscape.ReplaceAllStringFunc(text, func(s string) string {
		if len(s) == 4 {
			n, _ := strconv.ParseUint(s[2:], 16, 8)
			return string([]byte{byte(n)})
		}
		if i := strings.IndexByte("bnrtv", s[1]); i >= 0 {
			return "\b\n\r\t\v"[i : i+1]
		}
		return s[1:]
	})
}

var (
	percentEscape = regexp.MustCompile(`(?:%[0-9A-Fa-f]{2})+`)
	// What a database skips: comments in C's style, and the rest of a line after -- or #.
	sqlComment = regexp.MustCompile(`(?s)/\*.*?\*/|(?:--|#)[^\n]*\n`)
	sqlCode    = regexp.MustCompile(`^![0-9]*`)
	blank      = regexp.MustCompile(`[\s\x00-\x1f\x7f]+`)
)

// decodedAddress returns what an application may make of an address, so that a rule
// needs only one way to write an attack. The result is never longer than the address, and
// has no control characters.
func decodedAddress(address string) string {
	if path, query, ok := strings.Cut(address, "?"); ok {
		address = path + "?" + strings.ReplaceAll(query, "+", " ")
	}
	for range 3 { // encoded twice is a known trick, and more often helps nobody
		address = percentEscape.ReplaceAllStringFunc(address, func(s string) string {
			text := make([]byte, 0, len(s)/3)
			for ; s != ""; s = s[3:] {
				n, _ := strconv.ParseUint(s[1:3], 16, 8)
				text = append(text, byte(n))
			}
			return string(text)
		})
	}
	// Comments move to the end. If they were dropped, an attack could hide in one.
	var comments strings.Builder
	address = sqlComment.ReplaceAllStringFunc(address, func(s string) string {
		text, inC := strings.CutPrefix(s, "/*")
		if text = strings.TrimSuffix(text, "*/"); inC && sqlCode.MatchString(text) {
			return " " + sqlCode.ReplaceAllString(text, "") + " " // MySQL runs /*!50000 this */
		}
		if text = strings.TrimSpace(strings.TrimLeft(text, "-#")); text != "" {
			comments.WriteString(" " + text)
		}
		return " "
	})
	return blank.ReplaceAllString(address+comments.String(), " ")
}

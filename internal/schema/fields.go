package schema

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// AttributePrefix starts the names of fields that have no column of their own,
// such as attributes.url.path. What follows is the key of the attribute.
const AttributePrefix = "attributes."

// Field maps the dotted name used by the API and rules to a ClickHouse column.
type Field struct {
	Name   string
	Column string
	Type   string // ClickHouse type of a value compared with the column
}

// Fields is the allowlist of field names, in column order. Apart from the keys of
// attributes, a name that isn't here never reaches a query.
var Fields = []Field{
	{"event.id", "event_id", "String"},
	{"@timestamp", "timestamp", "DateTime64(3)"},
	{"collected_at", "collected_at", "DateTime64(3)"},
	{"received_at", "received_at", "DateTime64(3)"},
	{"ingested_at", "ingested_at", "DateTime64(3)"},
	{"timestamp_suspect", "timestamp_suspect", "Bool"},

	{"agent.id", "agent_id", "String"},
	{"host.name", "host_name", "String"},
	{"source_type", "source_type", "String"},
	{"parse_status", "parse_status", "String"},

	{"event.category", "event_category", "String"},
	{"event.action", "event_action", "String"},
	{"event.outcome", "event_outcome", "String"},
	{"event.count", "event_count", "UInt32"},

	{"user.name", "user_name", "String"},
	{"source.ip", "source_ip", "IPv6"},
	{"source.port", "source_port", "UInt16"},
	{"destination.ip", "destination_ip", "IPv6"},
	{"destination.port", "destination_port", "UInt16"},

	{"process.name", "process_name", "String"},
	{"process.pid", "process_pid", "UInt32"},
	{"process.executable", "process_executable", "String"},
	{"process.command_line", "process_command_line", "String"},
	{"process.parent.name", "process_parent_name", "String"},

	{"source.geo.country", "source_geo_country", "String"},
	{"source.asn", "source_asn", "UInt32"},
	{"asset.criticality", "asset_criticality", "String"},
	{"threat.match", "threat_match", "Bool"},

	{"attributes", "attributes", "Map(String, String)"},
	{"truncated", "truncated", "Bool"},
	{"raw", "raw", "String"},
}

// Lookup returns the field with the given dotted name.
func Lookup(name string) (Field, bool) {
	for _, f := range Fields {
		if f.Name == name {
			return f, true
		}
	}
	if len(name) > len(AttributePrefix) && strings.HasPrefix(name, AttributePrefix) {
		return Field{name, "attributes", "String"}, true
	}
	return Field{}, false
}

// Attribute returns the key of a field that is an attribute. Anyone can choose a
// key, so a query must bind it like a value.
func (f Field) Attribute() (key string, ok bool) {
	return strings.CutPrefix(f.Name, AttributePrefix)
}

// ParseValue checks that s is a valid value for an equality test on the field
// and returns it in the form ClickHouse expects for Field.Type.
func (f Field) ParseValue(s string) (string, error) {
	switch f.Type {
	case "String":
		return s, nil
	case "IPv6":
		ip, err := netip.ParseAddr(s)
		if err != nil {
			return "", fmt.Errorf("%s: %q is not an IP address", f.Name, s)
		}
		return StoredIP(ip).String(), nil
	case "UInt16", "UInt32":
		bits := 32
		if f.Type == "UInt16" {
			bits = 16
		}
		n, err := strconv.ParseUint(s, 10, bits)
		if err != nil {
			return "", fmt.Errorf("%s: %q is not a number from 0 to %d", f.Name, s, uint64(1)<<bits-1)
		}
		return strconv.FormatUint(n, 10), nil
	case "Bool":
		if s != "true" && s != "false" {
			return "", fmt.Errorf("%s: %q is not true or false", f.Name, s)
		}
		return s, nil
	default:
		return "", fmt.Errorf("%s can't be used in a filter", f.Name)
	}
}

// StoredIP returns ip as the events table holds it: IPv4 mapped into IPv6, and
// without a zone. Use Addr.Unmap to convert it back for display.
func StoredIP(ip netip.Addr) netip.Addr {
	return netip.AddrFrom16(ip.As16())
}

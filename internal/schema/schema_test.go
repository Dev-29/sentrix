package schema

import (
	"reflect"
	"testing"
)

func TestFieldsMatchEventColumns(t *testing.T) {
	event := reflect.TypeFor[Event]()
	if event.NumField() != len(Fields) {
		t.Fatalf("Event has %d columns, Fields has %d", event.NumField(), len(Fields))
	}
	for i, f := range Fields {
		if column := event.Field(i).Tag.Get("ch"); column != f.Column {
			t.Errorf("position %d: Event has column %q, Fields has %q", i, column, f.Column)
		}
		if got, ok := Lookup(f.Name); !ok || got != f {
			t.Errorf("Lookup(%q) = %v, %v", f.Name, got, ok)
		}
	}
}

func TestLookupRejectsColumnNamesAndSQL(t *testing.T) {
	for _, name := range []string{"", "source_ip", "source.ip = '' OR 1=1 --", "SOURCE.IP"} {
		if f, ok := Lookup(name); ok {
			t.Errorf("Lookup(%q) = %v", name, f)
		}
	}
}

func TestParseValue(t *testing.T) {
	for _, tc := range []struct{ field, in, want string }{
		{"source.ip", "203.0.113.9", "::ffff:203.0.113.9"},
		{"source.ip", "2001:db8::1", "2001:db8::1"},
		{"source.ip", "fe80::1%eth0", "fe80::1"},
		{"source.port", "52144", "52144"},
		{"threat.match", "true", "true"},
		{"user.name", "x' OR 1=1", "x' OR 1=1"},
	} {
		f, _ := Lookup(tc.field)
		if got, err := f.ParseValue(tc.in); err != nil || got != tc.want {
			t.Errorf("%s: ParseValue(%q) = %q, %v; want %q", tc.field, tc.in, got, err, tc.want)
		}
	}
	for _, tc := range []struct{ field, in string }{
		{"source.ip", "203.0.113.9' OR 1=1"}, {"source.ip", ""}, {"source.port", "65536"}, {"source.port", "-1"},
		{"threat.match", "1"}, {"@timestamp", "now"}, {"attributes", "x"},
	} {
		f, _ := Lookup(tc.field)
		if got, err := f.ParseValue(tc.in); err == nil {
			t.Errorf("%s: ParseValue(%q) = %q, want an error", tc.field, tc.in, got)
		}
	}
}

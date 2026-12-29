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

func TestLookupAttributes(t *testing.T) {
	f, ok := Lookup("attributes.url.path")
	if key, isAttribute := f.Attribute(); !ok || !isAttribute || key != "url.path" || f.Column != "attributes" || f.Type != "String" {
		t.Errorf("got %+v, %v", f, ok)
	}
	if f, ok := Lookup("attributes."); ok {
		t.Errorf("an attribute without a key: %+v", f)
	}
	f, _ = Lookup("attributes")
	if key, ok := f.Attribute(); ok {
		t.Errorf("the column itself has the key %q", key)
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

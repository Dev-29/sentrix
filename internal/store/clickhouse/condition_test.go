package clickhouse

import (
	"strings"
	"testing"

	"github.com/ClickHouse/clickhouse-go/v2"

	"sentrix/internal/schema"
)

// Invariant 8: values and attribute names never become part of the SQL text.
func TestValuesStayOutOfTheSQL(t *testing.T) {
	const hostile = `x' OR 1=1; DROP TABLE events --`
	attribute, _ := schema.Lookup("attributes." + hostile)
	user, _ := schema.Lookup("user.name")
	var tests []Condition
	for _, op := range []Op{Is, Contains, StartsWith, EndsWith} {
		tests = append(tests, Condition{Op: op, Field: user, Value: hostile}, Condition{Op: op, Field: attribute, Value: hostile})
	}
	b := newBuilder()
	sql, err := b.condition(Condition{Op: Any, Args: tests})
	if err != nil {
		t.Fatal(err)
	}
	sql += b.group(RuleQuery{GroupBy: []schema.Field{user, attribute}})
	if strings.Contains(sql, "DROP") || strings.Contains(sql, "'x") {
		t.Errorf("the SQL contains a value: %s", sql)
	}
	if len(b.params) != 13 {
		t.Errorf("%d parameters, want 13", len(b.params))
	}
	for name, v := range b.params {
		if v != hostile {
			t.Errorf("parameter %s changed to %q", name, v)
		}
	}
}

func TestNetworkBounds(t *testing.T) {
	ip, _ := schema.Lookup("source.ip")
	for network_, want := range map[string]string{
		"10.0.0.0/8":     "::ffff:10.0.0.0 ::ffff:10.255.255.255",
		"203.0.113.9/32": "::ffff:203.0.113.9 ::ffff:203.0.113.9",
		"0.0.0.0/0":      "::ffff:0.0.0.0 ::ffff:255.255.255.255",
		"192.0.2.128/25": "::ffff:192.0.2.128 ::ffff:192.0.2.255",
		"2001:db8::/33":  "2001:db8:: 2001:db8:7fff:ffff:ffff:ffff:ffff:ffff",
	} {
		first, last, err := network(Condition{Op: InNetwork, Field: ip, Value: network_})
		if got := first + " " + last; err != nil || got != want {
			t.Errorf("%s: %s, %v; want %s", network_, got, err, want)
		}
	}
}

// ClickHouse can quote the query in an error, and that has the password's hash.
func TestErrorsDontShowTheHash(t *testing.T) {
	for _, code := range []int32{62, codeAccessDenied} {
		err := withoutQuery(&clickhouse.Exception{Code: code, Message: "in the query CREATE USER x IDENTIFIED WITH sha256_hash BY 'abc123'"})
		if strings.Contains(err.Error(), "abc123") {
			t.Errorf("error %d: %v", code, err)
		}
	}
}

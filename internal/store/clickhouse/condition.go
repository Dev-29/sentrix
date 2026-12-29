package clickhouse

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"

	"sentrix/internal/schema"
)

// Op is what a Condition does.
type Op int

// All, Any and Not combine the conditions in Args. The others compare Field with
// Value. Text is compared without regard to case, as Sigma requires.
const (
	All Op = iota
	Any
	Not
	Is
	Contains
	StartsWith
	EndsWith
	InNetwork
)

// Condition is a test that an event passes or not. An event without a value in
// Field doesn't pass a comparison, so it does pass its Not.
type Condition struct {
	Op    Op
	Args  []Condition
	Field schema.Field
	Value string
}

// Validate reports whether the condition can become a query.
func (c Condition) Validate() error {
	_, err := newBuilder().condition(c)
	return err
}

// Size returns the number of comparisons in c.
func (c Condition) Size() int {
	if c.Op > Not {
		return 1
	}
	n := 0
	for _, a := range c.Args {
		n += a.Size()
	}
	return n
}

// builder writes SQL. Only names and types from the schema allowlist become part
// of the text. It sends every value separately, as a server-side parameter.
type builder struct {
	params clickhouse.Parameters
}

func newBuilder() *builder { return &builder{clickhouse.Parameters{}} }

// context returns ctx with what a query needs besides its text. The query may run
// for 30 seconds.
func (e *Events) context(ctx context.Context, b *builder) context.Context {
	options := []clickhouse.QueryOption{
		clickhouse.WithParameters(b.params), clickhouse.WithSettings(clickhouse.Settings{"max_execution_time": 30}),
	}
	if e.sample != nil {
		options = append(options, clickhouse.WithExternalTable(e.sample))
	}
	return clickhouse.Context(ctx, options...)
}

func (b *builder) bind(typ, value string) string {
	name := fmt.Sprintf("p%d", len(b.params))
	b.params[name] = value
	return "{" + name + ":" + typ + "}"
}

// textEscaper prepares a string parameter. ClickHouse reads parameters in its
// escaped text format, and the driver leaves that to the caller: without this, a
// value with a backslash fails or matches something else.
var textEscaper = strings.NewReplacer(`\`, `\\`, "\t", `\t`, "\n", `\n`, "\r", `\r`, "\x00", `\0`)

func (b *builder) text(s string) string { return b.bind("String", textEscaper.Replace(s)) }

func (b *builder) time(t time.Time) string {
	return "fromUnixTimestamp64Milli(" + b.bind("Int64", fmt.Sprint(t.UnixMilli())) + ")"
}

// value checks that s fits the field and binds it.
func (b *builder) value(f schema.Field, s string) (string, error) {
	v, err := f.ParseValue(s)
	if err != nil {
		return "", err
	}
	if f.Type == "String" {
		return b.text(v), nil
	}
	return b.bind(f.Type, v), nil
}

func (b *builder) field(f schema.Field) string {
	if key, ok := f.Attribute(); ok {
		return "attributes[" + b.text(key) + "]"
	}
	return f.Column
}

func (b *builder) condition(c Condition) (string, error) {
	if c.Op <= Not {
		return b.combination(c)
	}
	if c.Op == InNetwork {
		first, last, err := network(c)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("ifNull(%s BETWEEN %s AND %s, false)", c.Field.Column, b.bind("IPv6", first), b.bind("IPv6", last)), nil
	}
	if c.Field.Type != "String" {
		if c.Op != Is {
			return "", fmt.Errorf("%s isn't text, so it can only be compared with whole values", c.Field.Name)
		}
		value, err := b.value(c.Field, c.Value)
		// Without ifNull, NOT of a missing value would be neither true nor false.
		return "ifNull(" + c.Field.Column + " = " + value + ", false)", err
	}
	if c.Value == "" {
		return "", fmt.Errorf("%s: the value is empty", c.Field.Name)
	}
	// Not LIKE: its wildcards don't match bytes that aren't valid UTF-8, so one
	// such byte would hide an event from a rule. These functions work on bytes.
	field, value := "lowerUTF8("+b.field(c.Field)+")", "lowerUTF8("+b.text(c.Value)+")"
	switch c.Op {
	case Is:
		return field + " = " + value, nil
	case Contains:
		return "position(" + field + ", " + value + ") > 0", nil
	case StartsWith:
		return "startsWith(" + field + ", " + value + ")", nil
	case EndsWith:
		return "endsWith(" + field + ", " + value + ")", nil
	default:
		return "", fmt.Errorf("unknown operator %d", c.Op)
	}
}

func (b *builder) combination(c Condition) (string, error) {
	if len(c.Args) == 0 || c.Op == Not && len(c.Args) != 1 {
		return "", errors.New("a condition has nothing to combine")
	}
	parts := make([]string, len(c.Args))
	for i, a := range c.Args {
		part, err := b.condition(a)
		if err != nil {
			return "", err
		}
		parts[i] = part
	}
	switch c.Op {
	case Any:
		return "(" + strings.Join(parts, " OR ") + ")", nil
	case Not:
		return "NOT (" + parts[0] + ")", nil
	default:
		return "(" + strings.Join(parts, " AND ") + ")", nil
	}
}

// network returns the first and last address, in the form the table holds them.
func network(c Condition) (first, last string, err error) {
	if c.Field.Type != "IPv6" {
		return "", "", fmt.Errorf("%s isn't an IP address, so it can't be compared with a network", c.Field.Name)
	}
	p, err := netip.ParsePrefix(c.Value)
	if err != nil {
		return "", "", fmt.Errorf("%s: %q is not a network such as 10.0.0.0/8", c.Field.Name, c.Value)
	}
	if p != p.Masked() {
		return "", "", fmt.Errorf("%s: network %q has bits set after its prefix, did you mean %s?", c.Field.Name, c.Value, p.Masked())
	}
	from := schema.StoredIP(p.Addr())
	fixed := p.Bits() + 128 - p.Addr().BitLen()
	to := from.As16()
	for bit := fixed; bit < 128; bit++ {
		to[bit/8] |= 1 << (7 - bit%8)
	}
	return from.String(), netip.AddrFrom16(to).String(), nil
}

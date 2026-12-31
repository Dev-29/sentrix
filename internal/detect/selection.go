package detect

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v4"

	"sentrix/internal/schema"
	"sentrix/internal/store/clickhouse"
)

// maxSuppressionSize limits the comparisons in the condition of a suppression.
const maxSuppressionSize = 50

// ParseSuppression reads the condition of a suppression, which has the same form
// as where in a native rule.
func ParseSuppression(text string) (clickhouse.Condition, error) {
	if len(text) > maxSource {
		return clickhouse.Condition{}, fmt.Errorf("the condition is larger than %d bytes", maxSource)
	}
	var doc yaml.Node
	if err := yaml.Load([]byte(text), &doc); err != nil {
		return clickhouse.Condition{}, err
	}
	root := &doc
	if doc.Kind == yaml.DocumentNode && len(doc.Content) == 1 {
		root = doc.Content[0]
	}
	c, err := selection(root, schema.Lookup)
	if err != nil {
		return clickhouse.Condition{}, err
	}
	if c.Size() > maxSuppressionSize {
		return clickhouse.Condition{}, fmt.Errorf("the condition has %d comparisons, more than the limit of %d", c.Size(), maxSuppressionSize)
	}
	return c, nil
}

// fieldNames finds the field that a name in a rule stands for.
type fieldNames func(name string) (schema.Field, bool)

// selection reads a Sigma search identifier, which is also the form of where in
// native rules: names with values that must all fit, or a list of such mappings
// of which one must fit.
func selection(n *yaml.Node, fields fieldNames) (clickhouse.Condition, error) {
	switch n.Kind {
	case yaml.MappingNode:
		return allFields(n, fields)
	case yaml.SequenceNode:
		var options []clickhouse.Condition
		for _, item := range n.Content {
			if item.Kind != yaml.MappingNode {
				return clickhouse.Condition{}, at(item, errors.New("keyword searches aren't supported; name a field, such as raw|contains"))
			}
			c, err := allFields(item, fields)
			if err != nil {
				return clickhouse.Condition{}, err
			}
			options = append(options, c)
		}
		return combine(clickhouse.Any, options, n)
	default:
		return clickhouse.Condition{}, at(n, errors.New("want fields with values, such as user.name: root"))
	}
}

func allFields(n *yaml.Node, fields fieldNames) (clickhouse.Condition, error) {
	if _, err := mapping(n); err != nil {
		return clickhouse.Condition{}, err
	}
	var all []clickhouse.Condition
	for i := 0; i < len(n.Content); i += 2 {
		c, err := field(n.Content[i], n.Content[i+1], fields)
		if err != nil {
			return clickhouse.Condition{}, err
		}
		all = append(all, c)
	}
	return combine(clickhouse.All, all, n)
}

func combine(op clickhouse.Op, args []clickhouse.Condition, n *yaml.Node) (clickhouse.Condition, error) {
	switch len(args) {
	case 0:
		return clickhouse.Condition{}, at(n, errors.New("there is nothing to compare"))
	case 1:
		return args[0], nil
	}
	return clickhouse.Condition{Op: op, Args: args}, nil
}

var modifiers = map[string]clickhouse.Op{
	"contains": clickhouse.Contains, "startswith": clickhouse.StartsWith, "endswith": clickhouse.EndsWith, "cidr": clickhouse.InNetwork,
}

// option finds the start of an option such as -a or /a, as Sigma defines it.
var option = regexp.MustCompile(`\B[-/]\b`)

// withOtherDashes returns the value with each character that Windows takes for the start
// of an option, in every combination.
func withOtherDashes(value string) ([]string, error) {
	starts := option.FindAllStringIndex(value, -1)
	if len(starts) > 3 {
		return nil, errors.New("too many dashes for windash, which allows 3 options in a value")
	}
	values := []string{value}
	for i := len(starts) - 1; i >= 0; i-- { // from the end, where the positions stay right
		var next []string
		for _, v := range values {
			for _, dash := range []string{"-", "/", "–", "—", "―"} {
				next = append(next, v[:starts[i][0]]+dash+v[starts[i][1]:])
			}
		}
		values = next
	}
	return values, nil
}

// field reads "name|modifier: value" or a list of values, of which one must fit, or each
// with the modifier all.
func field(key, value *yaml.Node, fields fieldNames) (clickhouse.Condition, error) {
	fail := func(n *yaml.Node, format string, args ...any) (clickhouse.Condition, error) {
		return clickhouse.Condition{}, at(n, fmt.Errorf(format, args...))
	}
	name, modifier, modified := strings.Cut(key.Value, "|")
	f, ok := fields(name)
	if !ok {
		return fail(key, "unknown field %q; use the SIEM's own names, such as source.ip or attributes.url.path", name)
	}
	op, together, dashes := clickhouse.Is, clickhouse.Any, false
	if modified {
		first, all := strings.CutSuffix(modifier, "|all")
		if modifier == "contains|windash" {
			first, dashes = "contains", true
		}
		if op, ok = modifiers[first]; !ok {
			return fail(key, "the modifier %q isn't supported; use one of contains, startswith, endswith or cidr, one of them with |all, or contains|windash", modifier)
		}
		if all {
			together = clickhouse.All
		}
	}
	if op == clickhouse.InNetwork {
		// Sysmon's addresses are text for the other modifiers, as in public rules.
		if address, ok := fields(name + "|cidr"); ok && address.Type == "IPv6" {
			f = address
		}
	}
	values := []*yaml.Node{value}
	if value.Kind == yaml.SequenceNode {
		values = value.Content
	} else if together == clickhouse.All {
		return fail(value, "%s: all needs a list of values", name)
	}
	var options []clickhouse.Condition
	for _, v := range values {
		if v.Kind != yaml.ScalarNode {
			return fail(v, "%s: want a value or a list of values", name)
		}
		if v.Tag == "!!null" || v.Value == "" {
			return fail(v, "%s: null and empty values aren't supported, because the SIEM doesn't tell a missing value from an empty one", name)
		}
		variants := []string{v.Value} // the text as it is written: NO stays NO
		if dashes {
			var err error
			if variants, err = withOtherDashes(v.Value); err != nil {
				return fail(v, "%s: %w", name, err)
			}
		}
		for _, text := range variants {
			c := clickhouse.Condition{Op: op, Field: f, Value: text}
			if f.Type == "String" && op != clickhouse.InNetwork {
				var err error
				if c.Op, c.Value, err = wildcards(op, text); err != nil {
					return fail(v, "%s: %w", name, err)
				}
			}
			if err := c.Validate(); err != nil {
				return clickhouse.Condition{}, at(v, err)
			}
			options = append(options, c)
		}
	}
	return combine(together, options, value)
}

// wildcards applies Sigma's rules for *, ? and backslashes. A * at an end of the
// value says the same as contains, startswith or endswith. Elsewhere wildcards
// aren't supported.
func wildcards(op clickhouse.Op, value string) (clickhouse.Op, string, error) {
	before := op == clickhouse.Contains || op == clickhouse.EndsWith
	after := op == clickhouse.Contains || op == clickhouse.StartsWith
	var text strings.Builder
	for i := 0; i < len(value); i++ {
		switch c := value[i]; {
		case c == '\\' && i+1 < len(value) && strings.IndexByte(`\*?`, value[i+1]) >= 0:
			i++
			text.WriteByte(value[i])
		case c == '*' && text.Len() == 0:
			before = true
		case c == '*' && strings.Trim(value[i:], "*") == "":
			after = true
		case c == '*' || c == '?':
			return 0, "", errors.New("wildcards are supported only as a * at the start or end; put a backslash before a * or ? that is meant as it is")
		default:
			text.WriteByte(c)
		}
	}
	if text.Len() == 0 {
		return 0, "", errors.New("the value fits everything")
	}
	switch {
	case before && after:
		op = clickhouse.Contains
	case before:
		op = clickhouse.EndsWith
	case after:
		op = clickhouse.StartsWith
	}
	return op, text.String(), nil
}

package detect

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"go.yaml.in/yaml/v4"

	"sentrix/internal/schema"
)

type nativeStep struct {
	Name     string    `yaml:"name"`
	Where    yaml.Node `yaml:"where"`
	MinCount uint64    `yaml:"min_count"`
}

// parseNative reads a rule of the type threshold or sequence.
func parseNative(root *yaml.Node) (Rule, error) {
	var doc struct {
		header   `yaml:",inline"`
		Type     string      `yaml:"type"`
		GroupBy  []string    `yaml:"group_by"`
		Window   string      `yaml:"window"`
		Distinct *string     `yaml:"distinct"`
		Steps    []yaml.Node `yaml:"steps"`
		nativeStep
	}
	common := []string{"id", "title", "description", "level", "tags", "type", "group_by", "window"}
	keys, err := mapping(root)
	if err != nil {
		return Rule{}, err
	}
	if keys["type"] == nil {
		return Rule{}, errors.New("the rule needs either type: threshold, type: sequence, or Sigma's logsource and detection")
	}
	switch keys["type"].Value {
	case "threshold":
		_, err = mapping(root, append(common, "where", "min_count", "distinct")...)
	case "sequence":
		_, err = mapping(root, append(common, "steps")...)
	default:
		return Rule{}, at(keys["type"], fmt.Errorf("type %q is neither threshold nor sequence", keys["type"].Value))
	}
	if err != nil {
		return Rule{}, err
	}
	if err := root.Decode(&doc); err != nil {
		return Rule{}, err
	}
	rule, err := doc.rule(FormatNative)
	if err != nil {
		return Rule{}, err
	}
	if len(doc.GroupBy) < 1 || len(doc.GroupBy) > maxGroupBy {
		return Rule{}, fmt.Errorf("group_by must name 1 to %d fields", maxGroupBy)
	}
	if rule.groupBy, err = valueFields("group_by", doc.GroupBy...); err != nil {
		return Rule{}, err
	}
	if doc.Distinct != nil {
		counted, err := valueFields("distinct", *doc.Distinct)
		if err != nil {
			return Rule{}, err
		}
		rule.distinct = &counted[0]
	}
	rule.window, err = time.ParseDuration(doc.Window)
	if err != nil || rule.window < time.Second || rule.window > maxWindow {
		return Rule{}, fmt.Errorf("window %q must be a time from 1s to 24h, such as 5m", doc.Window)
	}
	if doc.Type == "threshold" {
		rule.counted, rule.minCount, err = readStep(root, false)
		rule.final = rule.counted
		return rule, err
	}
	return rule, readSequence(&rule, doc.Steps)
}

func readSequence(rule *Rule, steps []yaml.Node) (err error) {
	if len(steps) != 2 {
		return fmt.Errorf("a sequence has 2 steps, this one has %d", len(steps))
	}
	if rule.counted, rule.minCount, err = readStep(&steps[0], true); err != nil {
		return err
	}
	last := uint64(0)
	if rule.final, last, err = readStep(&steps[1], true); err != nil {
		return err
	}
	if last != 1 {
		return at(&steps[1], errors.New("min_count of the last step must be 1, because the first such event completes the sequence"))
	}
	if rule.counted.name == rule.final.name {
		return at(&steps[1], fmt.Errorf("both steps have the name %q", rule.final.name))
	}
	return nil
}

// readStep reads where and min_count, and the name if it is a step of a sequence.
func readStep(n *yaml.Node, named bool) (step, uint64, error) {
	if named {
		if _, err := mapping(n, "name", "where", "min_count"); err != nil {
			return step{}, 0, err
		}
	}
	var s nativeStep
	if err := n.Decode(&s); err != nil {
		return step{}, 0, err
	}
	switch {
	case named && (s.Name == "" || len(s.Name) > 64):
		return step{}, 0, at(n, errors.New("a step needs a name of at most 64 bytes"))
	case s.MinCount < 1:
		return step{}, 0, at(n, errors.New("min_count must be at least 1"))
	case s.Where.IsZero():
		return step{}, 0, at(n, errors.New("where is missing"))
	}
	where, err := selection(&s.Where, schema.Lookup)
	return step{s.Name, where}, s.MinCount, err
}

// valueFields returns fields that have a value to compare events by. key is where the rule
// names them.
func valueFields(key string, names ...string) ([]schema.Field, error) {
	var fields []schema.Field
	for _, name := range names {
		f, ok := schema.Lookup(name)
		if !ok || f.Name == "attributes" || f.Type == "DateTime64(3)" {
			return nil, fmt.Errorf("%s: %q isn't a field that events can be compared by", key, name)
		}
		if slices.Contains(fields, f) {
			return nil, fmt.Errorf("%s: %s is there twice", key, name)
		}
		fields = append(fields, f)
	}
	return fields, nil
}

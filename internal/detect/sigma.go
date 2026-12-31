package detect

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"go.yaml.in/yaml/v4"

	"sentrix/internal/schema"
	"sentrix/internal/store/clickhouse"
)

// A Sigma rule describes single events. Those of one host and source address that
// are no further apart than this become one alert.
const sigmaWindow = 5 * time.Minute

var sigmaGroup = []string{"host.name", "source.ip"}

const maxNesting = 50

// parseSigma reads the subset of Sigma that docs/RULES.md describes.
func parseSigma(root *yaml.Node) (Rule, error) {
	keys, err := mapping(root, "title", "id", "name", "related", "status", "description", "license", "references", "author", "date",
		"modified", "tags", "logsource", "detection", "fields", "falsepositives", "level", "scope")
	if err != nil {
		return Rule{}, err
	}
	if keys["logsource"] == nil || keys["detection"] == nil {
		return Rule{}, errors.New("a Sigma rule needs logsource and detection")
	}
	if s := keys["status"]; s != nil && s.Value == "unsupported" {
		return Rule{}, at(s, errors.New("the rule's own status says that it can't be used"))
	}
	var h header
	if err := root.Decode(&h); err != nil {
		return Rule{}, err
	}
	rule, err := h.rule(FormatSigma)
	if err != nil {
		return Rule{}, err
	}
	source, err := logSource(keys["logsource"])
	if err != nil {
		return Rule{}, err
	}
	where, err := detection(keys["detection"])
	if err != nil {
		return Rule{}, err
	}
	if rule.groupBy, err = valueFields("group_by", sigmaGroup...); err != nil {
		return Rule{}, err
	}
	rule.partialGroups, rule.window, rule.minCount = true, sigmaWindow, 1
	rule.counted = step{where: clickhouse.Condition{Op: clickhouse.All, Args: []clickhouse.Condition{source, where}}}
	rule.final = rule.counted
	return rule, nil
}

func is(name string, values ...string) clickhouse.Condition {
	f, _ := schema.Lookup(name)
	c := clickhouse.Condition{Op: clickhouse.Any}
	for _, v := range values {
		c.Args = append(c.Args, clickhouse.Condition{Op: clickhouse.Is, Field: f, Value: v})
	}
	return c
}

func both(a, b clickhouse.Condition) clickhouse.Condition {
	return clickhouse.Condition{Op: clickhouse.All, Args: []clickhouse.Condition{a, b}}
}

// The messages that Linux keeps in auth.log. The journal has them too, next to all
// others, and says so with the facility.
var linuxAuth = clickhouse.Condition{Op: clickhouse.Any, Args: []clickhouse.Condition{
	is("source_type", "linux.auth"),
	both(is("source_type", "journald"), is("attributes.log.syslog.facility.name", "auth", "authpriv")),
}}

// logSources maps category, product and service to the events they stand for.
var logSources = map[[3]string]clickhouse.Condition{
	{"", "linux", "auth"}:      linuxAuth,
	{"", "linux", "sshd"}:      both(linuxAuth, is("process.name", "sshd", "sshd-session", "sshd-auth")),
	{"", "linux", "sudo"}:      both(linuxAuth, is("process.name", "sudo")),
	{"", "linux", "auditd"}:    is("source_type", "linux.audit"),
	{"webserver", "", ""}:      is("source_type", "nginx.access"),
	{"webserver", "nginx", ""}: is("source_type", "nginx.access"),
}

func logSource(n *yaml.Node) (clickhouse.Condition, error) {
	keys, err := mapping(n, "category", "product", "service", "definition")
	if err != nil {
		return clickhouse.Condition{}, err
	}
	var source [3]string
	for i, name := range []string{"category", "product", "service"} {
		if keys[name] != nil {
			source[i] = keys[name].Value
		}
	}
	c, ok := logSources[source]
	if !ok {
		return clickhouse.Condition{}, at(n, errors.New("the SIEM has no events of this logsource; "+
			"use product: linux with service: auth, sshd, sudo or auditd, or category: webserver"))
	}
	return c, nil
}

func detection(n *yaml.Node) (clickhouse.Condition, error) {
	keys, err := mapping(n)
	if err != nil {
		return clickhouse.Condition{}, err
	}
	condition := keys["condition"]
	switch {
	case keys["timeframe"] != nil:
		return clickhouse.Condition{}, at(keys["timeframe"], errors.New("timeframe isn't supported; write a native threshold or sequence rule"))
	case condition == nil || condition.Kind != yaml.ScalarNode:
		return clickhouse.Condition{}, at(n, errors.New("detection needs one condition; a list isn't supported"))
	}
	p := conditionParser{selections: map[string]clickhouse.Condition{}, used: map[string]bool{}}
	for i := 0; i < len(n.Content); i += 2 {
		name := n.Content[i].Value
		if name == "condition" {
			continue
		}
		if p.selections[name], err = selection(n.Content[i+1]); err != nil {
			return clickhouse.Condition{}, err
		}
		p.names = append(p.names, name)
	}
	where, err := p.parse(condition.Value)
	if err != nil {
		return clickhouse.Condition{}, at(condition, fmt.Errorf("condition: %w", err))
	}
	return where, nil
}

// conditionParser reads a Sigma condition. From weakest to strongest: or, and,
// not, "1 of" and "all of", brackets.
type conditionParser struct {
	names      []string // of the selections, in the order of the rule
	selections map[string]clickhouse.Condition
	used       map[string]bool
	tokens     []string
	nesting    int
}

var conditionToken = regexp.MustCompile(`[()|]|[^\s()|]+`)

func (p *conditionParser) parse(text string) (clickhouse.Condition, error) {
	p.tokens = conditionToken.FindAllString(text, -1)
	c, err := p.or()
	if err != nil {
		return c, err
	}
	if next := p.peek(); next == "|" {
		return c, errors.New("aggregations after | aren't supported; write a native threshold rule")
	} else if next != "" {
		return c, fmt.Errorf("didn't expect %q", next)
	}
	for _, name := range p.names {
		// By convention a name with an underscore can be left out on purpose.
		if !p.used[name] && !strings.HasPrefix(name, "_") {
			return c, fmt.Errorf("%q isn't used", name)
		}
	}
	return c, nil
}

func (p *conditionParser) peek() string {
	if len(p.tokens) == 0 {
		return ""
	}
	return p.tokens[0]
}

func (p *conditionParser) accept(token string) bool {
	if p.peek() != token {
		return false
	}
	p.tokens = p.tokens[1:]
	return true
}

func (p *conditionParser) or() (clickhouse.Condition, error) {
	return p.list("or", clickhouse.Any, p.and)
}
func (p *conditionParser) and() (clickhouse.Condition, error) {
	return p.list("and", clickhouse.All, p.not)
}

func (p *conditionParser) list(word string, op clickhouse.Op, part func() (clickhouse.Condition, error)) (clickhouse.Condition, error) {
	first, err := part()
	if err != nil || p.peek() != word {
		return first, err
	}
	c := clickhouse.Condition{Op: op, Args: []clickhouse.Condition{first}}
	for p.accept(word) {
		next, err := part()
		if err != nil {
			return c, err
		}
		c.Args = append(c.Args, next)
	}
	return c, nil
}

func (p *conditionParser) not() (clickhouse.Condition, error) {
	if p.nesting++; p.nesting > maxNesting {
		return clickhouse.Condition{}, fmt.Errorf("more than %d levels of brackets and nots", maxNesting)
	}
	defer func() { p.nesting-- }()
	if !p.accept("not") {
		return p.operand()
	}
	c, err := p.not()
	return clickhouse.Condition{Op: clickhouse.Not, Args: []clickhouse.Condition{c}}, err
}

func (p *conditionParser) operand() (clickhouse.Condition, error) {
	if p.accept("(") {
		c, err := p.or()
		if err == nil && !p.accept(")") {
			err = errors.New("a closing bracket is missing")
		}
		return c, err
	}
	word := p.peek()
	if word == "" {
		return clickhouse.Condition{}, errors.New("it ends too early")
	}
	p.tokens = p.tokens[1:]
	if p.accept("of") {
		return p.quantified(word)
	}
	c, ok := p.selections[word]
	if !ok {
		return c, fmt.Errorf("%q isn't defined", word)
	}
	p.used[word] = true
	return c, nil
}

// quantified reads what follows "1 of" or "all of".
func (p *conditionParser) quantified(quantity string) (clickhouse.Condition, error) {
	op := clickhouse.Any
	switch quantity {
	case "1":
	case "all":
		op = clickhouse.All
	default:
		return clickhouse.Condition{}, fmt.Errorf(`"%s of" isn't supported; use "1 of" or "all of"`, quantity)
	}
	pattern := p.peek()
	if pattern == "" {
		return clickhouse.Condition{}, errors.New("it ends too early")
	}
	p.tokens = p.tokens[1:]
	var fits func(name string) bool
	if pattern == "them" {
		fits = func(name string) bool { return !strings.HasPrefix(name, "_") }
	} else {
		fits = regexp.MustCompile(`^` + strings.ReplaceAll(regexp.QuoteMeta(pattern), `\*`, `.*`) + `$`).MatchString
	}
	c := clickhouse.Condition{Op: op}
	for _, name := range p.names {
		if fits(name) {
			c.Args = append(c.Args, p.selections[name])
			p.used[name] = true
		}
	}
	if len(c.Args) == 0 {
		return c, fmt.Errorf("no name fits %q", pattern)
	}
	return c, nil
}

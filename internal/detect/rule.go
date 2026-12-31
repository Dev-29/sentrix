package detect

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"go.yaml.in/yaml/v4"

	"sentrix/internal/schema"
	"sentrix/internal/store/clickhouse"
)

const (
	maxSource      = 64 << 10
	maxComparisons = 500
	maxTitle       = 256
	maxAuthor      = 1000
	maxGroupBy     = 5
	maxWindow      = 24 * time.Hour
)

// Values of Rule.Format.
const (
	FormatNative = "native"
	FormatSigma  = "sigma"
)

var levels = []string{"informational", "low", "medium", "high", "critical"}

// Rule is a detection rule that is ready to run.
type Rule struct {
	ID, Title, Level, Format string
	Description, Author      string
	Tags                     []string // such as attack.t1110

	groupBy       []schema.Field
	partialGroups bool // events that lack a groupBy field are a group too
	window        time.Duration
	minCount      uint64
	distinct      *schema.Field // minCount is about its different values, not about events
	counted       step          // events that must reach minCount within the window
	final         step          // events that can complete a match
}

type step struct {
	name  string
	where clickhouse.Condition
}

// Parse reads a rule in either format. It refuses anything it doesn't support,
// because ignoring it would change what the rule means.
func Parse(source []byte) (Rule, error) {
	if len(source) > maxSource {
		return Rule{}, fmt.Errorf("the rule is larger than %d bytes", maxSource)
	}
	var doc yaml.Node
	if err := yaml.Load(source, &doc); err != nil {
		return Rule{}, err
	}
	root := &doc
	if doc.Kind == yaml.DocumentNode && len(doc.Content) == 1 {
		root = doc.Content[0]
	}
	keys, err := mapping(root)
	if err != nil {
		return Rule{}, err
	}
	var rule Rule
	if keys["detection"] != nil || keys["logsource"] != nil {
		rule, err = parseSigma(root)
	} else {
		rule, err = parseNative(root)
	}
	if err != nil {
		return Rule{}, err
	}
	return rule, rule.check()
}

// header is what both formats have in common.
type header struct {
	ID          string   `yaml:"id"`
	Title       string   `yaml:"title"`
	Description string   `yaml:"description"`
	Author      string   `yaml:"author"`
	Level       string   `yaml:"level"`
	Tags        []string `yaml:"tags"`
}

var (
	uuid = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	tag  = regexp.MustCompile(`^[a-z0-9_-]+(\.[a-z0-9_-]+)+$`)
)

func (h header) rule(format string) (Rule, error) {
	id := strings.ToLower(h.ID)
	switch {
	case !uuid.MatchString(id):
		return Rule{}, fmt.Errorf("id %q is not a UUID; alerts need it to know their rule", h.ID)
	case strings.TrimSpace(h.Title) == "" || len(h.Title) > maxTitle || strings.ContainsFunc(h.Title, unicode.IsControl):
		return Rule{}, fmt.Errorf("title must be one line of 1 to %d bytes", maxTitle)
	case len(h.Author) > maxAuthor || strings.ContainsFunc(h.Author, unicode.IsControl):
		return Rule{}, fmt.Errorf("author must be one line of up to %d bytes", maxAuthor)
	case !slices.Contains(levels, h.Level):
		return Rule{}, fmt.Errorf("level %q is not one of %s", h.Level, strings.Join(levels, ", "))
	}
	for _, t := range h.Tags {
		if !tag.MatchString(t) {
			return Rule{}, fmt.Errorf("tag %q must look like attack.t1110", t)
		}
	}
	return Rule{ID: id, Title: h.Title, Level: h.Level, Format: format, Description: strings.TrimSpace(h.Description), Author: h.Author, Tags: h.Tags}, nil
}

// check makes sure that the rule can become a query.
func (r Rule) check() error {
	size := 0
	for _, s := range []step{r.counted, r.final} {
		if err := s.where.Validate(); err != nil {
			return err
		}
		size += s.where.Size()
	}
	if size > maxComparisons {
		return fmt.Errorf("the rule has %d comparisons, more than the limit of %d", size, maxComparisons)
	}
	return nil
}

// mapping returns the values of a YAML mapping by key. If allowed is given, any
// other key is an error.
func mapping(n *yaml.Node, allowed ...string) (map[string]*yaml.Node, error) {
	if n.Kind != yaml.MappingNode {
		return nil, at(n, errors.New("want names with values, such as title: SSH brute force"))
	}
	values := map[string]*yaml.Node{}
	for i := 0; i < len(n.Content); i += 2 {
		key := n.Content[i]
		switch {
		case key.Kind != yaml.ScalarNode:
			return nil, at(key, errors.New("a name must be plain text"))
		case values[key.Value] != nil:
			return nil, at(key, fmt.Errorf("%q is there twice", key.Value))
		case allowed != nil && !slices.Contains(allowed, key.Value):
			return nil, at(key, fmt.Errorf("%q isn't supported; use %s", key.Value, strings.Join(allowed, ", ")))
		}
		values[key.Value] = n.Content[i+1]
	}
	return values, nil
}

func at(n *yaml.Node, err error) error { return fmt.Errorf("line %d: %w", n.Line, err) }

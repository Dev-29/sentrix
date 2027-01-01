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
		"modified", "tags", "logsource", "detection", "fields", "falsepositives", "level", "scope", "simulation", "regression_tests_path")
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
	where, err := detection(keys["detection"], source.fields)
	if err != nil {
		return Rule{}, err
	}
	if rule.groupBy, err = valueFields("group_by", sigmaGroup...); err != nil {
		return Rule{}, err
	}
	rule.partialGroups, rule.window, rule.minCount = true, sigmaWindow, 1
	rule.counted = step{where: clickhouse.Condition{Op: clickhouse.All, Args: []clickhouse.Condition{source.where, where}}}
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

// eventSource is what a logsource stands for: some of the events, and what their fields
// are called.
type eventSource struct {
	where  clickhouse.Condition
	fields fieldNames
}

// logSources is by category, product and service.
var logSources = map[[3]string]eventSource{
	{"", "linux", "auth"}:      {linuxAuth, ownField},
	{"", "linux", "sshd"}:      {both(linuxAuth, is("process.name", "sshd", "sshd-session", "sshd-auth")), ownField},
	{"", "linux", "sudo"}:      {both(linuxAuth, is("process.name", "sudo")), ownField},
	{"", "linux", "auditd"}:    {is("source_type", "linux.audit"), ownField},
	{"webserver", "", ""}:      {is("event.category", "web"), webField},
	{"webserver", "nginx", ""}: {is("source_type", "nginx.access"), webField},

	{"process_creation", "windows", ""}: {windows("event.action", "process_start"), processField},
	{"ps_script", "windows", ""}:        {windows("event.action", "powershell_script"), windowsField},
	{"", "windows", "security"}:         {windows("attributes.winlog.channel", "Security"), windowsField},
	{"", "windows", "system"}:           {windows("attributes.winlog.channel", "System"), windowsField},
	{"", "windows", "powershell"}:       {windows("attributes.winlog.channel", "Microsoft-Windows-PowerShell/Operational"), windowsField},
	{"", "windows", "windefend"}:        {windows("attributes.winlog.channel", "Microsoft-Windows-Windows Defender/Operational"), defenderField},

	// Only Sysmon records these.
	{"network_connection", "windows", ""}:   {windows("event.action", "network_connection"), sysmonField},
	{"dns_query", "windows", ""}:            {windows("event.action", "dns_query"), sysmonField},
	{"file_event", "windows", ""}:           {windows("event.action", "file_create"), sysmonField},
	{"file_change", "windows", ""}:          {windows("event.action", "file_time_change"), sysmonField},
	{"file_delete", "windows", ""}:          {windows("event.action", "file_delete"), sysmonField},
	{"create_stream_hash", "windows", ""}:   {windows("event.action", "file_stream_create"), sysmonField},
	{"registry_add", "windows", ""}:         {windows("event.action", "registry_create"), sysmonField},
	{"registry_delete", "windows", ""}:      {windows("event.action", "registry_delete"), sysmonField},
	{"registry_set", "windows", ""}:         {windows("event.action", "registry_set"), sysmonField},
	{"registry_event", "windows", ""}:       {windows("event.action", "registry_create", "registry_delete", "registry_set", "registry_rename"), sysmonField},
	{"process_access", "windows", ""}:       {windows("event.action", "process_access"), sysmonField},
	{"process_tampering", "windows", ""}:    {windows("event.action", "process_tampering"), sysmonField},
	{"create_remote_thread", "windows", ""}: {windows("event.action", "remote_thread"), sysmonField},
	{"pipe_created", "windows", ""}:         {windows("event.action", "pipe_create", "pipe_connect"), sysmonField},
	{"wmi_event", "windows", ""}:            {windows("event.action", "wmi_subscription_change"), sysmonField},
	{"driver_load", "windows", ""}:          {windows("event.action", "driver_load"), sysmonField},
	{"sysmon_status", "windows", ""}:        {windows("event.action", "sysmon_state_change", "sysmon_config_change"), sysmonField},
	{"sysmon_error", "windows", ""}:         {windows("event.action", "sysmon_error"), sysmonField},
	{"", "windows", "sysmon"}:               {windows("attributes.winlog.channel", "Microsoft-Windows-Sysmon/Operational"), sysmonField},
}

// webFields are the names that public rules have for the parts of a request, from the logs of
// IIS. In these rules, cs-uri-query is the whole address and not only what follows the
// question mark. It can be written in the way it was sent or decoded.
var webFields = map[string][]string{
	"cs-uri-query":  {"url.decoded", "url.path", "url.query"},
	"cs-uri":        {"url.decoded", "url.path", "url.query"},
	"cs-uri-stem":   {"url.path"},
	"cs-method":     {"http.request.method"},
	"cs-host":       {"url.domain"},
	"cs-referer":    {"http.request.referrer"},
	"cs-user-agent": {"user_agent.original"},
	"sc-status":     {"http.response.status_code"},
	anyText:         {"url.decoded", "url.path", "url.query", "http.request.referrer", "user_agent.original"},
}

func webField(name string) []schema.Field {
	switch name {
	case "c-ip":
		name = "source.ip"
	case "cs-username":
		name = "user.name"
	}
	var fields []schema.Field
	for _, attribute := range webFields[name] {
		fields = append(fields, ownField(schema.AttributePrefix+attribute)...)
	}
	if fields == nil {
		return ownField(name)
	}
	return fields
}

func windows(name string, values ...string) clickhouse.Condition {
	return both(is("source_type", "windows.eventlog"), is(name, values...))
}

// processFields are Sysmon's names for what is known about the start of a program. Public
// rules use them for the event 4688 of Windows too, which has only the first ones.
var processFields = map[string]string{
	"Image":          "process.executable",
	"CommandLine":    "process.command_line",
	"ProcessId":      "process.pid",
	"ParentImage":    "attributes.process.parent.executable",
	"IntegrityLevel": "attributes.process.integrity_level",
	"Provider_Name":  "attributes.winlog.provider_name",

	"OriginalFileName":  eventData + "OriginalFileName",
	"Description":       eventData + "Description",
	"Product":           eventData + "Product",
	"Company":           eventData + "Company",
	"FileVersion":       eventData + "FileVersion",
	"Hashes":            eventData + "Hashes",
	"CurrentDirectory":  eventData + "CurrentDirectory",
	"User":              eventData + "User",
	"LogonId":           eventData + "LogonId",
	"ParentCommandLine": eventData + "ParentCommandLine",
	"ParentProcessId":   eventData + "ParentProcessId",
	"ParentUser":        eventData + "ParentUser",
}

const eventData = schema.AttributePrefix + "winlog.event_data."

func processField(name string) []schema.Field {
	if own, ok := processFields[name]; ok {
		name = own
	}
	return ownField(name)
}

var valueName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_ ]*$`)

// windowsField reads the names of the values in an event of Windows. There are thousands,
// so any name is possible. Data stands for values without a name, which can't be told
// apart.
func windowsField(name string) []schema.Field {
	if own := ownField(name); own != nil {
		return own
	}
	switch name {
	case "EventID":
		name = "attributes.winlog.event_id"
	case "Channel":
		name = "attributes.winlog.channel"
	case "Provider_Name":
		name = "attributes.winlog.provider_name"
	case "Data":
		return nil
	default:
		if !valueName.MatchString(name) {
			return nil
		}
		name = eventData + name
	}
	return ownField(name)
}

var wordStart = regexp.MustCompile(`([a-z])_?([A-Z])`)

// defenderField reads names such as NewValue in public rules. Defender's log has them
// with spaces, as New Value.
func defenderField(name string) []schema.Field {
	if own := ownField(name); own != nil {
		return own
	}
	if name != "EventID" && name != "Provider_Name" {
		name = wordStart.ReplaceAllString(name, "$1 $2")
	}
	return windowsField(name)
}

// sysmonFields are Sysmon's names for values that have a field. All others keep the name
// that windowsField gives them.
var sysmonFields = map[string]string{
	"Image":           "process.executable",
	"SourceImage":     "process.executable",
	"TargetImage":     "attributes.process.target.executable",
	"TargetFilename":  "attributes.file.path",
	"ImageLoaded":     "attributes.file.path",
	"TargetObject":    "attributes.registry.path",
	"Details":         "attributes.registry.data",
	"QueryName":       "attributes.dns.question.name",
	"SourcePort":      "source.port",
	"DestinationPort": "destination.port",

	"SourceIp|cidr":      "source.ip",
	"DestinationIp|cidr": "destination.ip",
}

func sysmonField(name string) []schema.Field {
	if own, ok := sysmonFields[name]; ok {
		return ownField(own)
	}
	return windowsField(name)
}

func logSource(n *yaml.Node) (eventSource, error) {
	keys, err := mapping(n, "category", "product", "service", "definition")
	if err != nil {
		return eventSource{}, err
	}
	var source [3]string
	for i, name := range []string{"category", "product", "service"} {
		if keys[name] != nil {
			source[i] = keys[name].Value
		}
	}
	c, ok := logSources[source]
	if !ok {
		return eventSource{}, at(n, errors.New("the SIEM has no events of this logsource; use product: linux with service: auth, sshd, sudo or auditd, "+
			"product: windows with service: security, system, powershell, windefend or sysmon or with a category from docs/RULES.md, or category: webserver"))
	}
	return c, nil
}

func detection(n *yaml.Node, fields fieldNames) (clickhouse.Condition, error) {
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
		if p.selections[name], err = selection(n.Content[i+1], fields); err != nil {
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

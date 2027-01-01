package detect

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"sentrix/internal/store/clickhouse"
)

const nativeHead = "id: 6f1c7f0e-6a55-4d0c-9d0f-0a8f5c1b7e21\ntitle: T\nlevel: high\n"

func sigmaRule(detection string) string {
	return "title: T\nid: 6f1c7f0e-6a55-4d0c-9d0f-0a8f5c1b7e21\nlevel: low\nlogsource: {category: webserver}\ndetection:\n" +
		"  " + strings.ReplaceAll(detection, "\n", "\n  ") + "\n"
}

// text writes a condition in a short form.
func text(c clickhouse.Condition) string {
	var parts []string
	for _, a := range c.Args {
		parts = append(parts, text(a))
	}
	switch c.Op {
	case clickhouse.All:
		return "(" + strings.Join(parts, " and ") + ")"
	case clickhouse.Any:
		return "(" + strings.Join(parts, " or ") + ")"
	case clickhouse.Not:
		return "not " + parts[0]
	}
	op := map[clickhouse.Op]string{clickhouse.Is: "=", clickhouse.Contains: "~", clickhouse.StartsWith: "^", clickhouse.EndsWith: "$", clickhouse.InNetwork: "in"}[c.Op]
	return c.Field.Name + op + c.Value
}

func TestSigmaDetection(t *testing.T) {
	for name, tc := range map[string]struct{ detection, want string }{
		"map is and, list is or": {
			"s: {user.name: a, source.port: [22, 23]}\ncondition: s", "(user.name=a and (source.port=22 or source.port=23))"},
		"list of maps": {"s: [{user.name: a}, {user.name: b, event.action: c}]\ncondition: s", "(user.name=a or (user.name=b and event.action=c))"},
		"modifiers": {
			"s: {raw|contains: a, raw|startswith: b, raw|endswith: c, source.ip|cidr: 10.0.0.0/8}\ncondition: s",
			"(raw~a and raw^b and raw$c and source.ipin10.0.0.0/8)"},
		"wildcards at the ends": {"s: {raw: ['*a*', 'b*', '*c'], user.name|startswith: '*d'}\ncondition: s", "((raw~a or raw^b or raw$c) and user.name~d)"},
		"backslashes": {
			`s: {raw: ['C:\Windows', 'a\\b', 'a\*b\?', 'a\\*', 'a\\\*', 'a\\\\b']}` + "\ncondition: s",
			`(raw=C:\Windows or raw=a\b or raw=a*b? or raw^a\ or raw=a\* or raw=a\\b)`},
		"values as they are written": {
			"s: {source.geo.country: NO, user.name: [yes, 010, 1.10, 2026-12-29]}\ncondition: s",
			"(source.geo.country=NO and (user.name=yes or user.name=010 or user.name=1.10 or user.name=2026-12-29))"},
		"precedence": {
			"a: {raw: a}\nb: {raw: b}\nc: {raw: c}\ncondition: a or b and not c", "(raw=a or (raw=b and not raw=c))"},
		"brackets": {
			"a: {raw: a}\nb: {raw: b}\nc: {raw: c}\ncondition: (a or b) and not (c)", "((raw=a or raw=b) and not raw=c)"},
		"1 of, all of": {
			"a1: {raw: a}\na2: {raw: b}\nc: {raw: c}\ncondition: all of a* and not 1 of c*", "((raw=a and raw=b) and not (raw=c))"},
		"1 of them": {"a: {raw: a}\nb: {raw: b}\n_c: {raw: c}\ncondition: 1 of them", "(raw=a or raw=b)"},
	} {
		t.Run(name, func(t *testing.T) {
			rule, err := Parse([]byte(sigmaRule(tc.detection)))
			if err != nil {
				t.Fatal(err)
			}
			if got, want := text(rule.counted.where), "((event.category=web) and "+tc.want+")"; got != want {
				t.Errorf("got  %s\nwant %s", got, want)
			}
			if rule.Format != FormatSigma || rule.minCount != 1 || rule.window != sigmaWindow || !rule.partialGroups {
				t.Errorf("rule: %+v", rule)
			}
		})
	}
}

// Rules from the public collection use the names in the logs of IIS.
func TestSigmaForWebServers(t *testing.T) {
	anywhere := func(value string) string {
		return fmt.Sprintf("(attributes.url.decoded~%[1]s or attributes.url.path~%[1]s or attributes.url.query~%[1]s or attributes.http.request.referrer~%[1]s or attributes.user_agent.original~%[1]s)", value)
	}
	for name, tc := range map[string]struct{ detection, want string }{
		"address": {"s: {cs-uri-query|contains: a}", "(attributes.url.decoded~a or attributes.url.path~a or attributes.url.query~a)"},
		"parts of a request": {
			"s: {cs-method: POST, sc-status: 200, cs-uri-stem|endswith: .php, cs-user-agent|startswith: a, cs-referer: b, cs-host: c, cs-username: d, c-ip|cidr: 10.0.0.0/8}",
			"(attributes.http.request.method=POST and attributes.http.response.status_code=200 and attributes.url.path$.php and attributes.user_agent.original^a and " +
				"attributes.http.request.referrer=b and attributes.url.domain=c and user.name=d and source.ipin10.0.0.0/8)"},
		"own names":                 {"s: {attributes.url.decoded|contains: a}", "attributes.url.decoded~a"},
		"each text in one of them":  {"s: {cs-uri|contains|all: [a, b]}", "((attributes.url.decoded~a or attributes.url.path~a or attributes.url.query~a) and (attributes.url.decoded~b or attributes.url.path~b or attributes.url.query~b))"},
		"texts without a field":     {"s: [a, '*b*']", "(" + anywhere("a") + " or " + anywhere("b") + ")"},
		"texts and a block of them": {"s: [a, {cs-method: GET}]", "(" + anywhere("a") + " or attributes.http.request.method=GET)"},
	} {
		t.Run(name, func(t *testing.T) {
			rule, err := Parse([]byte(sigmaRule(tc.detection + "\ncondition: s")))
			if err != nil {
				t.Fatal(err)
			}
			if got, want := text(rule.counted.where), "((event.category=web) and "+tc.want+")"; got != want {
				t.Errorf("got  %s\nwant %s", got, want)
			}
		})
	}
}

// The license of the public rules asks for their authors in every message about a match.
func TestAlertNamesTheAuthor(t *testing.T) {
	for author, want := range map[string]string{"": "", "author: 'A. Writer (Example), @someone'\n": "rule by A. Writer (Example), @someone"} {
		rule, err := Parse([]byte(author + sigmaRule("s: {raw: a}\ncondition: s")))
		if err != nil {
			t.Fatal(err)
		}
		if got := rule.alert(Match{Group: []string{"h", ""}}).Detail; got != want {
			t.Errorf("detail %q, want %q", got, want)
		}
	}
}

// windowsRule returns a Sigma rule about events of Windows.
func windowsRule(source, detection string) string {
	return strings.Replace(sigmaRule(detection+"\ncondition: s"), "category: webserver", "product: windows, "+source, 1)
}

// Rules from the public collection use the names of Sysmon and of the event log.
func TestSigmaForWindows(t *testing.T) {
	const (
		started = "((source_type=windows.eventlog) and (event.action=process_start))"
		channel = "((source_type=windows.eventlog) and (attributes.winlog.channel="
		did     = "((source_type=windows.eventlog) and (event.action="
	)
	for name, tc := range map[string]struct{ source, detection, want string }{
		"program": {"category: process_creation", `s: {Image|endswith: '\cmd.exe', CommandLine|contains|all: [' /c ', echo]}`,
			started + ` and (process.executable$\cmd.exe and (process.command_line~ /c  and process.command_line~echo))`},
		"parent": {"category: process_creation", `s: {ParentImage: 'C:\a.exe', IntegrityLevel: High}`,
			started + ` and (attributes.process.parent.executable=C:\a.exe and attributes.process.integrity_level=High)`},
		"only Sysmon": {"category: process_creation", `s: [{OriginalFileName: a.exe}, {ParentCommandLine|startswith: b}]`,
			started + ` and (attributes.winlog.event_data.OriginalFileName=a.exe or attributes.winlog.event_data.ParentCommandLine^b)`},
		"dashes": {"category: process_creation", `s: {CommandLine|contains|windash: [' -a-b ', c]}`,
			started + ` and (process.command_line~ -a-b  or process.command_line~ /a-b  or process.command_line~ –a-b  or process.command_line~ —a-b  or process.command_line~ ―a-b  or process.command_line~c)`},
		"own names": {"category: process_creation", `s: {process.name: cmd.exe, attributes.x: y}`, started + ` and (process.name=cmd.exe and attributes.x=y)`},
		"script": {"category: ps_script", `s: {ScriptBlockText|contains: a}`,
			`((source_type=windows.eventlog) and (event.action=powershell_script)) and attributes.winlog.event_data.ScriptBlockText~a`},
		"security": {"service: security", `s: {EventID: [4720, 4726], TargetUserName: a}`,
			channel + `Security)) and ((attributes.winlog.event_id=4720 or attributes.winlog.event_id=4726) and attributes.winlog.event_data.TargetUserName=a)`},
		"system": {"service: system", `s: {Provider_Name: Service Control Manager}`,
			channel + `System)) and attributes.winlog.provider_name=Service Control Manager`},
		"PowerShell": {"service: powershell", `s: {EventID: 4104}`, channel + `Microsoft-Windows-PowerShell/Operational)) and attributes.winlog.event_id=4104`},
		"Defender": {"service: windefend", `s: {New Value|contains: a}`,
			channel + `Microsoft-Windows-Windows Defender/Operational)) and attributes.winlog.event_data.New Value~a`},
		"Defender's names without spaces": {"service: windefend", `s: {EventID: 5007, NewValue|contains: a, Feature_Name: b, Path: c, process.name: d}`,
			channel + `Microsoft-Windows-Windows Defender/Operational)) and (attributes.winlog.event_id=5007 and attributes.winlog.event_data.New Value~a and attributes.winlog.event_data.Feature Name=b and attributes.winlog.event_data.Path=c and process.name=d)`},
		"connection": {"category: network_connection", `s: {Image|endswith: '\a.exe', Initiated: 'true', DestinationPort: 443, DestinationIp|cidr: 10.0.0.0/8}`,
			did + `network_connection)) and (process.executable$\a.exe and attributes.winlog.event_data.Initiated=true and destination.port=443 and destination.ipin10.0.0.0/8)`},
		"address as text": {"category: network_connection", `s: {DestinationIp|startswith: '10.', DestinationHostname|endswith: .example}`,
			did + `network_connection)) and (attributes.winlog.event_data.DestinationIp^10. and attributes.winlog.event_data.DestinationHostname$.example)`},
		"DNS":            {"category: dns_query", `s: {QueryName|endswith: .onion}`, did + `dns_query)) and attributes.dns.question.name$.onion`},
		"new file":       {"category: file_event", `s: {TargetFilename|contains: a}`, did + `file_create)) and attributes.file.path~a`},
		"registry value": {"category: registry_set", `s: {TargetObject|endswith: '\Run\a', Details: DWORD (0x00000001)}`, did + `registry_set)) and (attributes.registry.path$\Run\a and attributes.registry.data=DWORD (0x00000001))`},
		"registry": {"category: registry_event", `s: {EventType: SetValue}`,
			`((source_type=windows.eventlog) and (event.action=registry_create or event.action=registry_delete or event.action=registry_set or event.action=registry_rename)) and attributes.winlog.event_data.EventType=SetValue`},
		"memory": {"category: process_access", `s: {SourceImage|endswith: a, TargetImage|endswith: '\lsass.exe', GrantedAccess: '0x1010'}`,
			did + `process_access)) and (process.executable$a and attributes.process.target.executable$\lsass.exe and attributes.winlog.event_data.GrantedAccess=0x1010)`},
		"pipe": {"category: pipe_created", `s: {PipeName|startswith: '\a_'}`,
			`((source_type=windows.eventlog) and (event.action=pipe_create or event.action=pipe_connect)) and attributes.winlog.event_data.PipeName^\a_`},
		"all of Sysmon": {"service: sysmon", `s: {EventID: 16}`, channel + `Microsoft-Windows-Sysmon/Operational)) and attributes.winlog.event_id=16`},
	} {
		t.Run(name, func(t *testing.T) {
			rule, err := Parse([]byte(windowsRule(tc.source, tc.detection)))
			if err != nil {
				t.Fatal(err)
			}
			if got, want := text(rule.counted.where), "("+tc.want+")"; got != want {
				t.Errorf("got  %s\nwant %s", got, want)
			}
		})
	}
}

func TestNativeRules(t *testing.T) {
	where := "where: {user.name: a}\nmin_count: 7\n"
	rule, err := Parse([]byte(nativeHead + "type: threshold\ngroup_by: [source.ip]\nwindow: 90s\ntags: [attack.t1110]\n" + where))
	if err != nil {
		t.Fatal(err)
	}
	if rule.window != 90*time.Second || rule.minCount != 7 || text(rule.counted.where) != "user.name=a" || text(rule.final.where) != "user.name=a" ||
		rule.partialGroups || rule.Level != "high" || rule.Format != FormatNative || len(rule.groupBy) != 1 {
		t.Errorf("threshold: %+v", rule)
	}
	if rule.distinct != nil {
		t.Errorf("distinct: %+v", rule.distinct)
	}
	rule, err = Parse([]byte(nativeHead + "type: threshold\ngroup_by: [source.ip]\nwindow: 90s\ndistinct: attributes.x\n" + where))
	if err != nil {
		t.Fatal(err)
	}
	if rule.distinct == nil || rule.distinct.Name != "attributes.x" || rule.minCount != 7 {
		t.Errorf("distinct: %+v", rule)
	}
	rule, err = Parse([]byte(nativeHead + `
type: sequence
group_by: [source.ip, attributes.x]
window: 5m
steps:
  - {name: one, where: {user.name: a}, min_count: 3}
  - {name: two, where: [{user.name: b}, {user.name: c}], min_count: 1}
`))
	if err != nil {
		t.Fatal(err)
	}
	if rule.minCount != 3 || rule.counted.name != "one" || rule.final.name != "two" || text(rule.final.where) != "(user.name=b or user.name=c)" {
		t.Errorf("sequence: %+v", rule)
	}
}

// Whatever isn't supported must be refused, never ignored.
func TestUnsupportedRulesAreRefused(t *testing.T) {
	native := func(rest string) string { return nativeHead + rest }
	threshold := func(change, to string) string {
		return strings.Replace(native("type: threshold\ngroup_by: [source.ip]\nwindow: 5m\nwhere: {user.name: a}\nmin_count: 2\n"), change, to, 1)
	}
	steps := func(second string) string {
		return native("type: sequence\ngroup_by: [source.ip]\nwindow: 5m\nsteps:\n- {name: a, where: {user.name: a}, min_count: 2}\n" + second)
	}
	for name, tc := range map[string]struct{ rule, want string }{
		"empty":         {"", "no documents"},
		"no mapping":    {"- a", "want names with values"},
		"two documents": {threshold("", "") + "---\na: b\n", "document"},
		"no type":       {native("group_by: [source.ip]"), "needs either type"},
		"other type":    {threshold("threshold", "anomaly"), `type "anomaly" is neither`},
		"unknown key":   {threshold("min_count", "min_cuont"), `"min_cuont" isn't supported`},
		"key twice":     {threshold("level: high", "level: high\nlevel: low"), "twice"},
		"no id":         {threshold("id: 6f1c7f0e-6a55-4d0c-9d0f-0a8f5c1b7e21\n", ""), "not a UUID"},
		"level":         {threshold("high", "urgent"), `level "urgent"`},
		"title":         {threshold("title: T", `title: "a\nb"`), "title must be one line"},
		"author": {strings.Replace(sigmaRule("s: {raw: a}\ncondition: s"), "level: low", `level: low
author: "a\nb"`, 1), "author must be one line"},
		"native author":     {threshold("level: high", "level: high\nauthor: a"), `"author" isn't supported`},
		"tag":               {threshold("type:", "tags: [T1110]\ntype:"), `tag "T1110"`},
		"no group":          {threshold("[source.ip]", "[]"), "group_by must name"},
		"unknown group":     {threshold("[source.ip]", "[source_ip]"), `"source_ip"`},
		"group by time":     {threshold("[source.ip]", "['@timestamp']"), `"@timestamp"`},
		"group twice":       {threshold("[source.ip]", "[source.ip, source.ip]"), "twice"},
		"window unit":       {threshold("5m", "300"), "window"},
		"window too long":   {threshold("5m", "25h"), "window"},
		"min_count 0":       {threshold("min_count: 2", "min_count: 0"), "min_count must be at least 1"},
		"min_count -1":      {threshold("min_count: 2", "min_count: -1"), "line 8"},
		"where missing":     {threshold("where: {user.name: a}\n", ""), "where is missing"},
		"unknown field":     {threshold("user.name: a", "user: a"), `unknown field "user"`},
		"SQL as a field":    {threshold("user.name: a", "'1=1) OR (user_name': a"), "unknown field"},
		"count unknown":     {threshold("min_count", "distinct: user\nmin_count"), `distinct: "user"`},
		"count times":       {threshold("min_count", "distinct: '@timestamp'\nmin_count"), `distinct: "@timestamp"`},
		"count all values":  {threshold("min_count", "distinct: attributes\nmin_count"), `distinct: "attributes"`},
		"count nothing":     {threshold("min_count", "distinct: ''\nmin_count"), `distinct: ""`},
		"count two":         {threshold("min_count", "distinct: [user.name, source.ip]\nmin_count"), "line 8"},
		"count in steps":    {strings.Replace(steps("- {name: b, where: {user.name: b}, min_count: 1}"), "steps:", "distinct: user.name\nsteps:", 1), `"distinct" isn't supported`},
		"steps in both":     {threshold("where:", "steps: []\nwhere:"), `"steps" isn't supported`},
		"one step":          {steps(""), "a sequence has 2 steps"},
		"last step's count": {steps("- {name: b, where: {user.name: b}, min_count: 2}"), "min_count of the last step must be 1"},
		"same names":        {steps("- {name: a, where: {user.name: b}, min_count: 1}"), "both steps"},
		"step without name": {steps("- {where: {user.name: b}, min_count: 1}"), "needs a name"},

		"re":                  {sigmaRule("s: {raw|re: a.*b}\ncondition: s"), `"re" isn't supported`},
		"windash alone":       {sigmaRule("s: {raw|windash: ' -a'}\ncondition: s"), `"windash" isn't supported`},
		"all with windash":    {sigmaRule("s: {raw|contains|all|windash: [' -a', b]}\ncondition: s"), `"contains|all|windash" isn't supported`},
		"too many dashes":     {sigmaRule("s: {raw|contains|windash: '" + strings.Repeat(" -a", 5000) + "'}\ncondition: s"), "too many dashes"},
		"all, turned round":   {sigmaRule("s: {raw|all|contains: [a, b]}\ncondition: s"), `"all|contains" isn't supported`},
		"all of one":          {sigmaRule("s: {raw|contains|all: a}\ncondition: s"), "all needs a list"},
		"cased":               {sigmaRule("s: {raw|cased: a}\ncondition: s"), `"cased" isn't supported`},
		"gt":                  {sigmaRule("s: {source.port|gt: 5}\ncondition: s"), `"gt" isn't supported`},
		"null":                {sigmaRule("s: {user.name: null}\ncondition: s"), "null and empty"},
		"nothing after colon": {sigmaRule("s:\n  user.name:\ncondition: s"), "null and empty"},
		"empty value":         {sigmaRule("s: {user.name: ''}\ncondition: s"), "null and empty"},
		"empty list":          {sigmaRule("s: {user.name: []}\ncondition: s"), "nothing to compare"},
		"empty selection":     {sigmaRule("s: {}\ncondition: s"), "nothing to compare"},
		"keywords":            {windowsRule("service: security", "s: [a, b]"), "keyword searches"},
		"keywords in native":  {threshold("{user.name: a}", "[a, b]"), "keyword searches"},
		"empty keyword":       {sigmaRule("s: [a, '']\ncondition: s"), "null and empty"},
		"list as a keyword":   {sigmaRule("s: [a, [b]]\ncondition: s"), "want a value"},
		"no name":             {sigmaRule("s: {'': a}\ncondition: s"), `unknown field ""`},
		"only a modifier":     {sigmaRule("s: {'|contains': a}\ncondition: s"), `unknown field ""`},
		"cookies":             {sigmaRule("s: {cs-cookie|contains: a}\ncondition: s"), `unknown field "cs-cookie"`},
		"wildcard inside":     {sigmaRule("s: {raw: 'a*b'}\ncondition: s"), "wildcards are supported only"},
		"question mark":       {sigmaRule("s: {raw: 'a?'}\ncondition: s"), "wildcards are supported only"},
		"only a wildcard":     {sigmaRule("s: {raw: '*'}\ncondition: s"), "fits everything"},
		"alias":               {sigmaRule("s: {raw: &x a}\nt: {raw: *x}\ncondition: s or t"), "want a value"},
		"contains on a port":  {sigmaRule("s: {source.port|contains: 2}\ncondition: s"), "isn't text"},
		"contains on an IP":   {sigmaRule("s: {source.ip|startswith: '10.'}\ncondition: s"), "isn't text"},
		"cidr on text":        {sigmaRule("s: {user.name|cidr: 10.0.0.0/8}\ncondition: s"), "isn't an IP address"},
		"bad network":         {sigmaRule("s: {source.ip|cidr: 10.0.0.1/8}\ncondition: s"), "did you mean 10.0.0.0/8"},
		"bad address":         {sigmaRule("s: {source.ip: 10.0.0.300}\ncondition: s"), "not an IP address"},
		"bad port":            {sigmaRule("s: {source.port: 70000}\ncondition: s"), "not a number"},
		"time field":          {sigmaRule("s: {'@timestamp': 2026-12-29}\ncondition: s"), "can't be used"},
		"timeframe":           {sigmaRule("s: {raw: a}\ntimeframe: 5m\ncondition: s"), "timeframe isn't supported"},
		"aggregation":         {sigmaRule("s: {raw: a}\ncondition: s | count() > 5"), "aggregations"},
		"condition list":      {sigmaRule("s: {raw: a}\ncondition: [s, s]"), "a list isn't supported"},
		"no condition":        {sigmaRule("s: {raw: a}"), "needs one condition"},
		"2 of":                {sigmaRule("s: {raw: a}\ncondition: 2 of s*"), `"2 of" isn't supported`},
		"nothing fits":        {sigmaRule("s: {raw: a}\ncondition: s and 1 of x*"), `no name fits "x*"`},
		"undefined name":      {sigmaRule("s: {raw: a}\ncondition: s and t"), `"t" isn't defined`},
		"unused name":         {sigmaRule("s: {raw: a}\nfilter: {raw: b}\ncondition: s"), `"filter" isn't used`},
		"open bracket":        {sigmaRule("s: {raw: a}\ncondition: (s"), "closing bracket"},
		"extra bracket":       {sigmaRule("s: {raw: a}\ncondition: s)"), `didn't expect ")"`},
		"ends early":          {sigmaRule("s: {raw: a}\ncondition: s and"), "ends too early"},
		"deep nesting":        {sigmaRule("s: {raw: a}\ncondition: " + strings.Repeat("(", 60) + "s" + strings.Repeat(")", 60)), "levels of brackets"},
		"logsource":           {strings.Replace(sigmaRule("s: {raw: a}\ncondition: s"), "category: webserver", "product: windows", 1), "no events of this logsource"},
		"other logsource":     {windowsRule("category: image_load", "s: {raw: a}"), "no events of this logsource"},
		"Windows elsewhere":   {sigmaRule("s: {Image: a}\ncondition: s"), `unknown field "Image"`},
		"other process value": {windowsRule("category: process_creation", "s: {Imgae: a}"), `unknown field "Imgae"`},
		"unnamed values":      {windowsRule("service: security", "s: {Data: a}"), `unknown field "Data"`},
		"name in lower case":  {windowsRule("service: security", "s: {'x|y': a}"), `"y" isn't supported`},
		"odd name":            {windowsRule("service: security", "s: {'a-b.c': a}"), `unknown field "a-b.c"`},
		"logsource key":       {strings.Replace(sigmaRule("s: {raw: a}\ncondition: s"), "category: webserver", "category: webserver, zone: x", 1), `"zone" isn't supported`},
		"correlation":         {strings.Replace(sigmaRule("s: {raw: a}\ncondition: s"), "level: low", "level: low\ncorrelation: {type: event_count}", 1), `"correlation" isn't supported`},
		"taxonomy":            {strings.Replace(sigmaRule("s: {raw: a}\ncondition: s"), "level: low", "level: low\ntaxonomy: other", 1), `"taxonomy" isn't supported`},
		"status":              {strings.Replace(sigmaRule("s: {raw: a}\ncondition: s"), "level: low", "level: low\nstatus: unsupported", 1), "own status"},
		"too large":           {strings.Repeat("#", maxSource+1), "larger than"},
		"too many values":     {sigmaRule("s: {source.port: [" + strings.Repeat("1, ", maxComparisons) + "1]}\ncondition: s"), "more than the limit"},
	} {
		t.Run(name, func(t *testing.T) {
			rule, err := Parse([]byte(tc.rule))
			if err == nil {
				t.Fatalf("accepted as %s", text(rule.counted.where))
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q doesn't say %q", err, tc.want)
			}
		})
	}
}

// A short rule must not grow into a huge query.
func TestExpansionIsLimited(t *testing.T) {
	var b strings.Builder
	for i := range 100 {
		fmt.Fprintf(&b, "s%d: {raw: a}\n", i)
	}
	_, err := Parse([]byte(sigmaRule(b.String() + "condition: 1 of s*" + strings.Repeat(" or 1 of s*", 1000))))
	if err == nil || !strings.Contains(err.Error(), "more than the limit") {
		t.Errorf("got %v", err)
	}
}

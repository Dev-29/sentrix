package detect

import (
	"crypto/sha256"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sentrix/internal/schema"
)

const sysmonSettings = "../../deploy/sysmon.xml"

// sysmonTags are the names of the filters for the events of Sysmon that the settings use.
var sysmonTags = map[string]string{
	"1": "ProcessCreate", "2": "FileCreateTime", "3": "NetworkConnect", "5": "ProcessTerminate", "6": "DriverLoad", "7": "ImageLoad",
	"8": "CreateRemoteThread", "9": "RawAccessRead", "10": "ProcessAccess", "11": "FileCreate", "12": "RegistryEvent", "13": "RegistryEvent",
	"14": "RegistryEvent", "15": "FileCreateStreamHash", "17": "PipeEvent", "18": "PipeEvent", "19": "WmiEvent", "20": "WmiEvent", "21": "WmiEvent",
	"22": "DnsQuery", "23": "FileDelete", "24": "ClipboardChange", "25": "ProcessTampering", "26": "FileDeleteDetected", "29": "FileExecutableDetected",
}

type sysmonNode struct {
	XMLName   xml.Name
	Match     string       `xml:"onmatch,attr"`
	Relation  string       `xml:"groupRelation,attr"`
	Condition string       `xml:"condition,attr"`
	Text      string       `xml:",chardata"`
	Nodes     []sysmonNode `xml:",any"`
}

// sysmonFilters reads the filters by event type, and then include or exclude.
func sysmonFilters(t *testing.T) map[string]map[string][]sysmonNode {
	t.Helper()
	data, err := os.ReadFile(sysmonSettings)
	if err != nil {
		t.Fatal(err)
	}
	var root sysmonNode
	if err := xml.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	for _, tag := range sysmonTags {
		known[tag] = true
	}
	filters := map[string]map[string][]sysmonNode{}
	add := func(n sysmonNode) {
		tag := n.XMLName.Local
		if !known[tag] || n.Match != "include" && n.Match != "exclude" {
			t.Fatalf("filter %s with onmatch=%q", tag, n.Match)
		}
		if filters[tag] == nil {
			filters[tag] = map[string][]sysmonNode{}
		}
		if _, twice := filters[tag][n.Match]; twice {
			t.Errorf("Sysmon reads only one filter of a kind, and there are two for %s %s", n.Match, tag)
		}
		filters[tag][n.Match] = n.Nodes
	}
	for _, n := range root.Nodes {
		if n.XMLName.Local != "EventFiltering" {
			continue
		}
		for _, n := range n.Nodes {
			if n.XMLName.Local != "RuleGroup" {
				if len(n.Nodes) > 1 {
					t.Errorf("%s has several lines, but no RuleGroup that says how they belong together", n.XMLName.Local)
				}
				add(n)
				continue
			}
			if len(n.Nodes) != 1 || n.Relation != "or" {
				t.Fatalf("a RuleGroup has %d kinds of events and groupRelation=%q, want one and or", len(n.Nodes), n.Relation)
			}
			add(n.Nodes[0])
		}
	}
	return filters
}

func (n sysmonNode) fits(t *testing.T, ev schema.Event) bool {
	t.Helper()
	if n.XMLName.Local == "Rule" {
		if n.Relation != "and" {
			t.Fatalf("a Rule with groupRelation=%q", n.Relation)
		}
		for _, part := range n.Nodes {
			if !part.fits(t, ev) {
				return false
			}
		}
		return true
	}
	value, text := strings.ToLower(ev.Attributes["winlog.event_data."+n.XMLName.Local]), strings.ToLower(n.Text)
	switch n.Condition {
	case "is":
		return value == text
	case "begin with":
		return strings.HasPrefix(value, text)
	case "end with":
		return strings.HasSuffix(value, text)
	case "contains":
		return strings.Contains(value, text)
	case "contains any":
		for part := range strings.SplitSeq(text, ";") {
			if strings.Contains(value, part) {
				return true
			}
		}
		return false
	case "contains all":
		for part := range strings.SplitSeq(text, ";") {
			if !strings.Contains(value, part) {
				return false
			}
		}
		return true
	}
	t.Fatalf("condition %q", n.Condition)
	return false
}

// A rule is blind if the settings for Sysmon leave out what it looks for. Nobody would
// notice, so this checks each event of Sysmon in the samples that raise an alert.
func TestSysmonRecordsWhatRulesNeed(t *testing.T) {
	filters := sysmonFilters(t)
	fitsOne := func(lines []sysmonNode, ev schema.Event) bool {
		for _, n := range lines {
			if n.fits(t, ev) {
				return true
			}
		}
		return false
	}
	files, err := filepath.Glob("../../test/testdata/rules/*.match.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, path := range files {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		events, err := ReadSample(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range events {
			id := ev.Attributes["winlog.event_id"]
			if ev.Attributes["winlog.channel"] != "Microsoft-Windows-Sysmon/Operational" || id == "4" || id == "16" || id == "255" { // always recorded
				continue
			}
			filter := filters[sysmonTags[id]]
			included, some := filter["include"]
			if filter == nil || some && !fitsOne(included, ev) || fitsOne(filter["exclude"], ev) {
				t.Errorf("%s: Sysmon doesn't record this event %s: %v", filepath.Base(path), id, ev.Attributes)
			}
			seen[sysmonTags[id]] = true
		}
	}
	// Whatever is recorded has a rule, except DNS queries and connections, which are all recorded.
	for tag, filter := range filters {
		if included, some := filter["include"]; (!some || len(included) > 0) && !seen[tag] {
			t.Errorf("no sample of a rule has an event of the kind %s, which Sysmon records", tag)
		}
	}
}

// Loading the settings raises no alert, because the rule knows the file.
func TestSysmonRuleKnowsTheSettings(t *testing.T) {
	settings, err := os.ReadFile(sysmonSettings)
	if err != nil {
		t.Fatal(err)
	}
	rule, err := os.ReadFile("../../rules/sigma/windows_sysmon_stopped.yml")
	if err != nil {
		t.Fatal(err)
	}
	if sum := fmt.Sprintf("%X", sha256.Sum256(settings)); !strings.Contains(string(rule), "ConfigurationFileHash|contains: "+sum+"\n") {
		t.Errorf("deploy/sysmon.xml has the SHA-256 %s, and the rule has another", sum)
	}
}

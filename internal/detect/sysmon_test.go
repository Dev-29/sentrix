package detect

import (
	"crypto/sha256"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"slices"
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
	case "is any":
		return slices.Contains(strings.Split(text, ";"), value)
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

func fitsOne(t *testing.T, lines []sysmonNode, ev schema.Event) bool {
	t.Helper()
	return slices.ContainsFunc(lines, func(n sysmonNode) bool { return n.fits(t, ev) })
}

// A rule is blind if the settings for Sysmon leave out what it looks for. Nobody would
// notice, so this checks each event of Sysmon in the samples that raise an alert.
func TestSysmonRecordsWhatRulesNeed(t *testing.T) {
	filters := sysmonFilters(t)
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
			if filter == nil || some && !fitsOne(t, included, ev) || fitsOne(t, filter["exclude"], ev) {
				t.Errorf("%s: Sysmon doesn't record this event %s: %v", filepath.Base(path), id, ev.Attributes)
			}
			seen[sysmonTags[id]] = true
		}
	}
	// Whatever is recorded has a rule, except DNS queries and connections, of which almost all are recorded.
	for tag, filter := range filters {
		if included, some := filter["include"]; (!some || len(included) > 0) && !seen[tag] {
			t.Errorf("no sample of a rule has an event of the kind %s, which Sysmon records", tag)
		}
	}
}

// The search for devices in the network was most of the connections that Sysmon recorded on a real laptop.
// Leaving it out must not give anyone a place to hide.
func TestSysmonLeavesOutOnlyTheSearchForDevices(t *testing.T) {
	const (
		chrome     = `C:\Program Files\Google\Chrome\Application\chrome.exe`
		edge       = `C:\Program Files (x86)\Microsoft\EdgeWebView\Application\159.0.0.1\msedgewebview2.exe`
		service    = `C:\Windows\System32\svchost.exe`
		powershell = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
		download   = `C:\Users\alice\Downloads\svchost.exe`
	)
	exclude := sysmonFilters(t)["NetworkConnect"]["exclude"]
	for _, c := range []struct {
		name, image, address, port string
		recorded                   bool
	}{
		{"asks all devices for a name", service, "224.0.0.252", "5355", false},
		{"the same with IPv6", service, "ff02:0:0:0:0:0:1:3", "5355", false},
		{"looks for devices", `C:\Windows\System32\dasHost.exe`, "239.255.255.250", "3702", false},
		{"calls everyone in the network", `C:\Windows\System32\dasHost.exe`, "255.255.255.255", "22222", false},
		{"a browser asks the router for a name", chrome, "192.168.1.1", "53", false},
		{"a part of Edge does", edge, "10.0.0.1", "53", false},
		{"Windows does, and names have an event of their own", `C:\Windows\system32\svchost.exe`, "192.168.1.1", "53", false},
		{"Windows reads what a device can do", service, "192.168.1.1", "1900", false},
		{"a device answers", service, "fe80:0:0:0:1c2b:3d4e:5f60:7182", "5353", false},

		{"a browser opens a website", chrome, "203.0.113.9", "443", true},
		{"a browser asks a server on the internet for a name", chrome, "203.0.113.53", "53", true},
		{"Windows does", service, "203.0.113.53", "53", true},
		{"PowerShell asks the router by itself", powershell, "192.168.1.1", "53", true},
		{"a download does, with the name of a part of Windows", download, "192.168.1.1", "53", true},
		{"a download talks to another computer", download, "192.168.1.20", "5353", true},
		{"Windows opens a shared folder", service, "192.168.1.20", "445", true},
		{"an address that only looks like one for everyone", download, "203.0.113.255", "443", true},
		{"an address that only looks like the local network", service, "110.1.2.3", "53", true},
		{"a port that only looks like one of them", service, "192.168.1.20", "53530", true},
	} {
		ev := schema.Event{Attributes: map[string]string{
			"winlog.event_data.Image": c.image, "winlog.event_data.DestinationIp": c.address, "winlog.event_data.DestinationPort": c.port,
		}}
		if recorded := !fitsOne(t, exclude, ev); recorded != c.recorded {
			t.Errorf("%s (%s to %s, port %s): recorded is %v, want %v", c.name, c.image, c.address, c.port, recorded, c.recorded)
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

package parsers

import (
	"cmp"
	"strings"

	"sentrix/internal/schema"
)

const windowsSysmon = "Microsoft-Windows-Sysmon"

// sysmonKinds are the events of Sysmon that get a category, by their number. The names
// of the values are in Microsoft's description of Sysmon, and "sysmon -s" prints them.
var sysmonKinds = map[string]struct{ category, action string }{
	"1":   {process, "process_start"},
	"2":   {file, "file_time_change"},
	"3":   {network, "network_connection"},
	"4":   {configuration, "sysmon_state_change"},
	"6":   {configuration, "driver_load"},
	"8":   {process, "remote_thread"},
	"10":  {process, "process_access"},
	"11":  {file, "file_create"},
	"12":  {configuration, "registry_create"}, // or registry_delete
	"13":  {configuration, "registry_set"},
	"14":  {configuration, "registry_rename"},
	"15":  {file, "file_stream_create"},
	"16":  {configuration, "sysmon_config_change"},
	"17":  {process, "pipe_create"},
	"18":  {process, "pipe_connect"},
	"19":  {configuration, "wmi_subscription_change"}, // the condition
	"20":  {configuration, "wmi_subscription_change"}, // what is done then
	"21":  {configuration, "wmi_subscription_change"}, // both together
	"22":  {network, "dns_query"},
	"23":  {file, "file_delete"}, // and kept a copy
	"25":  {process, "process_tampering"},
	"26":  {file, "file_delete"},
	"255": {configuration, "sysmon_error"},
}

func sysmonEvent(ev *schema.Event, r windowsRecord) {
	kind, ok := sysmonKinds[r.kind.id]
	if !ok {
		return
	}
	ev.EventCategory, ev.EventAction, ev.EventOutcome = kind.category, kind.action, success

	// A program that does something to another one is the source.
	domain, user, found := strings.Cut(cmp.Or(r.value("User"), r.value("SourceUser")), `\`)
	if !found {
		domain, user = "", domain
	}
	ev.UserName = user
	setPresent(ev.Attributes, "user.domain", domain)
	ev.ProcessExecutable = cmp.Or(r.value("Image"), r.value("SourceImage"))
	ev.ProcessName = windowsBase(ev.ProcessExecutable)
	ev.ProcessPID = windowsPID(cmp.Or(r.value("ProcessId"), r.value("SourceProcessId")))
	setPresent(ev.Attributes, "process.target.executable", r.value("TargetImage"))
	setPresent(ev.Attributes, "file.path", cmp.Or(r.value("TargetFilename"), r.value("ImageLoaded")))
	setPresent(ev.Attributes, "registry.path", r.value("TargetObject"))
	setPresent(ev.Attributes, "registry.data", r.value("Details"))

	switch r.kind.id {
	case "1":
		ev.ProcessCommandLine = r.value("CommandLine")
		windowsParent(ev, r.value("ParentImage"))
		setPresent(ev.Attributes, "process.integrity_level", r.value("IntegrityLevel")) // a word here, a number (SID) in 4688
	case "3":
		ev.EventOutcome = unknown // Sysmon doesn't say whether somebody answered
		ev.SourceIP, ev.SourcePort = parseIP(r.value("SourceIp")), parseUint[uint16](r.value("SourcePort"))
		ev.DestinationIP, ev.DestinationPort = parseIP(r.value("DestinationIp")), parseUint[uint16](r.value("DestinationPort"))
		setPresent(ev.Attributes, "network.transport", r.value("Protocol"))
		switch r.value("Initiated") {
		case "true":
			setPresent(ev.Attributes, "network.direction", "outbound")
		case "false":
			setPresent(ev.Attributes, "network.direction", "inbound")
		}
	case "12":
		if strings.HasPrefix(r.value("EventType"), "Delete") {
			ev.EventAction = "registry_delete"
		}
	case "22":
		setPresent(ev.Attributes, "dns.question.name", r.value("QueryName"))
		if r.value("QueryStatus") != "0" {
			ev.EventOutcome = failure
		}
	case "255":
		ev.EventOutcome = failure
	}
}

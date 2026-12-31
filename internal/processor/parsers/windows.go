package parsers

import (
	"bytes"
	"cmp"
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"sentrix/internal/envelope"
	"sentrix/internal/schema"
)

// windowsRecord is what the XML of an event says.
type windowsRecord struct {
	kind   windowsKind
	time   string
	system map[string]string // attributes made from the System element
	data   []windowsValue    // in the order of the event
}

type windowsKind struct{ provider, channel, id string }

type windowsValue struct{ prefix, name, text string }

const (
	windowsEventData = "winlog.event_data."
	windowsUserData  = "winlog.user_data."

	windowsAudit      = "Microsoft-Windows-Security-Auditing"
	windowsLog        = "Microsoft-Windows-Eventlog"
	windowsPowerShell = "Microsoft-Windows-PowerShell"
	windowsDefender   = "Microsoft-Windows-Windows Defender"
)

// windowsKinds are the events that get more than attributes. The channel counts too:
// any program can write to Application, and there it can choose the provider's name.
var windowsKinds = map[windowsKind]func(*schema.Event, windowsRecord){
	{windowsAudit, "Security", "4624"}: windowsLogon,
	{windowsAudit, "Security", "4625"}: windowsLogon,
	{windowsAudit, "Security", "4688"}: windowsProcess,
	{windowsAudit, "Security", "4697"}: windowsService,
	{windowsAudit, "Security", "4719"}: windowsAuditPolicy,
	{windowsAudit, "Security", "4720"}: windowsAccount,
	{windowsAudit, "Security", "4728"}: windowsGroupMember, // of a global group in a domain
	{windowsAudit, "Security", "4732"}: windowsGroupMember, // of a local group
	{windowsAudit, "Security", "4756"}: windowsGroupMember, // of a universal group in a domain
	{windowsAudit, "Security", "4799"}: windowsGroupListed,
	{windowsLog, "Security", "1102"}:   windowsLogCleared,
	{windowsLog, "System", "104"}:      windowsLogCleared,

	{"Service Control Manager", "System", "7045"}:                             windowsService,
	{"Microsoft-Windows-Sysmon", "Microsoft-Windows-Sysmon/Operational", "1"}: sysmonProcess,

	{windowsPowerShell, windowsPowerShell + "/Operational", "4104"}: powerShellScript,

	{windowsDefender, windowsDefender + "/Operational", "1006"}: defenderMalware,
	{windowsDefender, windowsDefender + "/Operational", "1007"}: defenderMalware,
	{windowsDefender, windowsDefender + "/Operational", "1008"}: defenderMalware,
	{windowsDefender, windowsDefender + "/Operational", "1015"}: defenderMalware,
	{windowsDefender, windowsDefender + "/Operational", "1116"}: defenderMalware,
	{windowsDefender, windowsDefender + "/Operational", "1117"}: defenderMalware,
	{windowsDefender, windowsDefender + "/Operational", "1118"}: defenderMalware,
	{windowsDefender, windowsDefender + "/Operational", "1119"}: defenderMalware,
	{windowsDefender, windowsDefender + "/Operational", "5001"}: defenderSetting,
	{windowsDefender, windowsDefender + "/Operational", "5007"}: defenderSetting,
	{windowsDefender, windowsDefender + "/Operational", "5010"}: defenderSetting,
	{windowsDefender, windowsDefender + "/Operational", "5012"}: defenderSetting,
	{windowsDefender, windowsDefender + "/Operational", "5013"}: defenderSetting,
}

// windowsEvent parses an event of the Windows Event Log in the XML that Windows
// renders. The values of all events become attributes.
func windowsEvent(e envelope.Envelope) (schema.Event, error) {
	r, complete := readWindowsEvent(e.Raw)
	if r.kind.id == "" {
		return schema.Event{}, errFormat
	}
	ev := schema.Event{Attributes: map[string]string{}}
	if !complete {
		ev.ParseStatus = schema.ParsePartial
	}
	if t, err := time.Parse(time.RFC3339Nano, r.time); err == nil {
		ev.Timestamp = t.UTC()
	} else {
		ev.ParseStatus = schema.ParsePartial
	}
	for name, text := range r.system {
		setPresent(ev.Attributes, name, text)
	}
	if fill, ok := windowsKinds[r.kind]; ok {
		fill(&ev, r)
	}
	for _, v := range r.data {
		name := v.prefix + v.name
		if _, known := ev.Attributes[name]; known || len(name) > maxAttributeName || len(ev.Attributes) >= maxAttributes {
			ev.ParseStatus = schema.ParsePartial
			continue
		}
		setPresent(ev.Attributes, name, v.text)
	}
	return ev, nil
}

// value returns the text of a value. Windows writes "-" if there is none.
func (r windowsRecord) value(name string) string {
	for _, v := range r.data {
		if v.name == name && v.text != "-" {
			return v.text
		}
	}
	return ""
}

func windowsLogon(ev *schema.Event, r windowsRecord) {
	ev.EventCategory, ev.EventAction, ev.EventOutcome = authentication, "windows_logon", success
	if r.kind.id == "4625" {
		ev.EventOutcome = failure
		sub, status := strings.ToLower(r.value("SubStatus")), strings.ToLower(r.value("Status"))
		setPresent(ev.Attributes, "event.reason", cmp.Or(windowsReasons[sub], windowsReasons[status], status))
	}
	ev.UserName = r.value("TargetUserName")
	setPresent(ev.Attributes, "user.domain", r.value("TargetDomainName"))
	kind := r.value("LogonType")
	setPresent(ev.Attributes, "winlog.logon.type", cmp.Or(windowsLogonTypes[kind], kind))

	address := r.value("IpAddress")
	if ev.SourceIP = parseIP(address); ev.SourceIP == nil {
		setPresent(ev.Attributes, "source.address", address)
	}
	if port := parseUint[uint16](r.value("IpPort")); port != nil && *port != 0 {
		ev.SourcePort = port
	}
	ev.ProcessExecutable = r.value("ProcessName")
	ev.ProcessName = windowsBase(ev.ProcessExecutable)
	ev.ProcessPID = windowsPID(r.value("ProcessId"))
}

// windowsLogonTypes and windowsReasons are from Microsoft's description of the events
// 4624 and 4625.
var windowsLogonTypes = map[string]string{
	"0": "System", "2": "Interactive", "3": "Network", "4": "Batch", "5": "Service", "7": "Unlock", "8": "NetworkCleartext",
	"9": "NewCredentials", "10": "RemoteInteractive", "11": "CachedInteractive", "12": "CachedRemoteInteractive", "13": "CachedUnlock",
}

var windowsReasons = map[string]string{
	"0xc000005e": "no logon server available",
	"0xc0000064": "unknown user",
	"0xc000006a": "wrong password",
	"0xc000006d": "wrong user name or password",
	"0xc000006f": "outside the allowed hours",
	"0xc0000070": "not allowed from this workstation",
	"0xc0000071": "password expired",
	"0xc0000072": "account disabled",
	"0xc000015b": "logon type not granted",
	"0xc0000192": "Netlogon service not started",
	"0xc0000193": "account expired",
	"0xc0000224": "password must be changed",
	"0xc0000234": "account locked out",
	"0xc0000413": "blocked by an authentication firewall",
}

func windowsProcess(ev *schema.Event, r windowsRecord) {
	ev.EventCategory, ev.EventAction, ev.EventOutcome = process, "process_start", success
	windowsSubject(ev, r)
	setPresent(ev.Attributes, "user.target.name", r.value("TargetUserName"))
	ev.ProcessExecutable, ev.ProcessCommandLine = r.value("NewProcessName"), r.value("CommandLine")
	ev.ProcessName = windowsBase(ev.ProcessExecutable)
	ev.ProcessPID = windowsPID(r.value("NewProcessId"))
	windowsParent(ev, r.value("ParentProcessName"))
	setPresent(ev.Attributes, "process.integrity_level", r.value("MandatoryLabel"))
}

func windowsParent(ev *schema.Event, executable string) {
	ev.ProcessParentName = windowsBase(executable)
	setPresent(ev.Attributes, "process.parent.executable", executable)
}

func sysmonProcess(ev *schema.Event, r windowsRecord) {
	ev.EventCategory, ev.EventAction, ev.EventOutcome = process, "process_start", success
	domain, user, found := strings.Cut(r.value("User"), `\`)
	if !found {
		domain, user = "", domain
	}
	ev.UserName = user
	setPresent(ev.Attributes, "user.domain", domain)
	ev.ProcessExecutable, ev.ProcessCommandLine = r.value("Image"), r.value("CommandLine")
	ev.ProcessName = windowsBase(ev.ProcessExecutable)
	ev.ProcessPID = windowsPID(r.value("ProcessId"))
	windowsParent(ev, r.value("ParentImage"))
	setPresent(ev.Attributes, "process.integrity_level", r.value("IntegrityLevel")) // a word here, a number (SID) in 4688
}

func windowsService(ev *schema.Event, r windowsRecord) {
	ev.EventCategory, ev.EventAction, ev.EventOutcome = configuration, "service_installed", success
	windowsSubject(ev, r) // only 4697 has one
	setPresent(ev.Attributes, "service.name", r.value("ServiceName"))
	setPresent(ev.Attributes, "service.command_line", cmp.Or(r.value("ServiceFileName"), r.value("ImagePath")))
	setPresent(ev.Attributes, "service.account", cmp.Or(r.value("ServiceAccount"), r.value("AccountName")))
}

// windowsLogCleared reads 1102, which is only about the Security channel, and 104,
// which names the channel.
func windowsLogCleared(ev *schema.Event, r windowsRecord) {
	ev.EventCategory, ev.EventAction, ev.EventOutcome = configuration, "log_cleared", success
	windowsSubject(ev, r)
	channel := r.kind.channel
	if r.kind.id == "104" {
		channel = r.value("Channel")
	}
	setPresent(ev.Attributes, "winlog.cleared_channel", channel)
}

// windowsAuditPolicy is about what Windows records. The values say what was added or
// removed in numbers such as %%8448.
func windowsAuditPolicy(ev *schema.Event, r windowsRecord) {
	ev.EventCategory, ev.EventAction, ev.EventOutcome = configuration, "audit_policy_changed", success
	windowsSubject(ev, r)
}

func windowsAccount(ev *schema.Event, r windowsRecord) {
	ev.EventCategory, ev.EventAction, ev.EventOutcome = configuration, "account_created", success
	windowsSubject(ev, r)
	setPresent(ev.Attributes, "user.target.name", r.value("TargetUserName"))
}

// windowsGroupMember has the name of the member only in a domain. For a local account it
// says no more than its number.
func windowsGroupMember(ev *schema.Event, r windowsRecord) {
	ev.EventCategory, ev.EventAction, ev.EventOutcome = configuration, "group_member_added", success
	windowsSubject(ev, r)
	setPresent(ev.Attributes, "user.target.name", cmp.Or(r.value("MemberName"), r.value("MemberSid")))
	setPresent(ev.Attributes, "user.target.group.name", r.value("TargetUserName"))
}

// windowsGroupListed is about a program that asked who is in a local group.
func windowsGroupListed(ev *schema.Event, r windowsRecord) {
	ev.EventCategory, ev.EventAction, ev.EventOutcome = process, "group_members_listed", success
	windowsSubject(ev, r)
	setPresent(ev.Attributes, "user.target.group.name", r.value("TargetUserName"))
	ev.ProcessExecutable = r.value("CallerProcessName")
	ev.ProcessName = windowsBase(ev.ProcessExecutable)
	ev.ProcessPID = windowsPID(r.value("CallerProcessId"))
}

// powerShellScript is a part of a script that PowerShell is about to run.
func powerShellScript(ev *schema.Event, r windowsRecord) {
	ev.EventCategory, ev.EventAction, ev.EventOutcome = process, "powershell_script", unknown
	setPresent(ev.Attributes, "file.path", r.value("Path"))
}

// defenderMalware reads what Microsoft Defender found, or what it did about it. Most of the
// texts are in the language of the host, but not the name.
func defenderMalware(ev *schema.Event, r windowsRecord) {
	ev.EventCategory, ev.EventAction, ev.EventOutcome = malware, "malware_found", unknown
	switch r.kind.id {
	case "1007", "1117":
		ev.EventAction, ev.EventOutcome = "malware_handled", success
		if code := r.value("Error Code"); code != "" && strings.Trim(code, "0x") != "" {
			ev.EventOutcome = failure
		}
	case "1008", "1118", "1119":
		ev.EventAction, ev.EventOutcome = "malware_handled", failure
	}
	domain, user, found := strings.Cut(cmp.Or(r.value("Detection User"), r.value("User")), `\`)
	if !found {
		domain, user = "", domain
	}
	ev.UserName = user
	setPresent(ev.Attributes, "user.domain", domain)
	setPresent(ev.Attributes, "malware.name", r.value("Threat Name"))
	// Such as containerfile:_C:\a.zip; file:_C:\a.zip->b.exe
	path, _, _ := strings.Cut(r.value("Path"), "; ")
	if _, after, found := strings.Cut(path, ":_"); found {
		path = after
	}
	setPresent(ev.Attributes, "file.path", path)
	if program := r.value("Process Name"); strings.Contains(program, `\`) { // otherwise a word for unknown
		ev.ProcessExecutable, ev.ProcessName = program, windowsBase(program)
	}
}

// defenderSetting is about the protection itself.
func defenderSetting(ev *schema.Event, r windowsRecord) {
	ev.EventCategory, ev.EventAction, ev.EventOutcome = configuration, "antivirus_disabled", success
	switch r.kind.id {
	case "5007":
		ev.EventAction = "antivirus_setting_changed"
	case "5013": // by its protection against tampering
		ev.EventAction, ev.EventOutcome = "antivirus_setting_changed", failure
	}
}

// windowsSubject fills in who did it.
func windowsSubject(ev *schema.Event, r windowsRecord) {
	ev.UserName = r.value("SubjectUserName")
	setPresent(ev.Attributes, "user.domain", r.value("SubjectDomainName"))
}

func windowsBase(path string) string { return path[strings.LastIndexByte(path, '\\')+1:] }

// windowsPID reads 0x2bc, as in the Security channel, and 700, as Sysmon writes it.
// 0 stands for no process.
func windowsPID(s string) *uint32 {
	n, err := strconv.ParseUint(s, 0, 32)
	if err != nil || n == 0 {
		return nil
	}
	pid := uint32(n)
	return &pid
}

// readWindowsEvent returns what the XML says, and false if it was cut or isn't valid.
func readWindowsEvent(raw []byte) (r windowsRecord, complete bool) {
	dec := xml.NewDecoder(bytes.NewReader(validXML(raw)))
	r.system = map[string]string{}
	var (
		path    []string
		text    strings.Builder
		name    string // from the attribute of a Data element
		leaf    bool   // no element ended since the last one started
		unnamed int
	)
	for {
		token, err := dec.Token()
		if err != nil {
			return r, errors.Is(err, io.EOF) // unclosed elements are another error
		}
		switch t := token.(type) {
		case xml.StartElement:
			path = append(path, t.Name.Local)
			if path[0] != "Event" {
				return r, false
			}
			text.Reset()
			leaf, name = true, xmlAttribute(t, "Name")
			if len(path) == 3 && path[1] == "System" {
				switch t.Name.Local {
				case "Provider":
					r.kind.provider = name
					r.system["winlog.provider_name"] = name
				case "TimeCreated":
					r.time = xmlAttribute(t, "SystemTime")
				case "Security":
					r.system["winlog.user.identifier"] = xmlAttribute(t, "UserID")
				}
			}
		case xml.CharData:
			text.Write(t)
		case xml.EndElement:
			if leaf && len(path) > 2 {
				switch path[1] {
				case "System":
					r.field(t.Name.Local, text.String())
				case "EventData":
					if name == "" {
						name = t.Name.Local
						if name == "Data" {
							unnamed++
							name = "param" + strconv.Itoa(unnamed)
						}
					}
					r.data = append(r.data, windowsValue{windowsEventData, name, text.String()})
				case "UserData":
					r.data = append(r.data, windowsValue{windowsUserData, t.Name.Local, text.String()})
				}
			}
			leaf = false
			path = path[:len(path)-1]
		}
	}
}

// field takes an element of System.
func (r *windowsRecord) field(name, text string) {
	switch name {
	case "EventID":
		r.kind.id = text
		r.system["winlog.event_id"] = text
	case "Channel":
		r.kind.channel = text
		r.system["winlog.channel"] = text
	case "EventRecordID":
		r.system["winlog.record_id"] = text
	case "Computer":
		r.system["winlog.computer_name"] = text
	case "Level":
		if n := parseUint[uint16](text); n != nil && int(*n) < len(windowsLevels) {
			r.system["log.level"] = windowsLevels[*n]
		}
	}
}

// windowsLevels are the names of the levels. 0 has none; events of the Security
// channel have it.
var windowsLevels = [...]string{"", "critical", "error", "warning", "information", "verbose"}

func xmlAttribute(e xml.StartElement, name string) string {
	for _, a := range e.Attr {
		if a.Name.Local == name {
			return a.Value
		}
	}
	return ""
}

var xmlReference = regexp.MustCompile(`&#(?:x[0-9a-fA-F]+|[0-9]+);`)

// validXML replaces the characters that XML forbids. Windows doesn't, so without this
// a user name with one of them would make a failed login unreadable.
func validXML(raw []byte) []byte {
	raw = bytes.Map(func(c rune) rune {
		if allowedInXML(c) {
			return c
		}
		return utf8.RuneError
	}, raw)
	return xmlReference.ReplaceAllFunc(raw, func(ref []byte) []byte {
		digits, base := string(ref[2:len(ref)-1]), 10
		if digits[0] == 'x' {
			digits, base = digits[1:], 16
		}
		if n, err := strconv.ParseInt(digits, base, 32); err == nil && allowedInXML(rune(n)) {
			return ref
		}
		return []byte(string(utf8.RuneError))
	})
}

func allowedInXML(c rune) bool {
	return c == '\t' || c == '\n' || c == '\r' || c >= 0x20 && c <= 0xD7FF || c >= 0xE000 && c <= 0xFFFD || c >= 0x10000 && c <= utf8.MaxRune
}

package parsers

import (
	"cmp"
	"encoding/hex"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"sentrix/internal/envelope"
	"sentrix/internal/schema"
)

// auditRecord is one line of auditd.
type auditRecord struct {
	kind   string
	fields []auditField
	names  map[string]string // what auditd looked up for the numbers, such as UID="root"
}

type auditField struct{ name, value string }

var (
	auditHeader = regexp.MustCompile(`(?s)^(?:node=\S+ )?type=([A-Z0-9_\[\]]+) msg=audit\((\d{1,12})\.(\d{3}):(\d+)\): ?(.*)$`)
	auditArg    = regexp.MustCompile(`^a\d+(?:\[(\d+)\])?$`)
)

// auditEncoded are the fields with text that users can choose. The kernel writes it in
// quotes, or in hexadecimal if it has a space, a quote or a special character.
var auditEncoded = map[string]bool{"acct": true, "cmd": true, "comm": true, "cwd": true, "exe": true, "key": true, "name": true, "proctitle": true}

// auditCategories are the kinds of events that say by themselves what happened. Programs
// such as sshd and sudo report logins here that they also write to auth.log or the
// journal, so their outcome is unknown and rules don't count them twice.
var auditCategories = map[string]string{
	"USER_AUTH": authentication, "USER_ACCT": authentication, "USER_LOGIN": authentication, "USER_ERR": authentication,
	"CRED_ACQ": authentication, "CRED_REFR": authentication, "CRED_DISP": authentication,
	"LOGIN": session, "USER_START": session, "USER_END": session, "USER_LOGOUT": session,
	"SERVICE_START": process, "SERVICE_STOP": process, "USER_CMD": process,
	"ADD_USER": configuration, "DEL_USER": configuration, "ADD_GROUP": configuration, "DEL_GROUP": configuration,
	"USER_MGMT": configuration, "GRP_MGMT": configuration, "USER_CHAUTHTOK": configuration,
	"CONFIG_CHANGE": configuration, "DAEMON_START": configuration, "DAEMON_END": configuration, "DAEMON_ABORT": configuration, "DAEMON_CONFIG": configuration,
}

// auditDetails are the lines that only add something to a system call.
var auditDetails = map[string]bool{"CWD": true, "PATH": true, "EXECVE": true, "PROCTITLE": true, "SOCKADDR": true}

// auditEvent parses an event of auditd: all lines about one action, which the agent has
// put together.
func auditEvent(e envelope.Envelope) (schema.Event, error) {
	var ev schema.Event
	var records []auditRecord
	var id string
	for line := range strings.SplitSeq(string(e.Raw), "\n") {
		m := auditHeader.FindStringSubmatch(line)
		if m == nil || id != "" && m[4] != id {
			ev.ParseStatus = schema.ParsePartial
			continue
		}
		if id == "" {
			id = m[4]
			seconds, _ := strconv.ParseInt(m[2], 10, 64)
			millis, _ := strconv.ParseInt(m[3], 10, 64)
			ev.Timestamp = time.Unix(seconds, millis*int64(time.Millisecond)).UTC()
		}
		r, whole := readAuditRecord(m[1], m[5])
		if !whole {
			ev.ParseStatus = schema.ParsePartial
		}
		records = append(records, r)
	}
	if len(records) == 0 {
		return schema.Event{}, errFormat
	}

	first, who := records[0], records[0]
	call := slices.IndexFunc(records, func(r auditRecord) bool { return r.kind == "SYSCALL" })
	if call >= 0 {
		who = records[call]
	} else if auditDetails[first.kind] {
		ev.ParseStatus = schema.ParsePartial
	}
	ev.Attributes = map[string]string{"audit.type": first.kind, "audit.id": id}
	auditProcess(&ev, who, records)
	ev.EventCategory, ev.EventAction = auditCategories[first.kind], strings.ToLower(first.kind)
	switch {
	case ev.EventCategory != "":
		auditMessage(&ev, first)
	case call >= 0:
		auditCall(&ev, who, records)
	}
	return ev, nil
}

// readAuditRecord returns false if the line was cut.
func readAuditRecord(kind, text string) (r auditRecord, whole bool) {
	text, names, _ := strings.Cut(text, "\x1d")
	r = auditRecord{kind: kind, names: map[string]string{}}
	r.fields, whole = auditFields(kind, text, true)
	looked, all := auditFields("", names, false)
	for _, f := range looked {
		r.names[f.name] = f.value
	}
	return r, whole && all
}

// auditFields splits text such as pid=1 comm="cat". What a program sent stands in
// msg='...' and is split too. Values that stand for nothing are left out.
func auditFields(kind, s string, nested bool) (fields []auditField, whole bool) {
	whole = true
	for {
		if s = strings.TrimLeft(s, " "); s == "" {
			return fields, whole
		}
		end := strings.IndexAny(s, " =")
		if end < 0 {
			return fields, whole
		}
		name := s[:end]
		value := s[end+1:]
		if s[end] == ' ' { // a word without a value
			s = value
			continue
		}
		switch {
		case strings.HasPrefix(value, `"`):
			var closed bool
			value, s, closed = strings.Cut(value[1:], `"`)
			whole = whole && closed
		case strings.HasPrefix(value, "'") && nested:
			value, s = value[1:], ""
			if i := strings.LastIndexByte(value, '\''); i >= 0 {
				value, s = value[:i], value[i+1:]
			} else {
				whole = false
			}
			inner, all := auditFields(kind, value, false)
			fields, whole = append(fields, inner...), whole && all
			continue
		default:
			value, s, _ = strings.Cut(value, " ")
			if value == "?" || value == "(null)" || value == "(none)" {
				continue
			}
			if auditEncoded[name] || kind == "EXECVE" && auditArg.MatchString(name) {
				if text, err := hex.DecodeString(value); err == nil {
					value = string(text)
				}
			}
		}
		fields = append(fields, auditField{name, value})
	}
}

// get returns the first value with this name. What the kernel writes stands in front of
// what a program sent.
func (r auditRecord) get(name string) string {
	for _, f := range r.fields {
		if f.name == name {
			return f.value
		}
	}
	return ""
}

// user returns the name of the user whose number is in the field, or the number if
// auditd doesn't look up names. Nobody has logged in if it is "unset".
func (r auditRecord) user(field string) string {
	number := r.get(field)
	if number == "4294967295" {
		return "unset"
	}
	return cmp.Or(r.names[strings.ToUpper(field)], number)
}

// auditProcess fills in who did it, and with which program.
func auditProcess(ev *schema.Event, who auditRecord, records []auditRecord) {
	ev.ProcessExecutable = who.get("exe")
	ev.ProcessName = who.get("comm")
	if ev.ProcessName == "" && ev.ProcessExecutable != "" {
		ev.ProcessName = path.Base(ev.ProcessExecutable)
	}
	ev.ProcessPID = parseUint[uint32](who.get("pid"))
	if user := who.user("uid"); user != "unset" {
		ev.UserName = user
	}
	setPresent(ev.Attributes, "user.audit.name", who.user("auid"))
	if effective := who.user("euid"); effective != ev.UserName {
		setPresent(ev.Attributes, "user.effective.name", effective)
	}
	setPresent(ev.Attributes, "process.parent.pid", who.get("ppid"))
	setPresent(ev.Attributes, "process.tty", cmp.Or(who.get("tty"), who.get("terminal")))
	switch cmp.Or(who.get("success"), who.get("res")) {
	case "yes", "success", "1":
		ev.EventOutcome = success
	case "no", "failed", "0":
		ev.EventOutcome = failure
	}

	var args []string
	for _, r := range records {
		switch r.kind {
		case "CWD":
			setPresent(ev.Attributes, "process.working_directory", r.get("cwd"))
		case "PROCTITLE":
			// The kernel keeps only 128 bytes of it, and the program can change them.
			ev.ProcessCommandLine = strings.ReplaceAll(strings.TrimRight(r.get("proctitle"), "\x00"), "\x00", " ")
		case "EXECVE":
			for _, f := range r.fields {
				m := auditArg.FindStringSubmatch(f.name)
				switch {
				case m == nil:
				case (m[1] == "" || m[1] == "0") || len(args) == 0:
					args = append(args, f.value)
				default: // the next part of a long argument
					args[len(args)-1] += f.value
				}
			}
		}
	}
	if len(args) > 0 {
		ev.ProcessCommandLine = strings.Join(args, " ")
	}
}

// auditMessage fills in an event that a program, auditd or the kernel reported as such.
func auditMessage(ev *schema.Event, r auditRecord) {
	setPresent(ev.Attributes, "audit.op", r.get("op"))
	account := cmp.Or(r.get("acct"), r.names["ID"], r.get("id"))
	switch {
	case ev.EventCategory == authentication || ev.EventCategory == session:
		setPresent(ev.Attributes, "audit.result", ev.EventOutcome)
		ev.EventOutcome = unknown
		ev.UserName = cmp.Or(account, ev.UserName)
		ev.SourceIP = parseIP(r.get("addr"))
	case r.kind == "SERVICE_START" || r.kind == "SERVICE_STOP":
		setPresent(ev.Attributes, "service.name", r.get("unit"))
	case r.kind == "USER_CMD":
		ev.ProcessCommandLine = r.get("cmd")
		setPresent(ev.Attributes, "process.working_directory", r.get("cwd"))
	case r.kind == "DAEMON_START":
		ev.EventAction = "audit_start"
	case r.kind == "DAEMON_END" || r.kind == "DAEMON_ABORT" || r.kind == "CONFIG_CHANGE" && r.get("audit_enabled") == "0":
		ev.EventAction = "audit_stop"
	case r.kind == "CONFIG_CHANGE" || r.kind == "DAEMON_CONFIG":
		ev.EventAction = cmp.Or(auditRuleActions[r.get("op")], "audit_config_change")
	default:
		setPresent(ev.Attributes, "user.target.name", account)
	}
}

var auditRuleActions = map[string]string{"add_rule": "audit_rule_add", "remove_rule": "audit_rule_remove", "updated_rules": "audit_rule_update"}

// auditFolders are the arguments of a system call that can be an open folder, from which
// the names are read then. The others start at the working directory.
var auditFolders = map[string][]string{
	"openat": {"a0"}, "openat2": {"a0"}, "mkdirat": {"a0"}, "mknodat": {"a0"}, "unlinkat": {"a0"}, "execveat": {"a0"},
	"fchmodat": {"a0"}, "fchmodat2": {"a0"}, "fchownat": {"a0"}, "newfstatat": {"a0"}, "faccessat": {"a0"}, "faccessat2": {"a0"},
	"renameat": {"a0", "a2"}, "renameat2": {"a0", "a2"}, "linkat": {"a0", "a2"}, "symlinkat": {"a1"},
}

// auditCall fills in an event that was recorded because of a rule for system calls.
func auditCall(ev *schema.Event, call auditRecord, records []auditRecord) {
	name := cmp.Or(call.names["SYSCALL"], call.get("syscall"))
	setPresent(ev.Attributes, "audit.syscall", name)
	setPresent(ev.Attributes, "audit.key", call.get("key"))
	if ev.EventOutcome == failure {
		setPresent(ev.Attributes, "audit.exit", call.get("exit"))
	}

	// Without the name of the call or with an open folder, nobody can tell where a
	// relative name starts.
	folder := ev.Attributes["process.working_directory"]
	if call.names["SYSCALL"] == "" {
		folder = ""
	}
	for _, arg := range auditFolders[name] {
		if a := call.get(arg); a != "ffffffffffffff9c" && a != "ffffff9c" { // AT_FDCWD
			folder = ""
		}
	}
	paths := map[string]string{} // by what happened to them
	for _, r := range records {
		named, kind := r.get("name"), r.get("nametype")
		if r.kind != "PATH" || named == "" {
			continue
		}
		if folder != "" && !path.IsAbs(named) {
			named = strings.TrimSuffix(folder, "/") + "/" + named // not cleaned, as .. can follow a link
		}
		if kind != "CREATE" && kind != "DELETE" && kind != "PARENT" {
			kind = ""
		}
		if paths[kind] == "" {
			paths[kind] = named
		}
	}
	created, deleted := paths["CREATE"], paths["DELETE"]
	setPresent(ev.Attributes, "file.path", cmp.Or(created, deleted, paths[""], paths["PARENT"]))

	switch {
	case name == "execve" || name == "execveat":
		ev.EventCategory, ev.EventAction = process, "process_start"
	case len(paths) == 0:
		ev.EventAction = "system_call"
	default:
		ev.EventCategory, ev.EventAction = file, auditFileAction(call, name)
		if ev.EventAction == "file_rename" {
			setPresent(ev.Attributes, "file.previous_path", deleted)
		} else if created != "" { // by a call that opens a file, for example
			ev.EventAction = "file_create"
		}
	}
}

// auditFileActions says what the calls do whose names contain a word. The first that fits
// counts.
var auditFileActions = []struct{ word, action string }{
	{"rename", "file_rename"},
	{"unlink", "file_delete"}, {"rmdir", "file_delete"},
	{"link", "file_create"}, {"mkdir", "file_create"}, {"mknod", "file_create"}, {"creat", "file_create"},
	{"chmod", "file_change"}, {"chown", "file_change"}, {"setxattr", "file_change"}, {"removexattr", "file_change"}, {"truncate", "file_change"},
}

func auditFileAction(call auditRecord, name string) string {
	for _, a := range auditFileActions {
		if strings.Contains(name, a.word) {
			return a.action
		}
	}
	flags := map[string]string{"open": "a1", "openat": "a2"}[name]
	if n, err := strconv.ParseUint(call.get(flags), 16, 64); err == nil && n&3 != 0 { // not O_RDONLY
		return "file_write"
	}
	return "file_open"
}

package parsers

import (
	"slices"
	"strings"

	"sentrix/internal/schema"
)

const sudoCommand = "COMMAND="

// sudoFields are the fields that sudo writes before the command, in its order.
var sudoFields = []struct{ name, attribute string }{
	{"HOST", ""}, {"TTY", "process.tty"}, {"CHROOT", ""}, {"PWD", "process.working_directory"},
	{"USER", "user.target.name"}, {"GROUP", "user.target.group.name"}, {"TSID", ""}, {"ENV", ""},
}

// sudo parses "alice : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls", with
// a reason in front of the fields if the command was refused. Whoever runs sudo
// is user.name, and the account the command runs as is user.target.name.
func sudo(ev *schema.Event, text string) bool {
	user, rest, ok := strings.Cut(text, " : ")
	if !ok || user == "" {
		return false
	}
	before, command, ok := strings.Cut(rest, sudoCommand)
	if !ok || command == "" {
		return false
	}
	ev.EventCategory, ev.EventAction, ev.EventOutcome = process, "sudo_command", success
	ev.UserName, ev.ProcessCommandLine = user, command
	ev.Attributes = map[string]string{}
	fields := strings.Split(strings.TrimSuffix(before, " ; "), " ; ")
	if !strings.Contains(fields[0], "=") && fields[0] != "" {
		ev.EventOutcome, ev.Attributes["event.reason"] = failure, fields[0]
		fields = fields[1:]
	}
	values, ok := readSudoFields(fields)
	// The directory, the environment and the command's arguments can contain
	// " ; USER=bob ; COMMAND=/bin/ls". Then nobody can tell which part sudo wrote.
	if !ok || strings.Contains(command, sudoCommand) {
		ev.ParseStatus = schema.ParsePartial
		return true
	}
	for name, value := range values {
		ev.Attributes[name] = value
	}
	ev.ProcessExecutable, _, _ = strings.Cut(command, " ")
	return true
}

// readSudoFields returns false unless each field comes once and in sudo's order.
func readSudoFields(fields []string) (map[string]string, bool) {
	values := map[string]string{}
	next := 0
	for _, field := range fields {
		name, value, _ := strings.Cut(field, "=")
		i := slices.IndexFunc(sudoFields[next:], func(f struct{ name, attribute string }) bool { return f.name == name })
		if i < 0 {
			return nil, false
		}
		if a := sudoFields[next+i].attribute; a != "" {
			values[a] = value
		}
		next += i + 1
	}
	return values, values["user.target.name"] != ""
}

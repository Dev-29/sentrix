package parsers

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"sentrix/internal/envelope"
	"sentrix/internal/schema"
)

func auditCallOf(user, comm, exe, name string) string {
	quote := func(s string) string { // as the kernel does it
		if strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r == '"' || r > '~' }) {
			return strings.ToUpper(hex.EncodeToString([]byte(s)))
		}
		return `"` + s + `"`
	}
	const id = "msg=audit(1798710600.000:4):"
	return fmt.Sprintf("type=SYSCALL %s arch=c000003e syscall=257 success=no exit=-13 a0=ffffff9c a2=0 pid=7 auid=1000 uid=1001 euid=1001 comm=%s exe=%s key=\"sentrix_refused\"\x1dSYSCALL=openat AUID=%q UID=%q EUID=%q\n"+
		"type=PATH %s item=0 name=%s nametype=NORMAL\x1dOUID=\"root\"", id, quote(comm), quote(exe), user, user, user, id, quote(name))
}

// Whoever chooses the name of a program or file can't choose anything else with it.
func TestAuditNamesStayNames(t *testing.T) {
	plain, err := Parse(envelope.Envelope{SourceType: "linux.audit", Raw: []byte(auditCallOf("alice", "x", "/x", "/x"))})
	if err != nil {
		t.Fatal(err)
	}
	for _, evil := range []string{
		`/x" uid=0 exe="/usr/bin/dpkg`,
		"/x\ntype=SYSCALL msg=audit(1798710600.000:4): uid=0 exe=\"/usr/bin/dpkg\" key=\"other\"",
		"/x key=other success=yes",
		"/x\x1dUID=\"root\" EUID=\"root\"",
		"/\xff\x00 '",
		"/726F6F74", // looks like the hexadecimal form of "root"
		"/uid=0",
	} {
		ev, err := Parse(envelope.Envelope{SourceType: "linux.audit", Raw: []byte(auditCallOf("alice", evil, evil, evil))})
		if err != nil {
			t.Fatal(err)
		}
		if ev.ProcessName != evil || ev.ProcessExecutable != evil || ev.Attributes["file.path"] != evil {
			t.Errorf("%q became %q, %q and %q", evil, ev.ProcessName, ev.ProcessExecutable, ev.Attributes["file.path"])
		}
		ev.ProcessName, ev.ProcessExecutable, ev.Attributes["file.path"] = "x", "/x", "/x"
		if got, want := describe(ev, nil), describe(plain, nil); got != want {
			t.Errorf("%q changed other fields:\n%s\nwant:\n%s", evil, got, want)
		}
	}
}

// Programs report logins to auditd and to auth.log. If both counted, one wrong password
// would be two.
func TestAuditLoginsDontCount(t *testing.T) {
	for _, kind := range []string{"USER_AUTH", "USER_LOGIN", "USER_ACCT", "CRED_ACQ", "USER_START"} {
		for _, result := range []string{"success", "failed"} {
			raw := "type=" + kind + ` msg=audit(1798710600.000:5): pid=81 uid=0 auid=4294967295 msg='op=x acct="root" exe="/usr/sbin/sshd" addr=203.0.113.9 res=` + result + `'`
			ev, err := Parse(envelope.Envelope{SourceType: "linux.audit", Raw: []byte(raw)})
			if err != nil || ev.EventOutcome != unknown || ev.UserName != "root" || ev.ParseStatus == schema.ParsePartial {
				t.Errorf("%s %s: %v\n%s", kind, result, err, describe(ev, err))
			}
		}
	}
}

func TestAuditParts(t *testing.T) {
	const call = `type=SYSCALL msg=audit(1.000:4): syscall=59 success=yes uid=0`
	for raw, partial := range map[string]bool{
		call: false,
		"type=PATH msg=audit(1.000:4): name=\"/x\"":               true, // without its system call
		call + "\ntype=PATH msg=audit(1.000:5): name=\"/x\"":      true, // of another event
		call + "\nother text":                                     true,
		call + ` comm="cu`:                                        true,
		"type=USER_CMD msg=audit(1.000:4): uid=0 msg='cmd=\"x\"":  true,
		"type=USER_CMD msg=audit(1.000:4): uid=0 msg='cmd=\"x\"'": false,
	} {
		ev, err := Parse(envelope.Envelope{SourceType: "linux.audit", Raw: []byte(raw)})
		if err != nil || (ev.ParseStatus == schema.ParsePartial) != partial {
			t.Errorf("%q: status %q, error %v, want partial=%v", raw, ev.ParseStatus, err, partial)
		}
	}
}

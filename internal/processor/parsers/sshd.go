package parsers

import (
	"strings"

	"sentrix/internal/schema"
)

// The user name is chosen by whoever connects, and may itself contain
// " from 198.51.100.1 port 22 ssh2". Two things keep such an address out of the
// event: a greedy user group with the address at the end of the message, which
// sshd writes, or an address before any text from the client. Where neither is
// possible the pattern is forgeable. An account that exists needs no such care.
const (
	from   = ` from (?P<ip>\S+) port (?P<port>\d+)`
	client = `(?P<ip>\S+) port (?P<port>\d+)`
	server = `(?P<dstip>\S+) port (?P<dstport>\d+)`
	who    = `(?:(?P<invalid>invalid )|authenticating )?user (?P<user>.*) `
)

var sshdPatterns = []pattern{
	// Clients try "none" first to ask what the server supports. That is no attempt.
	{re: message(`Failed (?P<method>none) for (?P<invalid>invalid user )?(?P<user>.*)` + from + ` ssh2`),
		category: authentication, action: "ssh_login", outcome: unknown},
	{re: message(`Failed (?P<method>\S+) for (?P<invalid>invalid user )(?P<user>.*)` + from + ` ssh2`),
		category: authentication, action: "ssh_login", outcome: failure},
	{re: message(`Failed (?P<method>\S+) for (?P<invalid>invalid user )(?P<user>.*)` + from + ` ssh2: .+`),
		category: authentication, action: "ssh_login", outcome: failure, forgeable: true},
	{re: message(`Failed (?P<method>\S+) for (?P<user>.+?)` + from + ` ssh2(?:: .+)?`),
		category: authentication, action: "ssh_login", outcome: failure},
	{re: message(`Accepted (?P<method>\S+) for (?P<user>.+?)` + from + ` ssh2(?:: .+)?`),
		category: authentication, action: "ssh_login", outcome: success},

	// These come with one of the lines above, or while a login is still going on.
	{re: message(`(?:Postponed|Partial) (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>.*)` + from + ` ssh2(?:: .+)?`),
		category: authentication, action: "ssh_login", outcome: unknown, forgeable: true},
	{re: message(`Invalid user (?P<user>.*) from (?P<ip>\S+)(?: port (?P<port>\d+))?`),
		category: authentication, action: "ssh_invalid_user", outcome: unknown},
	{re: message(`User (?P<user>.+?) from (?P<ip>\S+) not allowed because (?P<reason>.+)`),
		category: authentication, action: "ssh_user_denied", outcome: unknown},
	{re: message(`maximum authentication attempts exceeded for (?P<invalid>invalid user )?(?P<user>.*)` + from + ` ssh2`),
		category: authentication, action: "ssh_max_attempts", outcome: unknown},
	{re: message(`PAM: (?P<reason>.+?) for (?P<invalid>illegal user )?(?P<user>.*) from (?P<ip>\S+)`),
		category: authentication, action: "pam_auth", outcome: unknown},

	{re: message(`Connection` + from + ` on ` + server + `(?: .*)?`), category: network, action: "ssh_connect"},
	{re: message(`(?:Connection (?:closed|reset) by|Disconnected from) ` + client), category: network, action: "ssh_disconnect"},
	{re: message(`(?:Connection (?:closed|reset) by|Disconnected from) ` + who + client), category: network, action: "ssh_disconnect"},
	{re: message(`Received disconnect` + from + `:\d+: (?P<reason>.*)`), category: network, action: "ssh_disconnect"},
	{re: message(`Disconnecting ` + client + `: (?P<reason>.+)`), category: network, action: "ssh_disconnect"},
	{re: message(`Disconnecting ` + who + client + `: (?P<reason>.+)`), category: network, action: "ssh_disconnect", forgeable: true},
	{re: message(`drop connection #\d+ from \[(?P<ip>[^\]]+)\]:(?P<port>\d+) on \[(?P<dstip>[^\]]+)\]:(?P<dstport>\d+) (?P<reason>.+)`),
		category: network, action: "ssh_connect", outcome: failure},

	{re: message(`Unable to negotiate with ` + client + `: (?P<reason>.+)`), category: network, action: "ssh_handshake", outcome: failure},
	{re: message(`(?:banner exchange|ssh_dispatch_run_fatal): Connection` + from + `: (?P<reason>.+)`), category: network, action: "ssh_handshake", outcome: failure},
	{re: message(`Protocol major versions differ for ` + client + `: .+`), category: network, action: "ssh_handshake", outcome: failure},
	{re: message(`(?:Did not receive identification string|Bad protocol version identification '.*') from (?P<ip>\S+)(?: port (?P<port>\d+))?`),
		category: network, action: "ssh_handshake", outcome: failure},
	{re: message(`Timeout before authentication for (?:connection from )?(?P<ip>\S+)(?: port (?P<port>\d+)| to (?P<dstip>\S+), pid = \d+)?`),
		category: network, action: "ssh_timeout", outcome: failure},

	{re: message(`Starting session: .+ for (?P<user>\S+)` + from + ` id \d+`), category: session, action: "ssh_session"},
	{re: message(`Server listening on ` + server + `\.`), category: process, action: "ssh_server_start"},
	{re: message(`Received signal \d+; terminating\.`), category: process, action: "ssh_server_stop"},
}

func sshd(ev *schema.Event, text string) bool {
	text = strings.TrimSuffix(text, " [preauth]") // added to messages from the unprivileged process
	text = strings.TrimPrefix(strings.TrimPrefix(text, "error: "), "fatal: ")
	return match(ev, sshdPatterns, text)
}

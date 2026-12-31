//go:build e2e

package e2e

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sentrix/internal/testenv"
	"sentrix/test/stack"
)

// The server has got another address, as after a change of the Wi-Fi. An agent that is
// installed knows only the old one, and so does the package for a new computer. Both
// have to find the server without any help.
func TestServerWithAnotherAddress(t *testing.T) {
	t.Parallel()
	s := stack.Start(t)
	s.MoveFrom(t, "192.0.2.1") // reserved for documentation, so there is no computer
	server := s.Serve(t)
	logFile := filepath.Join(s.Dir, "auth.log")
	arrives := func(user string) {
		t.Helper()
		appendTo(t, logFile, time.Now().UTC().Format("Jan _2 15:04:05")+" web01 sshd[811]: Failed password for "+user+" from 203.0.113.9 port 52144 ssh2\n")
		testenv.Eventually(t, time.Minute, user+"'s failed login is stored", func() bool {
			for _, e := range all(t, s) {
				if e.UserName == user && e.AgentID == s.AgentID {
					return true
				}
			}
			return false
		})
	}

	agent := s.Agent(t, logFile, "UTC")
	arrives("alice")
	if !strings.Contains(agent.Output(), "found the server at another address") {
		t.Errorf("the agent doesn't say where the server is:\n%s", agent.Output())
	}

	// Someone adds the new address to the certificate. The agent still knows only the old one.
	if code := server.Stop(t); code != 0 {
		t.Errorf("server exit code = %d", code)
	}
	out, err := s.Script(nil, "certs.sh", filepath.Join(s.Config, "certs"), "siem.example", "192.0.2.77")
	if want := "for DNS:localhost,IP:127.0.0.1,DNS:siem.example,IP:192.0.2.77,IP:192.0.2.1 in"; err != nil || !strings.Contains(out, want) {
		t.Errorf("%v: %q, want %q", err, out, want)
	}
	s.Serve(t)
	arrives("bob")

	if id := s.Enrol(t, filepath.Join(s.Dir, "new-agent")); id == s.AgentID {
		t.Errorf("the new agent has the ID of the first one, %s", id)
	}
}

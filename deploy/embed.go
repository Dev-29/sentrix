// Package deploy holds the files that install an agent, so that the server can hand
// them out. They always fit the server's own version.
package deploy

import "embed"

// AgentFiles are the scripts for Linux and Windows, the unit for systemd, the rules for
// auditd and the settings for Sysmon.
//
//go:embed install-agent.sh siem-agent.service audit-rules.sh install-agent.ps1 Install.cmd sysmon.xml
var AgentFiles embed.FS

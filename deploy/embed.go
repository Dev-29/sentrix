// Package deploy holds the files that install an agent, so that the server can hand
// them out. They always fit the server's own version.
package deploy

import "embed"

// AgentFiles are the scripts for Linux and Windows and the unit for systemd.
//
//go:embed install-agent.sh siem-agent.service install-agent.ps1 Install.cmd
var AgentFiles embed.FS

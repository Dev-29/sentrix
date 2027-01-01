// Package agentpackage makes the files that install the agent on another computer. A
// package holds the program, its settings, the server's address and the fingerprint of
// the CA. It holds no secret, so one package is enough for all computers. The token
// that each of them needs is typed in there.
package agentpackage

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"sentrix/deploy"
	"sentrix/internal/config"
	"sentrix/internal/pki"
)

// The systems that there are packages for.
const (
	Linux   = "linux"
	Windows = "windows"
)

// Problem says why there is no package, to the admin who wants one.
type Problem string

func (p Problem) Error() string { return string(p) }

// Packages makes the packages for the agents of one server.
type Packages struct {
	addresses             []string
	ingestPort, enrolPort string
	fingerprint           string
	programs              []string
	problem               error
}

// File is a finished package.
type File struct {
	Name   string
	Data   []byte
	SHA256 string // the same as long as the server and its address are
}

// hostName leaves out everything that means something to a shell. Names come from a
// certificate, which can have any text in it.
var hostName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$`)

// New reads from the gateway's certificate how other computers reach this server.
// programs are the directories that can have the agent's programs. If something is
// missing, Build says what.
func New(cfg config.Gateway, fingerprint string, programs ...string) *Packages {
	p := &Packages{fingerprint: fingerprint, programs: programs}
	cert, err := pki.ReadCertificate(cfg.CertFile)
	if err != nil {
		p.problem = Problem("the server can't read the gateway's certificate, which has the address for agents")
		return p
	}
	ingest, ingestPort, err1 := net.SplitHostPort(cfg.Addr)
	enrol, enrolPort, err2 := net.SplitHostPort(cfg.EnrolmentAddr)
	if err := errors.Join(err1, err2); err != nil {
		p.problem = Problem("gateway.addr or gateway.enrolment_addr has no port")
		return p
	}
	p.ingestPort, p.enrolPort = ingestPort, enrolPort
	// Such a gateway is still good for an agent on the server itself.
	onlyHere := local(ingest) || local(enrol)
	names := slices.DeleteFunc(slices.Clone(cert.DNSNames), func(name string) bool { return !hostName.MatchString(name) })
	for _, ip := range cert.IPAddresses {
		names = append(names, ip.String())
	}
	p.addresses = slices.DeleteFunc(names, func(name string) bool { return local(name) != onlyHere })
	if len(p.addresses) == 0 {
		p.problem = Problem(`the server's certificate has no name or address that other computers can use: docs/OPERATIONS.md, "Renew the server's certificate", says how to make a new one`)
	}
	return p
}

func local(host string) bool {
	ip, err := netip.ParseAddr(host)
	return host == "localhost" || err == nil && ip.IsLoopback()
}

// Addresses returns the names and addresses that a package can be for, the usual one
// first.
func (p *Packages) Addresses() []string { return p.addresses }

// OnlyHere reports whether the gateway can't be reached from other computers.
func (p *Packages) OnlyHere() bool { return len(p.addresses) > 0 && local(p.addresses[0]) }

// Build makes the package for a system. Without an address, it takes the usual one.
func (p *Packages) Build(system, address string) (File, error) {
	if system != Linux && system != Windows {
		return File{}, Problem("there are packages for linux and windows")
	}
	if p.problem != nil {
		return File{}, p.problem
	}
	if address == "" {
		address = p.addresses[0]
	}
	if !slices.Contains(p.addresses, address) {
		return File{}, Problem("the package can only be for a name or address in the server's certificate: " + strings.Join(p.addresses, ", "))
	}
	server, enrolment := "https://"+net.JoinHostPort(address, p.ingestPort), "https://"+net.JoinHostPort(address, p.enrolPort)

	build, name, program := p.linux, "sentrix-agent-linux.sh", "siem-agent"
	if system == Windows {
		build, name, program = p.windows, "sentrix-agent-windows.zip", "siem-agent.exe"
	}
	data, err := p.program(program)
	if err != nil {
		return File{}, err
	}
	if data, err = build(data, server, enrolment); err != nil {
		return File{}, fmt.Errorf("make the package %s: %w", name, err)
	}
	return File{Name: name, Data: data, SHA256: checksum(data)}, nil
}

func (p *Packages) program(name string) ([]byte, error) {
	for _, dir := range p.programs {
		data, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // the caller chooses the directories
		if !errors.Is(err, os.ErrNotExist) {
			return data, err
		}
	}
	return nil, Problem("the program " + name + " isn't on this server: run install.sh of a complete release again")
}

// A fixed time, so that the same files make the same package.
var fileTime = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

const linuxSettings = `{
  "server_url": "%s",
  "state_dir": "/var/lib/siem-agent",
  "inputs": [{"type": "journald"}]
}
`

// The files follow behind the last line. The checksum notices an incomplete copy.
const linuxStart = `#!/bin/sh
# Installs the Sentrix agent on this computer, or updates it. It asks for a token, which
# an admin creates on the page "Agents".
# Usage: sudo sh sentrix-agent-linux.sh [--audit] [--web]
# With --audit, it also sets up auditd, which records files and programs. The agent sends
# that too. With --web, it also reads the logs of a web server. docs/GUIDE.md explains it.
set -eu
case "$#$*" in
  0 | 1--audit | 1--web | "2--audit --web" | "2--web --audit") ;;
  *) echo "Usage: sudo sh $0 [--audit] [--web]" >&2; exit 2 ;;
esac
[ "$(id -u)" = 0 ] || { echo "It needs root rights: sudo sh $0" >&2; exit 1; }
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
trap 'exit 1' INT TERM
tail -n +%d "$0" >"$work/files.tar.gz"
echo "%s  $work/files.tar.gz" | sha256sum --check --status ||
  { echo "This file is damaged or incomplete. Download or copy it again." >&2; exit 1; }
tar -xzf "$work/files.tar.gz" -C "$work"
sh "$work/install-agent.sh" '%s' '%s' "$@"
exit
`

func (p *Packages) linux(program []byte, server, enrolment string) ([]byte, error) {
	var files bytes.Buffer
	zipped := gzip.NewWriter(&files)
	archive := tar.NewWriter(zipped)
	add := func(name string, mode int64, data []byte) error {
		err := archive.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(data)), ModTime: fileTime, Typeflag: tar.TypeReg})
		if err == nil {
			_, err = archive.Write(data)
		}
		return err
	}
	err := errors.Join(add("siem-agent", 0o755, program), add("agent.json", 0o644, fmt.Appendf(nil, linuxSettings, server)))
	for _, name := range []string{"install-agent.sh", "siem-agent.service", "audit-rules.sh"} {
		data, readErr := deploy.AgentFiles.ReadFile(name)
		err = errors.Join(err, readErr, add(name, 0o644, data))
	}
	if err = errors.Join(err, archive.Close(), zipped.Close()); err != nil {
		return nil, err
	}
	return append(fmt.Appendf(nil, linuxStart, strings.Count(linuxStart, "\n")+1, checksum(files.Bytes()), enrolment, p.fingerprint), files.Bytes()...), nil
}

const windowsSettings = `{
  "server_url": "%s",
  "state_dir": "C:\\ProgramData\\siem-agent",
  "inputs": [
    {"type": "eventlog", "channel": "Security"},
    {"type": "eventlog", "channel": "System"},
    {"type": "eventlog", "channel": "Windows PowerShell"},
    {"type": "eventlog", "channel": "Microsoft-Windows-PowerShell/Operational"},
    {"type": "eventlog", "channel": "Microsoft-Windows-Windows Defender/Operational"},
    {"type": "eventlog", "channel": "Microsoft-Windows-Sysmon/Operational"}
  ]
}
`

func (p *Packages) windows(program []byte, server, enrolment string) ([]byte, error) {
	start, err := deploy.AgentFiles.ReadFile("Install.cmd")
	if err != nil {
		return nil, err
	}
	script, err := deploy.AgentFiles.ReadFile("install-agent.ps1")
	if err != nil {
		return nil, err
	}
	// Without a change, because a rule knows its hash.
	sysmon, err := deploy.AgentFiles.ReadFile("sysmon.xml")
	if err != nil {
		return nil, err
	}
	// A double click can't choose an option, so there is a file to start for each.
	launcher := func(options string) []byte {
		// cmd.exe can miss lines that don't end as is usual on Windows.
		return []byte(strings.NewReplacer("{{server}}", enrolment, "{{fingerprint}}", p.fingerprint, "{{options}}", options, "\n", "\r\n").Replace(string(start)))
	}
	var data bytes.Buffer
	archive := zip.NewWriter(&data)
	for _, f := range []struct {
		name string
		data []byte
	}{
		{"Install.cmd", launcher("")}, {"Install with more logging.cmd", launcher(" -MoreLogging")}, {"Install with Sysmon.cmd", launcher(" -MoreLogging -Sysmon")},
		{"install-agent.ps1", script}, {"sysmon.xml", sysmon}, {"agent.json", fmt.Appendf(nil, windowsSettings, server)}, {"siem-agent.exe", program},
	} {
		w, err := archive.CreateHeader(&zip.FileHeader{Name: f.name, Method: zip.Deflate, Modified: fileTime})
		if err != nil {
			return nil, err
		}
		if _, err := io.Copy(w, bytes.NewReader(f.data)); err != nil {
			return nil, err
		}
	}
	if err := archive.Close(); err != nil {
		return nil, err
	}
	return data.Bytes(), nil
}

func checksum(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

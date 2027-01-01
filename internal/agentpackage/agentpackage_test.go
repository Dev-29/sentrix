package agentpackage

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"io"
	"maps"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"sentrix/internal/config"
	"sentrix/internal/pki"
)

var fingerprint = "sha256:" + strings.Repeat("ab", 32)

// gateway returns settings with a new certificate for these names.
func gateway(t *testing.T, names []string, ips ...string) config.Gateway {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), DNSNames: names}
	for _, ip := range ips {
		template.IPAddresses = append(template.IPAddresses, net.ParseIP(ip))
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "gateway.pem")
	if err := os.WriteFile(path, pki.EncodeCertificate(cert), 0o600); err != nil {
		t.Fatal(err)
	}
	return config.Gateway{Addr: ":8443", EnrolmentAddr: "0.0.0.0:8444", CertFile: path}
}

// programs returns a directory with stand-ins for the agent.
func programs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"siem-agent", "siem-agent.exe"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("program "+name+"\x00\xff\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func build(t *testing.T, p *Packages, system, address string) File {
	t.Helper()
	f, err := p.Build(system, address)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// linuxFiles returns the first part of a package and the files behind it.
func linuxFiles(t *testing.T, f File) (start string, files map[string]string) {
	t.Helper()
	start, rest, found := strings.Cut(string(f.Data), "\nexit\n")
	if !found {
		t.Fatal("found no end of the script")
	}
	unzipped, err := gzip.NewReader(strings.NewReader(rest))
	if err != nil {
		t.Fatal(err)
	}
	files = map[string]string{}
	for archive := tar.NewReader(unzipped); ; {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			return start, files
		}
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(archive)
		if err != nil {
			t.Fatal(err)
		}
		files[header.Name] = string(data)
	}
}

func windowsFiles(t *testing.T, f File) map[string]string {
	t.Helper()
	archive, err := zip.NewReader(bytes.NewReader(f.Data), int64(len(f.Data)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, entry := range archive.File {
		r, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name] = string(data)
	}
	return files
}

func TestAddresses(t *testing.T) {
	names := []string{"localhost", "siem.example"}
	ips := []string{"127.0.0.1", "192.0.2.10", "2001:db8::7", "::1"}
	for _, tc := range []struct {
		name            string
		addr, enrolment string
		names, ips      []string
		want            []string
		onlyHere        bool
	}{
		{"for other computers", ":8443", ":8444", names, ips, []string{"siem.example", "192.0.2.10", "2001:db8::7"}, false},
		{"on one address", "192.0.2.10:8443", "[::]:8444", names, ips, []string{"siem.example", "192.0.2.10", "2001:db8::7"}, false},
		{"only for this computer", "127.0.0.1:8443", "127.0.0.1:8444", names, ips, []string{"localhost", "127.0.0.1", "::1"}, true},
		{"new agents only from this computer", ":8443", "localhost:8444", names, ips, []string{"localhost", "127.0.0.1", "::1"}, true},
		{"no name for others", ":8443", ":8444", []string{"localhost"}, []string{"127.0.0.1"}, nil, false},
		{"no port", "siem.example", ":8444", names, ips, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := gateway(t, tc.names, tc.ips...)
			cfg.Addr, cfg.EnrolmentAddr = tc.addr, tc.enrolment
			p := New(cfg, fingerprint, programs(t))
			if !slices.Equal(p.Addresses(), tc.want) || p.OnlyHere() != tc.onlyHere {
				t.Errorf("got %q (only here: %v), want %q (%v)", p.Addresses(), p.OnlyHere(), tc.want, tc.onlyHere)
			}
			_, err := p.Build(Linux, "")
			if problem := Problem(""); (len(tc.want) == 0) != errors.As(err, &problem) {
				t.Errorf("got %v", err)
			}
		})
	}
}

// The names in a certificate end up in scripts that run as root. Anything else than a
// name or an address must not get there.
func TestPackagesRefuseManipulatedNames(t *testing.T) {
	evil := []string{"x';reboot;'", "$(reboot)", "`reboot`", "a b", "x\ny", `x"&calc&"`, "-siem", "%PATH%", "fe80::1%;reboot", "*.example", "", "x|y.example", "ü.example"}
	names := slices.DeleteFunc(slices.Clone(evil), func(s string) bool { return s == "" || s == "ü.example" }) // Go can't write these two
	p := New(gateway(t, append(names, "siem.example")), fingerprint, programs(t))
	if want := []string{"siem.example"}; !slices.Equal(p.Addresses(), want) {
		t.Errorf("accepted %q, want only %q", p.Addresses(), want)
	}
	for _, name := range append(evil, "other.example", "localhost") {
		for _, system := range []string{Linux, Windows} {
			f, err := p.Build(system, name)
			if name == "" {
				continue // the usual one
			}
			if problem := Problem(""); !errors.As(err, &problem) || f.Data != nil {
				t.Errorf("made a package for %s and %q: %v", system, name, err)
			}
		}
	}
	if _, err := p.Build("windows; reboot", ""); err == nil {
		t.Error("made a package for a system that doesn't exist")
	}
}

// Whoever finds a package learns nothing that lets them send logs or enrol an agent.
func TestPackagesHoldNoSecret(t *testing.T) {
	cfg := gateway(t, []string{"siem.example"}, "2001:db8::7")
	cfg.KeyFile, cfg.ClientCAKeyFile = "/etc/siem/certs/gateway.key", "/etc/siem/certs/ca.key"
	p := New(cfg, fingerprint, programs(t))
	linux, windows := build(t, p, Linux, ""), build(t, p, Windows, "")
	start, files := linuxFiles(t, linux)
	if got, want := slices.Sorted(maps.Keys(files)), []string{"agent.json", "audit-rules.sh", "install-agent.sh", "siem-agent", "siem-agent.service"}; !slices.Equal(got, want) {
		t.Errorf("the package for Linux has %q, want %q", got, want)
	}
	files["start"] = start
	forWindows := windowsFiles(t, windows)
	if got, want := slices.Sorted(maps.Keys(forWindows)), []string{"Install with Sysmon.cmd", "Install with more logging.cmd", "Install.cmd", "agent.json", "install-agent.ps1", "siem-agent.exe", "sysmon.xml"}; !slices.Equal(got, want) {
		t.Errorf("the package for Windows has %q, want %q", got, want)
	}
	for _, all := range []map[string]string{files, forWindows} {
		for name, text := range all {
			for _, secret := range []string{"PRIVATE KEY", "BEGIN CERTIFICATE", "/etc/siem/", "PASSWORD=", `password"`} {
				if strings.Contains(text, secret) {
					t.Errorf("%s has %q in it", name, secret)
				}
			}
		}
	}

	// What is in them instead
	for _, tc := range []struct{ name, text, want string }{
		{"start", start, "install-agent.sh\" 'https://siem.example:8444' '" + fingerprint + "'"},
		{"settings for Linux", files["agent.json"], `"server_url": "https://siem.example:8443"`},
		{"program for Linux", files["siem-agent"], "program siem-agent\x00\xff\n"},
		{"Install.cmd", forWindows["Install.cmd"], "-Server https://siem.example:8444 -CaFingerprint " + fingerprint + " -Pause')"},
		{"the file for more logging", forWindows["Install with more logging.cmd"], "-Server https://siem.example:8444 -CaFingerprint " + fingerprint + " -Pause -MoreLogging')"},
		{"the file for Sysmon", forWindows["Install with Sysmon.cmd"], "-Server https://siem.example:8444 -CaFingerprint " + fingerprint + " -Pause -MoreLogging -Sysmon')"},
		{"settings for Windows", forWindows["agent.json"], `"server_url": "https://siem.example:8443"`},
		{"settings for Windows", forWindows["agent.json"], `{"type": "eventlog", "channel": "Microsoft-Windows-Windows Defender/Operational"}`},
		{"program for Windows", forWindows["siem-agent.exe"], "program siem-agent.exe\x00\xff\n"},
	} {
		if !strings.Contains(tc.text, tc.want) {
			t.Errorf("%s doesn't have %q:\n%.2000s", tc.name, tc.want, tc.text)
		}
	}
	for _, name := range []string{"Install.cmd", "Install with more logging.cmd", "Install with Sysmon.cmd"} {
		if cmd := forWindows[name]; strings.Count(cmd, "\n") != strings.Count(cmd, "\r\n") || strings.Contains(cmd, "{{") || strings.Count(cmd, "https://") != 1 {
			t.Errorf("%s has lines that don't end with CR LF, or something that wasn't filled in, or also in a comment:\n%q", name, cmd)
		}
	}
	// A rule knows the hash of this file, so not one byte may be different.
	if settings, err := os.ReadFile("../../deploy/sysmon.xml"); err != nil || forWindows["sysmon.xml"] != string(settings) {
		t.Errorf("the package has other settings for Sysmon than deploy/sysmon.xml (%v)", err)
	}
	for name, text := range map[string]string{"linux.json": files["agent.json"], "windows.json": forWindows["agent.json"]} {
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		// Channels exist only on Windows, so elsewhere that is all it may complain about.
		if _, err := config.LoadAgent(path); err != nil && (name != "windows.json" || strings.Count(err.Error(), "inputs[") != strings.Count(err.Error(), "needs Windows")) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, files := linuxFiles(t, build(t, p, Linux, "2001:db8::7")); !strings.Contains(files["agent.json"], `"https://[2001:db8::7]:8443"`) {
		t.Errorf("the address isn't in brackets: %s", files["agent.json"])
	}
}

// An admin can compare the checksum on the server with the one on the other computer.
func TestSamePackageEveryTime(t *testing.T) {
	cfg, dir := gateway(t, []string{"siem.example"}), programs(t)
	for _, system := range []string{Linux, Windows} {
		first, second := build(t, New(cfg, fingerprint, dir), system, ""), build(t, New(cfg, fingerprint, dir), system, "siem.example")
		if first.SHA256 != second.SHA256 || first.SHA256 != checksum(second.Data) {
			t.Errorf("%s: %s, then %s", first.Name, first.SHA256, second.SHA256)
		}
	}
}

func TestMissingPrograms(t *testing.T) {
	cfg, empty, full := gateway(t, []string{"siem.example"}), t.TempDir(), programs(t)
	if f := build(t, New(cfg, fingerprint, empty, full), Linux, ""); len(f.Data) == 0 {
		t.Error("the second directory isn't used")
	}
	_, err := New(cfg, fingerprint, empty).Build(Windows, "")
	if problem := Problem(""); !errors.As(err, &problem) || !strings.Contains(err.Error(), "siem-agent.exe") {
		t.Errorf("got %v", err)
	}
	cfg.CertFile = filepath.Join(empty, "missing.pem")
	if _, err = New(cfg, fingerprint, full).Build(Linux, ""); err == nil || strings.Contains(err.Error(), empty) {
		t.Errorf("got %v", err)
	}
}

// The first part of the package runs here with stand-ins: a user who isn't root, and one
// who seems to be. The end-to-end tests install a real one.
func TestStartOfTheLinuxPackage(t *testing.T) {
	f := build(t, New(gateway(t, []string{"siem.example"}), fingerprint, programs(t)), Linux, "")
	dir := t.TempDir()
	path := filepath.Join(dir, "a file.sh")
	for name, script := range map[string]string{
		"id": "echo 0",
		// Takes the place of the shell that would run install-agent.sh, and shows what it gets.
		"sh": `cd "$(dirname "$1")"; ls; shift; echo "$@"; cat siem-agent`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	run := func(data []byte, searched string, options ...string) (string, error) {
		t.Helper()
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), "/bin/sh", append([]string{path}, options...)...)
		cmd.Env = []string{"PATH=" + searched, "TMPDIR=" + dir}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	system := os.Getenv("PATH")
	if out, err := run(f.Data, system); err == nil || !strings.Contains(out, "sudo sh ") {
		t.Errorf("without root rights: %v, %s", err, out)
	}
	before, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, options := range [][]string{nil, {"--audit"}, {"--web"}, {"--audit", "--web"}, {"--web", "--audit"}} {
		out, err := run(f.Data, dir+":"+system, options...)
		want := "agent.json\naudit-rules.sh\nfiles.tar.gz\ninstall-agent.sh\nsiem-agent\nsiem-agent.service\n" +
			strings.Join(append([]string{"https://siem.example:8444", fingerprint}, options...), " ") + "\nprogram siem-agent\x00\xff\n"
		if err != nil || out != want {
			t.Errorf("%q: %v, got\n%q, want\n%q", options, err, out, want)
		}
	}
	for _, options := range [][]string{{"--audti"}, {"--audit", "--audit"}, {"--web", "--web"}, {"--audit --web"}, {"--web", "--audit", "--web"}, {"--help"}, {""}} {
		if out, err := run(f.Data, dir+":"+system, options...); err == nil || !strings.HasPrefix(out, "Usage: sudo sh ") || strings.Contains(out, fingerprint) {
			t.Errorf("%q: want how to use it, got %v, %s", options, err, out)
		}
	}
	if out, err := run(f.Data[:len(f.Data)-1], dir+":"+system); err == nil || !strings.Contains(out, "incomplete") {
		t.Errorf("a byte is missing: %v, %s", err, out)
	}
	if after, err := os.ReadDir(dir); err != nil || len(after) != len(before) {
		t.Errorf("something is left behind: %v, %v", after, err)
	}
}

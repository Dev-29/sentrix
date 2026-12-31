// Package docs checks what the documentation and the files in deploy/ promise.
package docs

import (
	"errors"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile("../../" + path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// Every threat has a test that exists or an accepted risk that is explained, and
// every risk belongs to a threat.
func TestThreatModel(t *testing.T) {
	tests := map[string]bool{}
	out, err := exec.CommandContext(t.Context(), "git", "-C", "../..", "grep", "--untracked", "-hoE", `^func (Test|Fuzz)[A-Za-z0-9]+`, "--", "*_test.go").Output()
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(out)) {
		tests[strings.TrimPrefix(strings.TrimSpace(line), "func ")] = true
	}

	threats, risks, _ := strings.Cut(read(t, "docs/THREAT_MODEL.md"), "\n## Accepted risks\n")
	explained, used := map[string]bool{}, map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^\| (R[0-9]+) \| [^|]+ \| [^|]+ \|$`).FindAllStringSubmatch(risks, -1) {
		explained[m[1]] = true
	}
	makefile := read(t, "Makefile")
	target := regexp.MustCompile("`make ([a-z-]+)`")
	name, risk := regexp.MustCompile("`((?:Test|Fuzz)[A-Za-z0-9]+)`"), regexp.MustCompile(`\bR[0-9]+\b`)
	for _, r := range risk.FindAllString(threats, -1) {
		used[r] = true
		if !explained[r] {
			t.Errorf("the risk %s isn't explained", r)
		}
	}
	for r := range explained {
		if !used[r] {
			t.Errorf("the risk %s belongs to no threat", r)
		}
	}
	rows := 0
	for line := range strings.Lines(threats) {
		cells := strings.Split(strings.Trim(strings.TrimSpace(line), "|"), "|")
		if len(cells) != 4 || !regexp.MustCompile(`^ [STRIDE](, [STRIDE])* $`).MatchString(cells[0]) {
			continue
		}
		rows++
		named := name.FindAllStringSubmatch(cells[3], -1)
		targets := target.FindAllStringSubmatch(cells[3], -1)
		for _, m := range targets {
			if !strings.Contains(makefile, "\n"+m[1]+": ") {
				t.Errorf("there is no target %s in the Makefile: %s", m[1], line)
			}
		}
		if len(named)+len(targets) == 0 && !risk.MatchString(cells[3]) {
			t.Errorf("no test and no accepted risk: %s", line)
		}
		for _, m := range named {
			if !tests[m[1]] {
				t.Errorf("there is no test %s: %s", m[1], line)
			}
		}
	}
	if rows < 50 || len(explained) < 10 {
		t.Errorf("found only %d threats and %d risks: has the form of the tables changed?", rows, len(explained))
	}
}

// The queue and the databases have only a password between them and an attacker, so
// other computers must not reach them.
func TestServicesListenOnlyLocally(t *testing.T) {
	ports := regexp.MustCompile(`(?m)^    ports:\n((?:      .*\n)+)`).FindAllStringSubmatch(read(t, "deploy/compose.yaml"), -1)
	if len(ports) != 3 {
		t.Errorf("%d services publish ports, want 3", len(ports))
	}
	for _, m := range ports {
		for line := range strings.Lines(m[1]) {
			if !strings.HasPrefix(line, `      - "127.0.0.1:${`) {
				t.Errorf("not only for this host: %s", line)
			}
		}
	}
	if strings.Contains(read(t, "deploy/compose.yaml"), "network_mode") {
		t.Error("a service uses the host's network")
	}
}

// A tag can be moved to another image, a hash can't.
func TestImagesArePinned(t *testing.T) {
	images := regexp.MustCompile(`(?m)^    image: (.*)$`).FindAllStringSubmatch(read(t, "deploy/compose.yaml"), -1)
	if len(images) != 3 {
		t.Errorf("%d images, want 3", len(images))
	}
	for _, m := range images {
		if !regexp.MustCompile(`:[0-9][^@]*@sha256:[0-9a-f]{64}$`).MatchString(m[1]) {
			t.Errorf("%s has no version with its hash", m[1])
		}
	}
}

// Windows PowerShell 5.1 leaves $PSScriptRoot empty in the defaults of parameters when a
// script is started with -File, so the script would stop there. PowerShell 7 fills it in.
func TestWindowsScriptFindsItsFolder(t *testing.T) {
	parameters, body, found := strings.Cut(read(t, "deploy/install-agent.ps1"), "\n)\n")
	if !found || !strings.Contains(parameters, "\nparam(\n") {
		t.Fatal("found no parameters: has the form of the script changed?")
	}
	if strings.Contains(parameters, "$PSScriptRoot") {
		t.Error("a parameter's default uses $PSScriptRoot")
	}
	for _, file := range []string{"siem-agent.exe", "agent.json", "sysmon.xml"} {
		if !strings.Contains(body, "Join-Path $PSScriptRoot '"+file+"'") {
			t.Errorf("the script doesn't look for %s in its own folder", file)
		}
	}
}

// The installer checks what it is told before it looks at the computer or changes it.
func TestInstallerRefusesWrongAnswers(t *testing.T) {
	for _, tc := range []struct {
		name, args, want string
		code             int
	}{
		{"help", "--help", "Usage: sudo ./install.sh", 0},
		{"unknown option", "--force", "--force", 2},
		{"option without an answer", "--admin", "--admin", 2},
		{"address with a scheme", "--address https://siem.example", "without https://", 2},
		{"address with a port", "--address 192.0.2.10:8443", "without https:// or a port", 2},
		{"address that doesn't exist", "--address 192.0.2.300", "192.0.2.300", 2},
		{"address with too few numbers", "--address 192.0.2", "192.0.2", 2},
		{"address of this computer itself", "--address 127.0.0.1", "itself", 2},
		{"this computer's own name for itself", "--address localhost", "itself", 2},
		{"name with a command", "--address $(id)", "$(id)", 2},
		{"name that looks like an option", "--address -siem", "-siem", 2},
		{"user with a wrong name", "--admin Ma/ya", "Ma/ya", 2},
		{"neither open nor local", "--web maybe", "--web", 2},
		// These are right, so the next thing it notices is that this isn't root.
		{"right answers", "--address siem.example --address 192.0.2.10 --address 2001:db8::7 --admin Maya --web open", "sudo", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if os.Geteuid() == 0 {
				t.Fatal("run the tests as an ordinary user: as root, this would install the server")
			}
			out, err := exec.CommandContext(t.Context(), "../../install.sh", strings.Fields(tc.args)...).CombinedOutput()
			code := 0
			if exit, ok := errors.AsType[*exec.ExitError](err); ok {
				code = exit.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if code != tc.code || !strings.Contains(string(out), tc.want) {
				t.Errorf("exit code %d, want %d, and output with %q:\n%s", code, tc.code, tc.want, out)
			}
		})
	}
}

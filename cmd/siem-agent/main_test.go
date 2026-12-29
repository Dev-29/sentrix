package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	good := write("good.json", fmt.Sprintf(`{"server_url": "https://127.0.0.1:8443", "state_dir": %q,
		"inputs": [{"path": "/l", "source_type": "linux.auth", "timezone": "UTC"}]}`, filepath.Join(dir, "state")))
	fingerprint := "sha256:" + strings.Repeat("ab", 32)
	bad := write("bad.json", `{"unknown": true}`)

	for _, tc := range []struct {
		name           string
		args           []string
		code           int
		stdout, stderr string
	}{
		{"version", []string{"version"}, 0, "siem-agent ", ""},
		{"no command", nil, 2, "", "Usage:"},
		{"unknown command", []string{"explode"}, 2, "", `unknown command "explode"`},
		{"good config", []string{"check-config", "--config", good}, 0, "config OK", ""},
		{"bad config", []string{"check-config", "--config", bad}, 1, "", "unknown"},
		{"run before enrolment", []string{"run", "--config", good}, 1, "", "siem-agent enroll"},
		{"enrol without a server", []string{"enroll", "--config", good}, 1, "", "--server"},
		{"enrol without a token", []string{"enroll", "--config", good, "--server", "https://127.0.0.1:1", "--ca-fingerprint", fingerprint}, 1, "", "no token"},
		{"a server for run", []string{"run", "--config", good, "--server", "x"}, 2, "", "-server"},
		{"no config given", []string{"check-config"}, 2, "", "--config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(t.Context(), tc.args, strings.NewReader("\n"), &stdout, &stderr); code != tc.code {
				t.Errorf("exit code = %d, want %d (stderr: %s)", code, tc.code, stderr.String())
			}
			if !strings.Contains(stdout.String(), tc.stdout) {
				t.Errorf("stdout = %q, want it to contain %q", stdout.String(), tc.stdout)
			}
			if !strings.Contains(stderr.String(), tc.stderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tc.stderr)
			}
		})
	}
}

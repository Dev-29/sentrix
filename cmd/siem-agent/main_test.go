package main

import (
	"bytes"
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
	good := write("good.json", `{"server_url": "https://127.0.0.1:8443", "ca_file": "/c/ca.pem", "cert_file": "/c/a.pem",
		"key_file": "/c/a.key", "state_dir": "/s", "inputs": [{"path": "/l", "source_type": "linux.auth", "timezone": "UTC"}]}`)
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
		{"run without its certificates", []string{"run", "--config", good}, 1, "", "certificate"},
		{"no config given", []string{"check-config"}, 2, "", "--config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(t.Context(), tc.args, &stdout, &stderr); code != tc.code {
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

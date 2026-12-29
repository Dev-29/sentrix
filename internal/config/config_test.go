package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func env(vars map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := vars[k]; return v, ok }
}

func writeFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadServerEnvironmentOverridesFile(t *testing.T) {
	cfg, err := LoadServer(writeFile(t, `{
		"log_level": "warn",
		"postgres": {"dsn": "postgres://file"},
		"clickhouse": {"addr": "file:9000", "database": "db", "user": "u", "password": "file-secret"}
	}`), env(map[string]string{
		"SIEM_POSTGRES_DSN":    "postgres://env",
		"SIEM_CLICKHOUSE_ADDR": "", // empty counts as unset
	}))
	if err != nil {
		t.Fatal(err)
	}
	want := Server{
		LogLevel:    "warn",
		MetricsAddr: "127.0.0.1:9464",
		Postgres:    Postgres{DSN: "postgres://env"},
		ClickHouse:  ClickHouse{Addr: "file:9000", Database: "db", User: "u", Password: "file-secret"},
		Gateway:     Gateway{Addr: "127.0.0.1:8443", EnrolmentAddr: "127.0.0.1:8444"},
		API:         API{Addr: "127.0.0.1:8445"},
	}
	if cfg != want {
		t.Errorf("got %+v, want %+v", cfg, want)
	}
	if err := cfg.Require(NeedsPostgres, NeedsClickHouse); err != nil {
		t.Errorf("Require: %v", err)
	}
}

func TestRequireNamesEveryMissingSetting(t *testing.T) {
	cfg, err := LoadServer("", env(nil))
	if err != nil {
		t.Fatal(err)
	}
	err = cfg.Require(NeedsPostgres, NeedsClickHouse, NeedsNATS, NeedsGateway)
	if err == nil {
		t.Fatal("want an error")
	}
	for _, want := range []string{
		"SIEM_POSTGRES_DSN", "SIEM_CLICKHOUSE_ADDR", "SIEM_CLICKHOUSE_DATABASE", "SIEM_CLICKHOUSE_USER",
		"SIEM_NATS_URL", "SIEM_GATEWAY_CERT_FILE", "SIEM_GATEWAY_KEY_FILE", "SIEM_GATEWAY_CLIENT_CA_FILE",
		"SIEM_GATEWAY_CLIENT_CA_KEY_FILE",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error doesn't mention %s: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "SIEM_GATEWAY_ADDR") {
		t.Errorf("gateway.addr has a default and must not be reported: %v", err)
	}
}

const agentFile = `{
	"server_url": "https://siem.example:8443",
	"state_dir": "/var/lib/siem-agent",
	"inputs": [{"path": "/var/log/auth.log", "source_type": "linux.auth", "timezone": "Asia/Dubai"}]
}`

func TestLoadAgent(t *testing.T) {
	cfg, err := LoadAgent(writeFile(t, agentFile))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LogLevel != "info" || cfg.HostName == "" || len(cfg.Inputs) != 1 || cfg.Inputs[0].Timezone != "Asia/Dubai" || cfg.BufferMaxMB != 500 {
		t.Errorf("unexpected config: %+v", cfg)
	}
	if _, err := LoadAgent(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("want an error for a missing file")
	}
}

func TestLoadAgentRejects(t *testing.T) {
	change := func(old, replacement string) string {
		if !strings.Contains(agentFile, old) {
			t.Fatalf("agentFile doesn't contain %q", old)
		}
		return strings.Replace(agentFile, old, replacement, 1)
	}
	for name, content := range map[string]string{
		"not JSON":              `log_level = info`,
		"unknown key":           change(`"state_dir"`, `"stat_dir": "/x", "state_dir"`),
		"trailing data":         agentFile + `{}`,
		"wrong type":            change(`"/var/lib/siem-agent"`, `3`),
		"bad level":             change(`"state_dir"`, `"log_level": "loud", "state_dir"`),
		"buffer too small":      change(`"state_dir"`, `"buffer_max_mb": 3, "state_dir"`),
		"plain http":            change(`https://`, `http://`),
		"no state directory":    change(`"/var/lib/siem-agent"`, `""`),
		"relative path":         change(`/var/log/auth.log`, `auth.log`),
		"bad source type":       change(`linux.auth`, `Linux Auth`),
		"source type with gap":  change(`linux.auth`, `linux..auth`),
		"unknown timezone":      change(`Asia/Dubai`, `Mars/Olympus`),
		"timezone not explicit": change(`Asia/Dubai`, ``),
		"no inputs":             change(`{"path": "/var/log/auth.log", "source_type": "linux.auth", "timezone": "Asia/Dubai"}`, ``),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadAgent(writeFile(t, content)); err == nil {
				t.Errorf("LoadAgent accepted %s", content)
			}
		})
	}
}

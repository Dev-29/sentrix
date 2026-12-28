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

const validFile = `{
  "log_level": "warn",
  "postgres": {"dsn": "postgres://file"},
  "clickhouse": {"addr": "file:9000", "database": "db", "user": "u", "password": "file-secret"}
}`

func TestLoadServerEnvironmentOverridesFile(t *testing.T) {
	cfg, err := LoadServer(writeFile(t, validFile), env(map[string]string{
		"SIEM_POSTGRES_DSN":    "postgres://env",
		"SIEM_CLICKHOUSE_ADDR": "", // empty counts as unset
	}))
	if err != nil {
		t.Fatal(err)
	}
	want := Server{
		LogLevel:   "warn",
		Postgres:   Postgres{DSN: "postgres://env"},
		ClickHouse: ClickHouse{Addr: "file:9000", Database: "db", User: "u", Password: "file-secret"},
	}
	if cfg != want {
		t.Errorf("got %+v, want %+v", cfg, want)
	}
}

func TestLoadServerWorksFromEnvironmentAlone(t *testing.T) {
	cfg, err := LoadServer("", env(map[string]string{
		"SIEM_POSTGRES_DSN":        "postgres://env",
		"SIEM_CLICKHOUSE_ADDR":     "env:9000",
		"SIEM_CLICKHOUSE_DATABASE": "db",
		"SIEM_CLICKHOUSE_USER":     "u",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LogLevel != "info" {
		t.Errorf("default log level = %q, want info", cfg.LogLevel)
	}
}

func TestLoadServerReportsEveryMissingValue(t *testing.T) {
	_, err := LoadServer("", env(nil))
	if err == nil {
		t.Fatal("want an error")
	}
	for _, want := range []string{"SIEM_POSTGRES_DSN", "SIEM_CLICKHOUSE_ADDR", "SIEM_CLICKHOUSE_DATABASE", "SIEM_CLICKHOUSE_USER"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error doesn't mention %s: %v", want, err)
		}
	}
}

func TestStrictParsing(t *testing.T) {
	for name, content := range map[string]string{
		"unknown key":   `{"log_lvl": "info"}`,
		"trailing data": `{"log_level": "info"} {"log_level": "debug"}`,
		"wrong type":    `{"log_level": 3}`,
		"bad level":     `{"log_level": "loud"}`,
		"not JSON":      `log_level = info`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadAgent(writeFile(t, content)); err == nil {
				t.Errorf("LoadAgent accepted %s", content)
			}
		})
	}
}

func TestLoadAgent(t *testing.T) {
	cfg, err := LoadAgent(writeFile(t, `{"log_level": "debug"}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LogLevel != "debug" {
		t.Errorf("log level = %q, want debug", cfg.LogLevel)
	}
	if _, err := LoadAgent(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("want an error for a missing file")
	}
}

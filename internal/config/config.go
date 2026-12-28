// Package config loads configuration for the server and the agent.
//
// Values come from built-in defaults, then an optional JSON file, then (server
// only) SIEM_* environment variables. Unknown file keys are errors, so a typo
// can't silently leave a setting at its default.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
)

// Server configures the siem binary. It holds secrets, so never log it.
type Server struct {
	LogLevel   string     `json:"log_level"`
	Postgres   Postgres   `json:"postgres"`
	ClickHouse ClickHouse `json:"clickhouse"`
}

// Postgres locates the PostgreSQL database.
type Postgres struct {
	DSN string `json:"dsn"`
}

// ClickHouse locates the event database (native protocol).
type ClickHouse struct {
	Addr     string `json:"addr"`
	Database string `json:"database"`
	User     string `json:"user"`
	Password string `json:"password"`
}

// Agent configures the siem-agent binary.
type Agent struct {
	LogLevel string `json:"log_level"`
}

// LoadServer builds the server configuration. An empty path skips the file.
// lookupEnv is normally os.LookupEnv. Empty variables count as unset.
func LoadServer(path string, lookupEnv func(string) (string, bool)) (Server, error) {
	cfg := Server{LogLevel: "info"}
	if path != "" {
		if err := readFile(path, &cfg); err != nil {
			return Server{}, err
		}
	}
	for _, v := range []struct {
		name string
		dst  *string
	}{
		{"SIEM_LOG_LEVEL", &cfg.LogLevel},
		{"SIEM_POSTGRES_DSN", &cfg.Postgres.DSN},
		{"SIEM_CLICKHOUSE_ADDR", &cfg.ClickHouse.Addr},
		{"SIEM_CLICKHOUSE_DATABASE", &cfg.ClickHouse.Database},
		{"SIEM_CLICKHOUSE_USER", &cfg.ClickHouse.User},
		{"SIEM_CLICKHOUSE_PASSWORD", &cfg.ClickHouse.Password},
	} {
		if s, ok := lookupEnv(v.name); ok && s != "" {
			*v.dst = s
		}
	}
	return cfg, errors.Join(
		checkLevel(cfg.LogLevel),
		required("postgres.dsn", "SIEM_POSTGRES_DSN", cfg.Postgres.DSN),
		required("clickhouse.addr", "SIEM_CLICKHOUSE_ADDR", cfg.ClickHouse.Addr),
		required("clickhouse.database", "SIEM_CLICKHOUSE_DATABASE", cfg.ClickHouse.Database),
		required("clickhouse.user", "SIEM_CLICKHOUSE_USER", cfg.ClickHouse.User),
	)
}

// LoadAgent builds the agent configuration from the file at path.
func LoadAgent(path string) (Agent, error) {
	cfg := Agent{LogLevel: "info"}
	if err := readFile(path, &cfg); err != nil {
		return Agent{}, err
	}
	return cfg, checkLevel(cfg.LogLevel)
}

func readFile(path string, dst any) error {
	f, err := os.Open(path) //nolint:gosec // the operator chooses the config path
	if err != nil {
		return fmt.Errorf("open config: %w", err)
	}
	defer f.Close() //nolint:errcheck // read-only file

	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return fmt.Errorf("parse config %s: unexpected data after the JSON object", path)
	}
	return nil
}

func checkLevel(s string) error {
	var l slog.Level
	if err := l.UnmarshalText([]byte(s)); err != nil {
		return fmt.Errorf("log_level %q is not debug, info, warn or error", s)
	}
	return nil
}

func required(key, env, value string) error {
	if value == "" {
		return fmt.Errorf("%s is required (or set %s)", key, env)
	}
	return nil
}

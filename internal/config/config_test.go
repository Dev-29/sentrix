package config

import (
	"os"
	"path/filepath"
	"reflect"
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
		Syslog:      Syslog{TLSAddr: "127.0.0.1:6514"},
		API:         API{Addr: "127.0.0.1:8445"},
	}
	if !reflect.DeepEqual(cfg, want) {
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

func TestLoadSyslog(t *testing.T) {
	cfg, err := LoadServer(writeFile(t, `{"syslog": {
		"udp_addr": "0.0.0.0:514",
		"sources": [
			{"network": "192.0.2.0/24", "source_type": "syslog", "timezone": "UTC"},
			{"network": "192.0.2.7", "source_type": "linux.auth", "timezone": "Asia/Dubai", "host_name": "fw01"},
			{"network": "2001:db8::/32", "source_type": "json", "timezone": "Europe/Berlin"}
		]
	}}`), env(map[string]string{"SIEM_SYSLOG_TCP_ADDR": "127.0.0.1:1514", "SIEM_SYSLOG_CERT_FILE": "/c.pem", "SIEM_SYSLOG_KEY_FILE": "/k.pem"}))
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.Syslog
	if s.UDPAddr != "0.0.0.0:514" || s.TCPAddr != "127.0.0.1:1514" || s.TLSAddr != "127.0.0.1:6514" || s.CertFile != "/c.pem" || s.KeyFile != "/k.pem" {
		t.Errorf("unexpected config: %+v", s)
	}
	want := []string{"192.0.2.0/24", "192.0.2.7/32", "2001:db8::/32"}
	for i, source := range s.Sources {
		if p, err := source.Prefix(); err != nil || p.String() != want[i] {
			t.Errorf("network %d is %s, %v; want %s", i, p, err, want[i])
		}
	}
	if len(s.Sources) != len(want) || s.Sources[1].HostName != "fw01" {
		t.Errorf("sources: %+v", s.Sources)
	}
}

func TestLoadSyslogRejects(t *testing.T) {
	const one = `{"network": "192.0.2.0/24", "source_type": "syslog", "timezone": "UTC"}`
	with := func(old, replacement string) string { return strings.Replace(one, old, replacement, 1) }
	for name, tc := range map[string]struct{ settings, want string }{
		"no listener":            {`"sources": [` + one + `]`, "no listener"},
		"TLS without its port":   {`"tls_addr": "", "cert_file": "c", "key_file": "k", "sources": [` + one + `]`, "no listener"},
		"certificate alone":      {`"cert_file": "c"`, "belong together"},
		"no network":             {`"udp_addr": ":514", "sources": [` + with("192.0.2.0/24", "") + `]`, "sources[0].network"},
		"name as a network":      {`"udp_addr": ":514", "sources": [` + with("192.0.2.0/24", "fw01") + `]`, "sources[0].network"},
		"address with a length":  {`"udp_addr": ":514", "sources": [` + with("192.0.2.0/24", "192.0.2.7/24") + `]`, "is 192.0.2.0/24"},
		"IPv4 written as IPv6":   {`"udp_addr": ":514", "sources": [` + with("192.0.2.0/24", "::ffff:192.0.2.7") + `]`, "IPv4"},
		"same network twice":     {`"udp_addr": ":514", "sources": [` + one + `,` + one + `]`, "sources[1].network is listed twice"},
		"bad source type":        {`"udp_addr": ":514", "sources": [` + with(`"syslog"`, `"Sys Log"`) + `]`, "source_type"},
		"no timezone":            {`"udp_addr": ":514", "sources": [` + with("UTC", "") + `]`, "timezone"},
		"the server's timezone":  {`"udp_addr": ":514", "sources": [` + with("UTC", "Local") + `]`, "timezone"},
		"one name for a network": {`"udp_addr": ":514", "sources": [` + with(`"UTC"`, `"UTC", "host_name": "fw"`) + `]`, "host_name"},
		"a very long name": {`"udp_addr": ":514", "sources": [` + strings.Replace(with(`"UTC"`, `"UTC", "host_name": "`+strings.Repeat("a", 256)+`"`),
			"192.0.2.0/24", "192.0.2.7", 1) + `]`, "host_name"},
		"unknown key": {`"port": 514`, "port"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := LoadServer(writeFile(t, `{"syslog": {`+tc.settings+`}}`), env(nil))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want an error with %q", err, tc.want)
			}
		})
	}
}

func TestLoadArchive(t *testing.T) {
	keys := map[string]string{"SIEM_ARCHIVE_ACCESS_KEY": "a", "SIEM_ARCHIVE_SECRET_KEY": "s"}
	for url, want := range map[string]string{
		"":                                "",
		"https://s3.example/logs/siem":    "",
		"http://10.0.0.5:9000/logs":       "",
		"s3://logs/siem":                  "archive.url must look like",
		"https://user:pw@s3.example/logs": "archive.url must look like",
		"https://s3.example/logs/*":       "archive.url must look like",
		"https://s3.example/{a,b}":        "archive.url must look like",
		"https://s3.example/logs?x=1":     "archive.url must look like",
	} {
		keys["SIEM_ARCHIVE_URL"] = url
		if _, err := LoadServer("", env(keys)); (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", url, err, want)
		}
	}
	if _, err := LoadServer("", env(map[string]string{"SIEM_ARCHIVE_URL": "https://s3.example/logs", "SIEM_ARCHIVE_ACCESS_KEY": "a"})); err == nil {
		t.Error("a missing key wasn't noticed")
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
	cfg, err = LoadAgent(writeFile(t, strings.Replace(agentFile, `"inputs": [`, `"inputs": [{"type": "journald"}, `, 1)))
	if err != nil || len(cfg.Inputs) != 2 || cfg.Inputs[0].Type != InputJournald {
		t.Errorf("with journald: %+v, %v", cfg.Inputs, err)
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
		"unknown type":          change(`"path"`, `"type": "journal", "path"`),
		"journald and path":     change(`"path"`, `"type": "journald", "path"`),
		"journald twice":        change(`{"path"`, `{"type": "journald"}, {"type": "journald"}, {"path"`),
		"file and channel":      change(`"path"`, `"channel": "Security", "path"`),
		"no inputs":             change(`{"path": "/var/log/auth.log", "source_type": "linux.auth", "timezone": "Asia/Dubai"}`, ``),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadAgent(writeFile(t, content)); err == nil {
				t.Errorf("LoadAgent accepted %s", content)
			}
		})
	}
}

func TestEventlogInput(t *testing.T) {
	for _, channel := range []string{"Security", "Windows PowerShell", "Microsoft-Windows-Sysmon/Operational"} {
		in := Input{Type: InputEventlog, Channel: channel}
		if err := in.check("windows"); err != nil {
			t.Errorf("%s: %v", channel, err)
		}
		if err := in.check("linux"); err == nil {
			t.Errorf("%s is accepted on Linux", channel)
		}
	}
	for name, in := range map[string]Input{
		"no channel":     {},
		"path":           {Channel: "Security", Path: `C:\log.txt`},
		"source type":    {Channel: "Security", SourceType: "linux.auth"},
		"timezone":       {Channel: "Security", Timezone: "UTC"},
		"too long":       {Channel: strings.Repeat("x", 256)},
		"NUL":            {Channel: "Security\x00"},
		"query":          {Channel: "Security' or '1"},
		"foreign events": {Channel: "forwardedevents"},
	} {
		in.Type = InputEventlog
		if err := in.check("windows"); err == nil {
			t.Errorf("%s: accepted %+v", name, in)
		}
	}
	twice := Agent{LogLevel: "info", ServerURL: "https://siem.example", StateDir: "x", BufferMaxMB: 500,
		Inputs: []Input{{Type: InputEventlog, Channel: "Security"}, {Type: InputEventlog, Channel: "System"}, {Type: InputEventlog, Channel: "security"}}}
	if err := twice.check(); err == nil || strings.Count(err.Error(), "listed twice") != 1 || !strings.Contains(err.Error(), "inputs[2] is listed twice") {
		t.Errorf("the same channel twice: %v", err)
	}
}

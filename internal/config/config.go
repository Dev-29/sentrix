// Package config loads configuration for the server and the agent.
//
// Values come from built-in defaults, then an optional JSON file, then (server
// only) SIEM_* environment variables. Unknown file keys are errors, so a typo
// can't silently leave a setting at its default.
package config

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// Server configures the siem binary. It holds secrets, so never log it.
type Server struct {
	LogLevel    string     `json:"log_level"`
	MetricsAddr string     `json:"metrics_addr"`
	Postgres    Postgres   `json:"postgres"`
	ClickHouse  ClickHouse `json:"clickhouse"`
	NATS        NATS       `json:"nats"`
	Gateway     Gateway    `json:"gateway"`
	Syslog      Syslog     `json:"syslog"`
	API         API        `json:"api"`
	Enrichment  Enrichment `json:"enrichment"`
	Notify      Notify     `json:"notify"`
	Archive     Archive    `json:"archive"`
}

// Postgres locates the PostgreSQL database.
type Postgres struct {
	DSN string `json:"dsn"`
}

// ClickHouse locates the event database (native protocol). The API uses its own
// user, which siem migrate creates and which can only read.
type ClickHouse struct {
	Addr        string `json:"addr"`
	Database    string `json:"database"`
	User        string `json:"user"`
	Password    string `json:"password"`
	APIUser     string `json:"api_user"`
	APIPassword string `json:"api_password"`
}

// NATS locates the event queue.
type NATS struct {
	URL      string `json:"url"`
	User     string `json:"user"`
	Password string `json:"password"`
}

// Gateway configures the listeners that agents connect to: Addr for enrolled
// agents and EnrolmentAddr for new ones. The client CA signs agent certificates.
type Gateway struct {
	Addr            string `json:"addr"`
	EnrolmentAddr   string `json:"enrolment_addr"`
	CertFile        string `json:"cert_file"`
	KeyFile         string `json:"key_file"`
	ClientCAFile    string `json:"client_ca_file"`
	ClientCAKeyFile string `json:"client_ca_key_file"`
}

// Syslog configures the listeners for devices that can't run the agent. One without
// an address is off, and so is the one for TLS without a certificate. The sources
// can only be set in the file.
type Syslog struct {
	UDPAddr  string         `json:"udp_addr"`
	TCPAddr  string         `json:"tcp_addr"`
	TLSAddr  string         `json:"tls_addr"`
	CertFile string         `json:"cert_file"`
	KeyFile  string         `json:"key_file"`
	Sources  []SyslogSource `json:"sources"`
}

// SyslogSource says what the devices in a network send. If networks overlap, the
// smallest one counts.
type SyslogSource struct {
	Network    string `json:"network"` // or a single address
	SourceType string `json:"source_type"`
	Timezone   string `json:"timezone"`
	// HostName is the name of the only device in the network. Without it, the
	// address is the name.
	HostName string `json:"host_name"`
}

// Prefix returns the network.
func (s SyslogSource) Prefix() (netip.Prefix, error) {
	if ip, err := netip.ParseAddr(s.Network); err == nil {
		return ip.Prefix(ip.BitLen())
	}
	p, err := netip.ParsePrefix(s.Network)
	if err == nil && p != p.Masked() {
		err = fmt.Errorf("the network of %s is %s", p, p.Masked())
	}
	return p, err
}

func (c *Syslog) check() error {
	var errs []error
	fail := func(i int, format string, args ...any) {
		errs = append(errs, fmt.Errorf("syslog.sources[%d]."+format, append([]any{i}, args...)...))
	}
	seen := map[netip.Prefix]bool{}
	for i, s := range c.Sources {
		p, err := s.Prefix()
		switch {
		case err != nil:
			fail(i, "network must be an address or a network such as 10.1.2.0/24: %w", err)
		case p.Addr().Is4In6():
			fail(i, "network must be written as an IPv4 network")
		case seen[p]:
			fail(i, "network is listed twice")
		}
		seen[p] = true
		if !validSourceType(s.SourceType) {
			fail(i, "source_type must look like linux.auth")
		}
		if !validTimezone(s.Timezone) {
			fail(i, "timezone must be an IANA name such as Asia/Dubai or UTC")
		}
		if len(s.HostName) > 255 || s.HostName != "" && err == nil && !p.IsSingleIP() {
			fail(i, "host_name is for a single address and has up to 255 bytes")
		}
	}
	if len(c.Sources) > 0 && c.UDPAddr == "" && c.TCPAddr == "" && (c.TLSAddr == "" || c.CertFile == "") {
		errs = append(errs, errors.New("syslog has sources but no listener: set udp_addr, tcp_addr or, for TLS, cert_file and key_file"))
	}
	if (c.CertFile == "") != (c.KeyFile == "") {
		errs = append(errs, errors.New("syslog.cert_file and syslog.key_file belong together"))
	}
	return errors.Join(errs...)
}

// API configures the listener that browsers connect to.
type API struct {
	Addr     string `json:"addr"`
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
}

// Enrichment names the MaxMind DB files that the operator supplies. Without a
// file, events don't get that information.
type Enrichment struct {
	GeoIPCountryFile string `json:"geoip_country_file"`
	GeoIPASNFile     string `json:"geoip_asn_file"`
}

// Notify says where new alerts are announced. Both URLs are secrets: whoever knows
// one can post there.
type Notify struct {
	SlackURL      string `json:"slack_url"`
	WebhookURL    string `json:"webhook_url"`
	WebhookSecret string `json:"webhook_secret"`
	// AllowedNetworks lists networks that aren't public but may still be a target,
	// separated by commas.
	AllowedNetworks string `json:"allowed_networks"`
}

// Archive names the S3-compatible storage that gets a copy of all events. Without
// one, they are deleted after 30 days.
type Archive struct {
	URL       string `json:"url"` // with the name of the bucket, such as https://s3.example/logs/siem
	AccessKey string `json:"access_key"`
	SecretKey string `json:"secret_key"`
}

func (c *Archive) check() error {
	if c.URL == "" {
		return nil
	}
	// ClickHouse would take *, ? and braces for a pattern.
	u, err := url.Parse(c.URL)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || u.User != nil || strings.ContainsAny(c.URL, "*?#{}") {
		return errors.New("archive.url must look like https://s3.example/bucket/folder")
	}
	if c.AccessKey == "" || c.SecretKey == "" {
		return errors.New("archive.url also needs archive.access_key and archive.secret_key")
	}
	return nil
}

// Settings each part of the server needs, for Require.
var (
	NeedsPostgres   = []string{"postgres.dsn"}
	NeedsClickHouse = []string{"clickhouse.addr", "clickhouse.database", "clickhouse.user"}
	NeedsNATS       = []string{"nats.url"}
	NeedsArchive    = []string{"archive.url"}
	NeedsCA         = []string{"gateway.client_ca_file"}
	NeedsGateway    = []string{"gateway.addr", "gateway.enrolment_addr", "gateway.cert_file", "gateway.key_file",
		"gateway.client_ca_file", "gateway.client_ca_key_file"}
	NeedsAPI = []string{"api.addr", "api.cert_file", "api.key_file", "clickhouse.addr", "clickhouse.database",
		"clickhouse.api_user", "clickhouse.api_password", "gateway.client_ca_file"}
)

type setting struct {
	key, env string
	value    *string
}

func (c *Server) settings() []setting {
	return []setting{
		{"log_level", "SIEM_LOG_LEVEL", &c.LogLevel},
		{"metrics_addr", "SIEM_METRICS_ADDR", &c.MetricsAddr},
		{"postgres.dsn", "SIEM_POSTGRES_DSN", &c.Postgres.DSN},
		{"clickhouse.addr", "SIEM_CLICKHOUSE_ADDR", &c.ClickHouse.Addr},
		{"clickhouse.database", "SIEM_CLICKHOUSE_DATABASE", &c.ClickHouse.Database},
		{"clickhouse.user", "SIEM_CLICKHOUSE_USER", &c.ClickHouse.User},
		{"clickhouse.password", "SIEM_CLICKHOUSE_PASSWORD", &c.ClickHouse.Password},
		{"clickhouse.api_user", "SIEM_CLICKHOUSE_API_USER", &c.ClickHouse.APIUser},
		{"clickhouse.api_password", "SIEM_CLICKHOUSE_API_PASSWORD", &c.ClickHouse.APIPassword},
		{"nats.url", "SIEM_NATS_URL", &c.NATS.URL},
		{"nats.user", "SIEM_NATS_USER", &c.NATS.User},
		{"nats.password", "SIEM_NATS_PASSWORD", &c.NATS.Password},
		{"gateway.addr", "SIEM_GATEWAY_ADDR", &c.Gateway.Addr},
		{"gateway.enrolment_addr", "SIEM_GATEWAY_ENROLMENT_ADDR", &c.Gateway.EnrolmentAddr},
		{"gateway.cert_file", "SIEM_GATEWAY_CERT_FILE", &c.Gateway.CertFile},
		{"gateway.key_file", "SIEM_GATEWAY_KEY_FILE", &c.Gateway.KeyFile},
		{"gateway.client_ca_file", "SIEM_GATEWAY_CLIENT_CA_FILE", &c.Gateway.ClientCAFile},
		{"gateway.client_ca_key_file", "SIEM_GATEWAY_CLIENT_CA_KEY_FILE", &c.Gateway.ClientCAKeyFile},
		{"syslog.udp_addr", "SIEM_SYSLOG_UDP_ADDR", &c.Syslog.UDPAddr},
		{"syslog.tcp_addr", "SIEM_SYSLOG_TCP_ADDR", &c.Syslog.TCPAddr},
		{"syslog.tls_addr", "SIEM_SYSLOG_TLS_ADDR", &c.Syslog.TLSAddr},
		{"syslog.cert_file", "SIEM_SYSLOG_CERT_FILE", &c.Syslog.CertFile},
		{"syslog.key_file", "SIEM_SYSLOG_KEY_FILE", &c.Syslog.KeyFile},
		{"api.addr", "SIEM_API_ADDR", &c.API.Addr},
		{"api.cert_file", "SIEM_API_CERT_FILE", &c.API.CertFile},
		{"api.key_file", "SIEM_API_KEY_FILE", &c.API.KeyFile},
		{"enrichment.geoip_country_file", "SIEM_ENRICHMENT_GEOIP_COUNTRY_FILE", &c.Enrichment.GeoIPCountryFile},
		{"enrichment.geoip_asn_file", "SIEM_ENRICHMENT_GEOIP_ASN_FILE", &c.Enrichment.GeoIPASNFile},
		{"notify.slack_url", "SIEM_NOTIFY_SLACK_URL", &c.Notify.SlackURL},
		{"notify.webhook_url", "SIEM_NOTIFY_WEBHOOK_URL", &c.Notify.WebhookURL},
		{"notify.webhook_secret", "SIEM_NOTIFY_WEBHOOK_SECRET", &c.Notify.WebhookSecret},
		{"notify.allowed_networks", "SIEM_NOTIFY_ALLOWED_NETWORKS", &c.Notify.AllowedNetworks},
		{"archive.url", "SIEM_ARCHIVE_URL", &c.Archive.URL},
		{"archive.access_key", "SIEM_ARCHIVE_ACCESS_KEY", &c.Archive.AccessKey},
		{"archive.secret_key", "SIEM_ARCHIVE_SECRET_KEY", &c.Archive.SecretKey},
	}
}

// LoadServer builds the server configuration. An empty path skips the file.
// lookupEnv is normally os.LookupEnv. Empty variables count as unset. Call
// Require next, because each command needs different settings.
func LoadServer(path string, lookupEnv func(string) (string, bool)) (Server, error) {
	cfg := Server{
		LogLevel:    "info",
		MetricsAddr: "127.0.0.1:9464",
		Gateway:     Gateway{Addr: "127.0.0.1:8443", EnrolmentAddr: "127.0.0.1:8444"},
		Syslog:      Syslog{TLSAddr: "127.0.0.1:6514"},
		API:         API{Addr: "127.0.0.1:8445"},
	}
	if path != "" {
		if err := readFile(path, &cfg); err != nil {
			return Server{}, err
		}
	}
	for _, s := range cfg.settings() {
		if v, ok := lookupEnv(s.env); ok && v != "" {
			*s.value = v
		}
	}
	return cfg, errors.Join(checkLevel(cfg.LogLevel), cfg.Syslog.check(), cfg.Archive.check())
}

// Require returns an error naming every listed setting that is empty.
func (c *Server) Require(groups ...[]string) error {
	byKey := map[string]setting{}
	for _, s := range c.settings() {
		byKey[s.key] = s
	}
	var errs []error
	for _, group := range groups {
		for _, key := range group {
			if s := byKey[key]; *s.value == "" {
				errs = append(errs, fmt.Errorf("%s is required (or set %s)", s.key, s.env))
			}
		}
	}
	return errors.Join(errs...)
}

// Agent configures the siem-agent binary.
type Agent struct {
	LogLevel    string  `json:"log_level"`
	MetricsAddr string  `json:"metrics_addr"`
	ServerURL   string  `json:"server_url"`
	StateDir    string  `json:"state_dir"`
	BufferMaxMB int     `json:"buffer_max_mb"`
	HostName    string  `json:"host_name"`
	Inputs      []Input `json:"inputs"`
}

// minBufferMB leaves room for the largest possible batch.
const minBufferMB = 4

// Values of Input.Type.
const (
	InputFile     = "file"
	InputJournald = "journald"
	InputEventlog = "eventlog"
)

// Input is one source of logs: a file to follow, the journal of systemd, which needs
// no other setting than its type, or a channel of the Windows Event Log, which needs
// only its name.
type Input struct {
	Type       string `json:"type"` // InputFile if it is empty
	Channel    string `json:"channel"`
	Path       string `json:"path"`
	SourceType string `json:"source_type"`
	// Timezone is the IANA zone the file's timestamps are written in. Classic
	// syslog timestamps don't carry one, so it can't be guessed.
	Timezone string `json:"timezone"`
}

var sourceType = regexp.MustCompile(`^[a-z0-9_]+(\.[a-z0-9_]+)*$`)

// channelName fits names such as Microsoft-Windows-Sysmon/Operational.
var channelName = regexp.MustCompile(`^[\pL\pN _./()-]{1,255}$`)

func validSourceType(s string) bool { return len(s) <= 64 && sourceType.MatchString(s) }

func validTimezone(s string) bool {
	_, err := time.LoadLocation(s)
	return err == nil && s != "" && s != "Local"
}

// LoadAgent builds the agent configuration from the file at path. The host name
// defaults to the machine's own.
func LoadAgent(path string) (Agent, error) {
	cfg := Agent{LogLevel: "info", MetricsAddr: "127.0.0.1:9465", BufferMaxMB: 500}
	if err := readFile(path, &cfg); err != nil {
		return Agent{}, err
	}
	if cfg.HostName == "" {
		name, err := os.Hostname()
		if err != nil {
			return Agent{}, fmt.Errorf("find host name (or set host_name): %w", err)
		}
		cfg.HostName = name
	}
	return cfg, cfg.check()
}

func (c *Agent) check() error {
	errs := []error{checkLevel(c.LogLevel)}
	if u, err := url.Parse(c.ServerURL); err != nil || u.Scheme != "https" || u.Host == "" {
		errs = append(errs, errors.New("server_url must look like https://host:port"))
	}
	if c.StateDir == "" {
		errs = append(errs, errors.New("state_dir is required"))
	}
	if c.BufferMaxMB < minBufferMB || c.BufferMaxMB > 1<<20 {
		errs = append(errs, fmt.Errorf("buffer_max_mb must be at least %d", minBufferMB))
	}
	if len(c.HostName) > 255 {
		errs = append(errs, errors.New("host_name is longer than 255 bytes"))
	}
	if len(c.Inputs) == 0 {
		errs = append(errs, errors.New("inputs needs at least one entry"))
	}
	seen := map[[2]string]bool{}
	for i, in := range c.Inputs {
		if err := in.check(runtime.GOOS); err != nil {
			errs = append(errs, fmt.Errorf("inputs[%d]%w", i, err))
		}
		key := [2]string{in.Path, strings.ToLower(in.Channel)} // the journal has neither
		if seen[key] {
			errs = append(errs, fmt.Errorf("inputs[%d] is listed twice", i))
		}
		seen[key] = true
	}
	return errors.Join(errs...)
}

func (in Input) check(system string) error {
	switch in.Type {
	case "", InputFile:
		if !filepath.IsAbs(in.Path) || len(in.Path) > 4096 {
			return errors.New(".path must be an absolute path")
		}
		if in.Channel != "" {
			return errors.New(".channel is only for the type eventlog")
		}
		if !validSourceType(in.SourceType) {
			return errors.New(".source_type must look like linux.auth")
		}
		if !validTimezone(in.Timezone) {
			return errors.New(".timezone must be an IANA name such as Asia/Dubai or UTC")
		}
	case InputJournald:
		if in != (Input{Type: InputJournald}) {
			return errors.New(": journald takes no path, channel, source_type or timezone")
		}
		if system != "linux" {
			return errors.New(".type journald needs Linux")
		}
	case InputEventlog:
		if in != (Input{Type: InputEventlog, Channel: in.Channel}) {
			return errors.New(": eventlog takes a channel, but no path, source_type or timezone")
		}
		if !channelName.MatchString(in.Channel) {
			return errors.New(".channel must be a name such as Security")
		}
		if strings.EqualFold(in.Channel, "ForwardedEvents") {
			// Its events keep the numbers that they had on the computers they are from.
			return errors.New(".channel can't be ForwardedEvents: install the agent on the computers that forward them")
		}
		if system != "windows" {
			return errors.New(".type eventlog needs Windows")
		}
	default:
		return errors.New(".type must be file, journald or eventlog")
	}
	return nil
}

func readFile(path string, dst any) error {
	f, err := os.Open(path) //nolint:gosec // the operator chooses the config path
	if err != nil {
		return fmt.Errorf("open config: %w", err)
	}
	defer f.Close() //nolint:errcheck // read-only file
	if err := json.UnmarshalRead(f, dst, json.RejectUnknownMembers(true)); err != nil {
		return fmt.Errorf("parse config %s: %w", path, err)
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

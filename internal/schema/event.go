package schema

import (
	"net/netip"
	"time"
)

// Values of Event.ParseStatus.
const (
	ParseOK      = "ok"
	ParsePartial = "partial" // only part of the line was understood
	ParseFailed  = "failed"
)

// ThreatPrefix starts the names of the attributes that describe a threat match.
// Only the SIEM sets them.
const ThreatPrefix = "threat."

// SenderAttribute holds the address that sent an event by syslog. Only the SIEM
// sets it.
const SenderAttribute = "log.source.address"

// Event is one row of the events table.
type Event struct {
	EventID          string    `ch:"event_id"`
	Timestamp        time.Time `ch:"timestamp"`
	CollectedAt      time.Time `ch:"collected_at"`
	ReceivedAt       time.Time `ch:"received_at"`
	IngestedAt       time.Time `ch:"ingested_at"`
	TimestampSuspect bool      `ch:"timestamp_suspect"`

	AgentID     string `ch:"agent_id"`
	HostName    string `ch:"host_name"`
	SourceType  string `ch:"source_type"`
	ParseStatus string `ch:"parse_status"`

	EventCategory string `ch:"event_category"`
	EventAction   string `ch:"event_action"`
	EventOutcome  string `ch:"event_outcome"`
	EventCount    uint32 `ch:"event_count"`

	UserName        string      `ch:"user_name"`
	SourceIP        *netip.Addr `ch:"source_ip"`
	SourcePort      *uint16     `ch:"source_port"`
	DestinationIP   *netip.Addr `ch:"destination_ip"`
	DestinationPort *uint16     `ch:"destination_port"`

	ProcessName        string  `ch:"process_name"`
	ProcessPID         *uint32 `ch:"process_pid"`
	ProcessExecutable  string  `ch:"process_executable"`
	ProcessCommandLine string  `ch:"process_command_line"`
	ProcessParentName  string  `ch:"process_parent_name"`

	SourceGeoCountry string  `ch:"source_geo_country"`
	SourceASN        *uint32 `ch:"source_asn"`
	AssetCriticality string  `ch:"asset_criticality"`
	ThreatMatch      bool    `ch:"threat_match"`

	Attributes map[string]string `ch:"attributes"`
	Truncated  bool              `ch:"truncated"`
	Raw        string            `ch:"raw"`
}

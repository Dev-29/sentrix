-- +goose NO TRANSACTION
-- +goose Up
CREATE TABLE events
(
    event_id             String,
    timestamp            DateTime64(3, 'UTC'),
    collected_at         DateTime64(3, 'UTC'),
    received_at          DateTime64(3, 'UTC'),
    ingested_at          DateTime64(3, 'UTC'),
    timestamp_suspect    Bool DEFAULT false,

    agent_id             LowCardinality(String),
    host_name            LowCardinality(String),
    source_type          LowCardinality(String),
    parse_status         LowCardinality(String),

    event_category       LowCardinality(String),
    event_action         LowCardinality(String),
    event_outcome        LowCardinality(String),
    event_count          UInt32 DEFAULT 1,

    user_name            String,
    source_ip            Nullable(IPv6),
    source_port          Nullable(UInt16),
    destination_ip       Nullable(IPv6),
    destination_port     Nullable(UInt16),

    process_name         String,
    process_pid          Nullable(UInt32),
    process_executable   String,
    process_command_line String,
    process_parent_name  String,

    source_geo_country   LowCardinality(String),
    source_asn           Nullable(UInt32),
    asset_criticality    LowCardinality(String),
    threat_match         Bool DEFAULT false,

    attributes           Map(String, String),
    truncated            Bool DEFAULT false,
    raw                  String CODEC(ZSTD(3)),

    INDEX idx_ingested ingested_at TYPE minmax GRANULARITY 1,
    INDEX idx_source_ip source_ip TYPE bloom_filter GRANULARITY 4,
    INDEX idx_user user_name TYPE bloom_filter GRANULARITY 4,
    INDEX idx_raw raw TYPE tokenbf_v1(32768, 3, 0) GRANULARITY 4
)
ENGINE = ReplacingMergeTree(ingested_at)
PARTITION BY toDate(timestamp)
ORDER BY (source_type, host_name, timestamp, event_id)
TTL toDateTime(timestamp) + INTERVAL 30 DAY DELETE;

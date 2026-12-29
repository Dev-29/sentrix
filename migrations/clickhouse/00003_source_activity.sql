-- Counts the events of each source in steps of five minutes, so that the health
-- checks don't have to search all events. An event that is delivered twice counts
-- twice here.
-- +goose NO TRANSACTION
-- +goose Up
CREATE TABLE source_activity
(
    bucket      DateTime('UTC'),
    agent_id    LowCardinality(String),
    host_name   LowCardinality(String),
    source_type LowCardinality(String),
    events      SimpleAggregateFunction(sum, UInt64),
    failed      SimpleAggregateFunction(sum, UInt64),
    last_at     SimpleAggregateFunction(max, DateTime64(3, 'UTC'))
)
ENGINE = AggregatingMergeTree
ORDER BY (agent_id, host_name, source_type, bucket)
TTL bucket + INTERVAL 8 DAY DELETE;
CREATE MATERIALIZED VIEW source_activity_from_events TO source_activity AS
SELECT toStartOfFiveMinutes(ingested_at) AS bucket, agent_id, host_name, source_type,
    count() AS events, countIf(parse_status = 'failed') AS failed, max(ingested_at) AS last_at
FROM events GROUP BY bucket, agent_id, host_name, source_type;

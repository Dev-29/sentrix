-- +goose Up
CREATE TABLE rules (
    rule_id    uuid        PRIMARY KEY,
    format     text        NOT NULL CHECK (format IN ('native', 'sigma')),
    title      text        NOT NULL,
    level      text        NOT NULL CHECK (level IN ('informational', 'low', 'medium', 'high', 'critical')),
    source     text        NOT NULL, -- the YAML file; the detector reads only this
    enabled    boolean     NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE rule_state (
    rule_id     uuid        PRIMARY KEY REFERENCES rules,
    checkpoint  timestamptz NOT NULL, -- all events that were stored until then have been searched
    last_run_at timestamptz,
    last_error  text        NOT NULL DEFAULT ''
);
CREATE TABLE alerts (
    alert_id           bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    rule_id            uuid        NOT NULL REFERENCES rules,
    title              text        NOT NULL, -- of the rule when the alert was created, like level
    level              text        NOT NULL,
    group_fields       jsonb       NOT NULL, -- for display: long values are cut
    group_hash         bytea       NOT NULL, -- of the full values
    first_event_at     timestamptz NOT NULL,
    last_event_at      timestamptz NOT NULL,
    evidence_truncated boolean     NOT NULL DEFAULT false,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX alerts_by_group ON alerts (rule_id, group_hash, last_event_at);
CREATE TABLE alert_evidence (
    alert_id   bigint      NOT NULL REFERENCES alerts,
    event_id   text        NOT NULL,
    event_time timestamptz NOT NULL, -- finds the event in ClickHouse quickly
    step       text        NOT NULL DEFAULT '', -- of a sequence rule
    PRIMARY KEY (alert_id, event_id)
);
CREATE INDEX alert_evidence_by_event ON alert_evidence (event_id);

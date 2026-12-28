-- +goose Up
CREATE TABLE agents (
    agent_id     text        PRIMARY KEY,
    host_name    text        NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz
);

-- +goose Up
ALTER TABLE agents
    ADD COLUMN version          text        NOT NULL DEFAULT '',
    ADD COLUMN buffer_bytes     bigint      NOT NULL DEFAULT 0,
    ADD COLUMN buffer_max_bytes bigint      NOT NULL DEFAULT 0,
    ADD COLUMN last_event_at    timestamptz;

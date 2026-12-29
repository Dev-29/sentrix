-- Both tables are filled from CSV files. An import replaces what was there.
-- +goose Up
CREATE TABLE assets (
    host_name   text        PRIMARY KEY CHECK (host_name = lower(host_name)),
    criticality text        NOT NULL CHECK (criticality IN ('low', 'medium', 'high', 'critical')),
    description text        NOT NULL DEFAULT '',
    imported_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE threat_indicators (
    feed        text        NOT NULL,
    network     cidr        NOT NULL, -- a single address is a network of one
    description text        NOT NULL DEFAULT '',
    imported_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (feed, network)
);

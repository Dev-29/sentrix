-- +goose Up
-- The copies of the events in S3-compatible storage, one for each day.
CREATE TABLE archived_days (
    day          date        PRIMARY KEY,
    events       bigint      NOT NULL DEFAULT 0, -- in the copy
    archived_at  timestamptz,                    -- when that copy was begun; NULL if there is none
    failed_since timestamptz,                    -- NULL if the last attempt worked
    last_error   text        NOT NULL DEFAULT ''
);
INSERT INTO rules (rule_id, format, title, level, source) VALUES
    ('5e000000-0000-4000-8000-000000000005', 'health', 'Events cannot be archived', 'high', ''),
    ('5e000000-0000-4000-8000-000000000006', 'health', 'Certificate of the server expires soon', 'high', '');
INSERT INTO rule_state (rule_id, checkpoint) VALUES
    ('5e000000-0000-4000-8000-000000000005', now()),
    ('5e000000-0000-4000-8000-000000000006', now());

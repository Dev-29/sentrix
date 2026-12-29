-- +goose Up
CREATE TABLE suppressions (
    suppression_id bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    rule_id        uuid        NOT NULL REFERENCES rules,
    condition      text        NOT NULL, -- YAML, like where in a rule
    owner          text        NOT NULL CHECK (owner <> ''),
    reason         text        NOT NULL CHECK (reason <> ''),
    created_at     timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz NOT NULL
);
ALTER TABLE alerts
    ADD COLUMN status            text     NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'investigating', 'closed', 'suppressed')),
    ADD COLUMN close_reason      text     CHECK (close_reason IN ('true_positive', 'false_positive', 'benign')),
    ADD COLUMN suppression_id    bigint   REFERENCES suppressions,
    ADD COLUMN asset_criticality text     NOT NULL DEFAULT '', -- the highest of all events
    ADD COLUMN threat_match      boolean  NOT NULL DEFAULT false,
    ADD COLUMN risk_score        smallint NOT NULL DEFAULT 0,
    ADD COLUMN detail            text     NOT NULL DEFAULT '', -- what a health check saw
    ADD CHECK ((status = 'closed') = (close_reason IS NOT NULL)),
    ADD CHECK ((status = 'suppressed') = (suppression_id IS NOT NULL));
UPDATE alerts SET risk_score = CASE level WHEN 'critical' THEN 80 WHEN 'high' THEN 65 WHEN 'medium' THEN 45 WHEN 'low' THEN 25 ELSE 10 END;

-- What happened to an alert, in words. Every change of the status adds a note.
CREATE TABLE alert_notes (
    note_id    bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    alert_id   bigint      NOT NULL REFERENCES alerts,
    author     text        NOT NULL,
    text       text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX alert_notes_by_alert ON alert_notes (alert_id);

-- Written in the transaction that creates the alert, so neither exists alone.
CREATE TABLE notification_outbox (
    notification_id bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    alert_id        bigint      NOT NULL REFERENCES alerts,
    channel         text        NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    attempts        integer     NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_error      text        NOT NULL DEFAULT '',
    sent_at         timestamptz,
    UNIQUE (alert_id, channel)
);
CREATE INDEX notification_outbox_unsent ON notification_outbox (channel, notification_id) WHERE sent_at IS NULL;

-- The SIEM's checks of itself. They are rules without a source, so that their
-- alerts work like all others and each check can be turned off.
ALTER TABLE rules DROP CONSTRAINT rules_format_check, ADD CONSTRAINT rules_format_check CHECK (format IN ('native', 'sigma', 'health'));
INSERT INTO rules (rule_id, format, title, level, source) VALUES
    ('5e000000-0000-4000-8000-000000000001', 'health', 'Agent stopped reporting', 'high', ''),
    ('5e000000-0000-4000-8000-000000000002', 'health', 'Log source went silent', 'medium', ''),
    ('5e000000-0000-4000-8000-000000000003', 'health', 'Many lines of a source cannot be parsed', 'medium', ''),
    ('5e000000-0000-4000-8000-000000000004', 'health', 'Events are not stored as fast as they arrive', 'high', '');
INSERT INTO rule_state (rule_id, checkpoint) SELECT rule_id, now() FROM rules WHERE format = 'health';

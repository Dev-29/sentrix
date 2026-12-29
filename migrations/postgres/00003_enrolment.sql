-- +goose Up
CREATE TABLE enrolment_tokens (
    -- SHA-256. Tokens are long and random, so a salt or a slow hash adds nothing.
    token_hash bytea       PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at    timestamptz,
    agent_id   text        REFERENCES agents -- the agent that used it
);
ALTER TABLE agents ADD COLUMN revoked_at timestamptz;

-- +goose Up
CREATE TABLE users (
    user_id         bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name            text        NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
    role            text        NOT NULL CHECK (role IN ('viewer', 'analyst', 'admin')),
    password_hash   text        NOT NULL, -- Argon2id with its parameters
    must_change     boolean     NOT NULL DEFAULT true, -- someone else knows the password
    totp_secret     bytea,
    totp_new_secret bytea,                -- until the user has entered a first code
    totp_last_step  bigint      NOT NULL DEFAULT 0, -- a code works only once
    created_at      timestamptz NOT NULL DEFAULT now(),
    disabled_at     timestamptz
);
CREATE TABLE sessions (
    -- SHA-256. Tokens are long and random, so a salt or a slow hash adds nothing.
    token_hash   bytea       PRIMARY KEY,
    user_id      bigint      NOT NULL REFERENCES users,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX sessions_by_user ON sessions (user_id);

-- A row is written before anything happens, with the result 'started'. So nothing
-- happens without a trace, even if the server crashes.
CREATE TABLE audit_log (
    audit_id bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at       timestamptz NOT NULL DEFAULT now(),
    actor    text        NOT NULL, -- a user, or cli: and the name of the operating system's user
    address  inet,                 -- of the browser
    action   text        NOT NULL,
    target   text        NOT NULL DEFAULT '',
    detail   text        NOT NULL DEFAULT '',
    result   text        NOT NULL DEFAULT 'started'
);
CREATE INDEX audit_log_logins ON audit_log (at) WHERE action = 'login';

-- Mistakes in the SIEM can't change the past.
-- +goose StatementBegin
CREATE FUNCTION protect_audit_log() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.result = 'started' AND to_jsonb(NEW) - 'result' = to_jsonb(OLD) - 'result' THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'the audit log can only be added to';
END $$;
-- +goose StatementEnd
CREATE TRIGGER protect_audit_log BEFORE UPDATE OR DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION protect_audit_log();
CREATE TRIGGER protect_audit_log_truncate BEFORE TRUNCATE ON audit_log FOR EACH STATEMENT EXECUTE FUNCTION protect_audit_log();

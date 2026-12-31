-- The overview shows the events of the last 30 days, like the events themselves.
-- +goose NO TRANSACTION
-- +goose Up
ALTER TABLE source_activity MODIFY TTL bucket + INTERVAL 31 DAY DELETE;

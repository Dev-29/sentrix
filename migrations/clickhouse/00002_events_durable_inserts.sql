-- By default ClickHouse reports an insert as done before its files are flushed
-- to disk. The queue deletes events once the insert succeeds, so a power cut
-- could lose them from both places. Flush first.
-- +goose NO TRANSACTION
-- +goose Up
ALTER TABLE events MODIFY SETTING fsync_after_insert = 1, fsync_part_directory = 1;

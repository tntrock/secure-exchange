-- +goose Up
-- a file with several versions: every one carries the id of the first in series_id; exactly the current one has no superseded_at
ALTER TABLE files ADD COLUMN series_id uuid REFERENCES files, ADD COLUMN version int NOT NULL DEFAULT 1, ADD COLUMN superseded_at timestamptz;
CREATE INDEX files_series ON files (series_id) WHERE series_id IS NOT NULL;
-- +goose Down
DROP INDEX files_series;
ALTER TABLE files DROP COLUMN superseded_at, DROP COLUMN version, DROP COLUMN series_id;

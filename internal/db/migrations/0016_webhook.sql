-- +goose Up
CREATE TABLE webhook_cursor (id int PRIMARY KEY CHECK (id = 1), last_id bigint); -- NULL until the first run: no history is sent
INSERT INTO webhook_cursor (id) VALUES (1);
-- +goose Down
DROP TABLE webhook_cursor;

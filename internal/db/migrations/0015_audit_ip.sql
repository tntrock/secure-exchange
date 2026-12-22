-- +goose Up
CREATE INDEX audit_log_ip ON audit_log (ip);
-- +goose Down
DROP INDEX audit_log_ip;

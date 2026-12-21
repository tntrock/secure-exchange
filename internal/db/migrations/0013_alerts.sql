-- +goose Up
CREATE TABLE alerts (
  id uuid PRIMARY KEY, kind text NOT NULL,
  subject text NOT NULL, -- whom or what it is about: an account id, an address as typed, or an IP
  actor_type text NOT NULL DEFAULT '', ip text NOT NULL DEFAULT '', count int NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now(), last_at timestamptz NOT NULL DEFAULT now(),
  mailed_at timestamptz, acked_at timestamptz, acked_by uuid REFERENCES users);
CREATE INDEX alerts_created ON alerts (created_at DESC);
CREATE INDEX alerts_subject ON alerts (kind, subject, created_at DESC);
-- the last audit_log id looked at; NULL = start from now, not from years of history
CREATE TABLE alert_state (id int PRIMARY KEY CHECK (id = 1), last_audit_id bigint);
INSERT INTO alert_state (id) VALUES (1);
ALTER TABLE site_rules ADD COLUMN alert_files_per_hour int NOT NULL DEFAULT 200 CHECK (alert_files_per_hour BETWEEN 0 AND 100000),
  ADD COLUMN alert_failed_logins int NOT NULL DEFAULT 30 CHECK (alert_failed_logins BETWEEN 0 AND 100000),
  ADD COLUMN alert_new_network boolean NOT NULL DEFAULT true;

-- +goose Down
ALTER TABLE site_rules DROP COLUMN alert_new_network, DROP COLUMN alert_failed_logins, DROP COLUMN alert_files_per_hour;
DROP TABLE alert_state, alerts;

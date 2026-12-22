-- +goose Up
-- how a row's hash was made: 1 = plain SHA-256 (up to v1.1), 2 = HMAC under audit_key. No default on purpose: a
-- still running older version must fail to append rather than add rows of the old kind after the switch.
ALTER TABLE audit_log ADD COLUMN v smallint NOT NULL DEFAULT 1;
ALTER TABLE audit_log ALTER COLUMN v DROP DEFAULT;
-- sealed under the master key: the HMAC key and the id from which on every row must have v = 2
CREATE TABLE audit_key (id uuid PRIMARY KEY, one boolean NOT NULL DEFAULT true UNIQUE CHECK (one), key_sealed bytea NOT NULL);

-- +goose Down
DROP TABLE audit_key;
ALTER TABLE audit_log DROP COLUMN v;

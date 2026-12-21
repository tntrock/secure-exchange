-- +goose Up
CREATE TABLE api_tokens (
  id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
  token_hash bytea NOT NULL UNIQUE, name text NOT NULL, scopes text[] NOT NULL,
  expires_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz, last_ip text NOT NULL DEFAULT '',
  checked_at timestamptz NOT NULL DEFAULT now()); -- last directory re-check (LDAP accounts)
CREATE INDEX api_tokens_user ON api_tokens (user_id, created_at);
ALTER TABLE site_rules ADD COLUMN api_token_max_days int NOT NULL DEFAULT 0 CHECK (api_token_max_days BETWEEN 0 AND 365);

-- +goose Down
ALTER TABLE site_rules DROP COLUMN api_token_max_days;
DROP TABLE api_tokens;

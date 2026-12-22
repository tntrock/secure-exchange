-- +goose Up
ALTER TABLE shares ADD COLUMN ack_text text NOT NULL DEFAULT ''; -- what recipients must agree to; '' = nothing. Never changes.
-- one row per confirmation; a file added later needs a new one
CREATE TABLE share_acks (
  id uuid PRIMARY KEY, recipient_id uuid NOT NULL REFERENCES share_recipients ON DELETE CASCADE,
  file_ids uuid[] NOT NULL, file_names text[] NOT NULL, -- as shown that day
  ip text NOT NULL, user_agent text NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX share_acks_recipient ON share_acks (recipient_id, created_at);
-- +goose Down
DROP TABLE share_acks;
ALTER TABLE shares DROP COLUMN ack_text;

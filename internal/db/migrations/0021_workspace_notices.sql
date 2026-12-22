-- +goose Up
-- digest_at: when the member was last told about new files; digest_to: up to which file
ALTER TABLE workspace_members ADD COLUMN notify boolean NOT NULL DEFAULT true,
  ADD COLUMN digest_at timestamptz NOT NULL DEFAULT '-infinity', ADD COLUMN digest_to timestamptz NOT NULL DEFAULT now();
ALTER TABLE workspaces ADD COLUMN warned_for timestamptz; -- the end date managers were reminded of
ALTER TABLE site_rules ALTER COLUMN workspaces SET DEFAULT 'staff';
UPDATE site_rules SET workspaces = 'staff';
-- +goose Down
ALTER TABLE site_rules ALTER COLUMN workspaces SET DEFAULT 'off';
ALTER TABLE workspaces DROP COLUMN warned_for;
ALTER TABLE workspace_members DROP COLUMN digest_to, DROP COLUMN digest_at, DROP COLUMN notify;

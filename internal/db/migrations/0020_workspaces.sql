-- +goose Up
-- a space several staff members and vendors work in; its files belong to owner_id, who is always a manager
CREATE TABLE workspaces (
  id uuid PRIMARY KEY, name text NOT NULL, description text NOT NULL DEFAULT '', owner_id uuid NOT NULL REFERENCES users,
  allow_download boolean NOT NULL, watermark boolean NOT NULL, -- for viewers, and vendors, see internal/workspace
  expires_at timestamptz NOT NULL, closed_at timestamptz, created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX workspaces_owner ON workspaces (owner_id);
CREATE TABLE workspace_members (
  workspace_id uuid NOT NULL REFERENCES workspaces ON DELETE CASCADE, user_id uuid NOT NULL REFERENCES users,
  role text NOT NULL CHECK (role IN ('manager','member','viewer')), created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, user_id));
CREATE INDEX workspace_members_user ON workspace_members (user_id);
ALTER TABLE files ADD COLUMN workspace_id uuid REFERENCES workspaces, ADD COLUMN uploaded_by uuid REFERENCES users,
  ADD COLUMN tags text[] NOT NULL DEFAULT '{}';
CREATE INDEX files_workspace ON files (workspace_id) WHERE workspace_id IS NOT NULL;
ALTER TABLE uploads ADD COLUMN workspace_id uuid REFERENCES workspaces, ADD COLUMN uploaded_by uuid REFERENCES users;
-- a trace leads to a share's recipient or to a member of a space
ALTER TABLE view_traces ADD COLUMN workspace_id uuid REFERENCES workspaces, ADD COLUMN user_id uuid REFERENCES users;
ALTER TABLE download_traces ADD COLUMN workspace_id uuid REFERENCES workspaces, ADD COLUMN user_id uuid REFERENCES users,
  ALTER COLUMN share_id DROP NOT NULL, ALTER COLUMN recipient_id DROP NOT NULL,
  ADD CONSTRAINT download_traces_who CHECK (num_nonnulls(recipient_id, user_id) = 1);
CREATE UNIQUE INDEX download_traces_unmarked_user ON download_traces (user_id, file_id) WHERE method = 'none' AND user_id IS NOT NULL;
ALTER TABLE site_rules ADD COLUMN workspaces text NOT NULL DEFAULT 'off' CHECK (workspaces IN ('off','admins','staff')),
  ADD COLUMN workspace_max_days int NOT NULL DEFAULT 365;
-- +goose Down
ALTER TABLE site_rules DROP COLUMN workspace_max_days, DROP COLUMN workspaces;
DELETE FROM download_traces WHERE user_id IS NOT NULL;
DROP INDEX download_traces_unmarked_user;
ALTER TABLE download_traces DROP CONSTRAINT download_traces_who, DROP COLUMN user_id, DROP COLUMN workspace_id,
  ALTER COLUMN share_id SET NOT NULL, ALTER COLUMN recipient_id SET NOT NULL;
ALTER TABLE view_traces DROP COLUMN user_id, DROP COLUMN workspace_id;
ALTER TABLE uploads DROP COLUMN uploaded_by, DROP COLUMN workspace_id;
-- without the column these files would turn up among their owner's own
UPDATE files SET deleted_at = now() WHERE workspace_id IS NOT NULL AND deleted_at IS NULL;
ALTER TABLE files DROP COLUMN tags, DROP COLUMN uploaded_by, DROP COLUMN workspace_id;
DROP TABLE workspace_members, workspaces;

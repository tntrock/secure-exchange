-- +goose Up
CREATE TABLE forms (
  id uuid PRIMARY KEY, owner_id uuid NOT NULL REFERENCES users,
  token_hash bytea NOT NULL UNIQUE, token_sealed bytea NOT NULL,
  title text NOT NULL, description text NOT NULL DEFAULT '',
  mode text NOT NULL CHECK (mode IN ('listed','public')),
  fields jsonb NOT NULL,
  expires_at timestamptz NOT NULL,
  max_responses int NOT NULL CHECK (max_responses > 0),
  notify text NOT NULL DEFAULT 'each' CHECK (notify IN ('each','daily','off')),
  digest_sent_at timestamptz,
  closed_at timestamptz, created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX forms_owner ON forms (owner_id, created_at DESC);
CREATE TABLE form_respondents (
  id uuid PRIMARY KEY, form_id uuid NOT NULL REFERENCES forms ON DELETE CASCADE,
  email text NOT NULL, first_opened_at timestamptz, submitted_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now());
CREATE UNIQUE INDEX form_respondents_email ON form_respondents (form_id, lower(email));
CREATE TABLE form_otps (
  id uuid PRIMARY KEY, respondent_id uuid NOT NULL REFERENCES form_respondents ON DELETE CASCADE,
  code_hash bytea NOT NULL, attempts int NOT NULL DEFAULT 0, used_at timestamptz,
  expires_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE form_sessions (
  token_hash bytea PRIMARY KEY, form_id uuid NOT NULL REFERENCES forms ON DELETE CASCADE,
  respondent_id uuid REFERENCES form_respondents ON DELETE CASCADE,
  ip text NOT NULL, user_agent text NOT NULL,
  expires_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE form_responses (
  id uuid PRIMARY KEY, form_id uuid NOT NULL REFERENCES forms ON DELETE CASCADE,
  respondent_id uuid REFERENCES form_respondents ON DELETE SET NULL,
  session_hash bytea, -- the draft's owner; cleared on submit
  status text NOT NULL CHECK (status IN ('draft','submitted')),
  answers_sealed bytea,
  ip text NOT NULL, user_agent text NOT NULL,
  submitted_at timestamptz, created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX form_responses_form ON form_responses (form_id, status, submitted_at DESC);
CREATE UNIQUE INDEX form_responses_one_draft ON form_responses (session_hash) WHERE status = 'draft';
CREATE UNIQUE INDEX form_responses_one_per_respondent ON form_responses (respondent_id) WHERE status = 'submitted';
-- attachments: form_saved = the owner copied it to their own files (it then outlives the response)
ALTER TABLE uploads ADD COLUMN form_response_id uuid REFERENCES form_responses ON DELETE CASCADE, ADD COLUMN form_field text;
ALTER TABLE files ADD COLUMN form_response_id uuid REFERENCES form_responses ON DELETE SET NULL, ADD COLUMN form_field text,
  ADD COLUMN form_saved bool NOT NULL DEFAULT false;
CREATE INDEX files_form_response ON files (form_response_id) WHERE form_response_id IS NOT NULL;
ALTER TABLE site_rules ADD COLUMN forms_public text NOT NULL DEFAULT 'no_files' CHECK (forms_public IN ('off','no_files','on')),
  ADD COLUMN forms_max_responses int NOT NULL DEFAULT 1000 CHECK (forms_max_responses BETWEEN 1 AND 100000);

-- +goose Down
ALTER TABLE site_rules DROP COLUMN forms_max_responses, DROP COLUMN forms_public;
ALTER TABLE files DROP COLUMN form_saved, DROP COLUMN form_field, DROP COLUMN form_response_id;
ALTER TABLE uploads DROP COLUMN form_field, DROP COLUMN form_response_id;
DROP TABLE form_responses, form_sessions, form_otps, form_respondents, forms;

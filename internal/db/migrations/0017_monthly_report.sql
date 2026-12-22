-- +goose Up
ALTER TABLE site_rules ADD COLUMN monthly_report boolean NOT NULL DEFAULT true;
-- first day of the last month dealt with; starts at last month, so the first mail comes next month
CREATE TABLE report_state (id int PRIMARY KEY CHECK (id = 1), last_month date NOT NULL);
INSERT INTO report_state VALUES (1, (date_trunc('month', now() AT TIME ZONE 'UTC') - interval '1 month')::date);
-- +goose Down
DROP TABLE report_state;
ALTER TABLE site_rules DROP COLUMN monthly_report;

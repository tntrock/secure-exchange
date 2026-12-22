package db

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// WorkerRole is the database login of the preview worker: the one process that parses untrusted files.
const WorkerRole = "sx_worker"

const workerLockKey = 7463 // audit uses 7461, syslogfwd 7462

// workerGrants is everything the worker may do ({s} = schema). It can neither read password hashes, sessions or
// tokens nor change or delete audit rows. A new query in internal/preview or internal/scan may need a line here.
var workerGrants = []string{
	`SELECT ON {s}.goose_db_version`,
	`SELECT (id, name, size, wrapped_dek, key_id, storage_key, deleted_at, owner_id, request_id, uploader_id, vendor_id, form_response_id, workspace_id, uploaded_by),
		UPDATE (scan_status, scan_result) ON {s}.files`,
	`SELECT, UPDATE ON {s}.file_previews, {s}.render_jobs`,
	`SELECT, INSERT, UPDATE, DELETE ON {s}.preview_items`,
	`SELECT, UPDATE, DELETE ON {s}.scan_jobs`,
	`SELECT (id, email, role, disabled, notify_upload) ON {s}.users`,
	`SELECT (id, email) ON {s}.request_uploaders, {s}.form_respondents`,
	`SELECT (id, form_id, respondent_id) ON {s}.form_responses`,
	`INSERT (id, to_addr, body_sealed) ON {s}.mail_outbox`,
	`SELECT (id, hash), INSERT (at, actor_type, actor_id, ip, user_agent, action, target_type, target_id, result, detail, prev_hash, hash, v) ON {s}.audit_log`,
	`SELECT ON {s}.audit_key`,
	`USAGE ON SEQUENCE {s}.audit_log_id_seq`,
}

// GrantWorker creates or updates WorkerRole with this password and exactly workerGrants. The pool's own
// user must be allowed to create roles (the bundled PostgreSQL's is).
func GrantWorker(ctx context.Context, pool *pgxpool.Pool, password string) error {
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, workerLockKey); err != nil {
			return err
		}
		var schema, literal string
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT quote_ident(current_schema()), quote_literal($1::text), EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $2)`,
			password, WorkerRole).Scan(&schema, &literal, &exists); err != nil {
			return err
		}
		verb := "CREATE"
		if exists {
			verb = "ALTER"
		}
		stmts := []string{
			verb + ` ROLE ` + WorkerRole + ` LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD ` + literal,
			// revoking on a table also revokes its column grants, so a grant dropped from the list goes away
			`REVOKE ALL ON ALL TABLES IN SCHEMA ` + schema + ` FROM ` + WorkerRole,
			`REVOKE ALL ON ALL SEQUENCES IN SCHEMA ` + schema + ` FROM ` + WorkerRole,
			`GRANT USAGE ON SCHEMA ` + schema + ` TO ` + WorkerRole,
		}
		for _, g := range workerGrants {
			stmts = append(stmts, `GRANT `+strings.ReplaceAll(g, "{s}", schema)+` TO `+WorkerRole)
		}
		for _, s := range stmts {
			if _, err := tx.Exec(ctx, s); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("db: worker role: %w", err)
	}
	return nil
}

// waitInterval is how often OpenWorker looks again; a variable for tests.
var waitInterval = 2 * time.Second

// OpenWorker connects without migrating (the worker's role cannot) and waits until the app has created the
// role and brought the schema up to this binary's version. It only gives up when ctx ends or url is malformed.
func OpenWorker(ctx context.Context, url string) (*pgxpool.Pool, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("db: parse url: %w", err)
	}
	want, err := latestVersion()
	if err != nil {
		pool.Close()
		return nil, err
	}
	for i := 0; ; i++ {
		var have int64
		err := pool.QueryRow(ctx, `SELECT COALESCE(max(version_id), 0) FROM goose_db_version WHERE is_applied`).Scan(&have)
		if err == nil && have >= want {
			return pool, nil
		}
		if i%15 == 0 { // the first time, then every 30 s
			slog.Info("waiting for the app to prepare the database", "schema", have, "want", want, "err", err)
		}
		select {
		case <-ctx.Done():
			pool.Close()
			return nil, ctx.Err()
		case <-time.After(waitInterval):
		}
	}
}

// latestVersion is the number of the newest embedded migration.
func latestVersion() (int64, error) {
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil || len(names) == 0 {
		return 0, fmt.Errorf("db: no migrations: %w", err)
	}
	num, _, _ := strings.Cut(strings.TrimPrefix(names[len(names)-1], "migrations/"), "_") // Glob sorts
	return strconv.ParseInt(num, 10, 64)
}

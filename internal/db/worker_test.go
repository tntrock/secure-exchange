package db_test

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/tntrock/secure-exchange/internal/db"
	"github.com/tntrock/secure-exchange/internal/db/testdb"
)

func denied(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "42501"
}

// What the worker needs is covered by the internal/preview and internal/scan tests, which run as this role.
func TestWorkerRoleDenied(t *testing.T) {
	pool := testdb.New(t)
	w := testdb.Worker(t, pool)
	ctx := context.Background()
	for _, q := range []string{
		`SELECT password_hash FROM users`,
		`SELECT totp_secret_sealed FROM users`,
		`UPDATE users SET role = 'admin'`,
		`SELECT * FROM sessions`,
		`SELECT * FROM api_tokens`,
		`SELECT token_sealed FROM shares`,
		`SELECT answers_sealed FROM form_responses`,
		`SELECT body_sealed FROM mail_outbox`,
		`DELETE FROM files`,
		`UPDATE files SET owner_id = owner_id`,
		`SELECT detail FROM audit_log`,
		`INSERT INTO audit_log (id) VALUES (1)`,
		`TRUNCATE audit_log`,
		`DROP RULE audit_no_update ON audit_log`,
		`CREATE TABLE x (i int)`,
		`CREATE ROLE sx_worker_x`,
	} {
		if _, err := w.Exec(ctx, q); err == nil || !denied(err) {
			t.Errorf("%s: want permission denied, got %v", q, err)
		}
	}
	// the rules on audit_log turn these into no-ops before privileges are checked, so ask for the privilege itself
	var may bool
	if err := w.QueryRow(ctx, `SELECT has_any_column_privilege('audit_log', 'UPDATE') OR has_table_privilege('audit_log', 'DELETE')`).Scan(&may); err != nil || may {
		t.Errorf("audit rows can be changed: %v %v", may, err)
	}
}

// A second start keeps the grants exact: privileges added by hand or by an older version go away.
func TestGrantWorkerResets(t *testing.T) {
	pool := testdb.New(t)
	w := testdb.Worker(t, pool)
	ctx := context.Background()
	if _, err := pool.Exec(ctx, `GRANT SELECT (password_hash) ON users TO sx_worker; GRANT ALL ON sessions TO sx_worker`); err != nil {
		t.Fatal(err)
	}
	if err := db.GrantWorker(ctx, pool, testdb.WorkerPassword); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`SELECT password_hash FROM users`, `SELECT 1 FROM sessions`} {
		if _, err := w.Exec(ctx, q); !denied(err) {
			t.Errorf("%s: %v", q, err)
		}
	}
	if _, err := w.Exec(ctx, `SELECT email FROM users`); err != nil {
		t.Error(err)
	}
	if err := db.GrantWorker(ctx, w, "x"); err == nil || !strings.Contains(err.Error(), "worker role") {
		t.Errorf("the worker may not manage roles: %v", err)
	}
}

func TestOpenWorker(t *testing.T) {
	pool := testdb.New(t)
	testdb.Worker(t, pool)
	u, _ := url.Parse(os.Getenv("SX_TEST_DATABASE_URL"))
	u.User = url.UserPassword(db.WorkerRole, testdb.WorkerPassword)
	q := u.Query()
	q.Set("search_path", pool.Config().ConnConfig.RuntimeParams["search_path"])
	u.RawQuery = q.Encode()
	ctx := context.Background()

	w, err := db.OpenWorker(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	w.Close()

	// the newest migration is missing: wait for the app instead of running on an old schema
	if _, err := pool.Exec(ctx, `UPDATE goose_db_version SET is_applied = false WHERE version_id = (SELECT max(version_id) FROM goose_db_version)`); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if _, err := db.OpenWorker(short, u.String()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("old schema: %v", err)
	}
	if _, err := db.OpenWorker(ctx, "postgres://%zz"); err == nil {
		t.Fatal("bad url accepted")
	}
}

package otp

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/tntrock/secure-exchange/internal/db/testdb"
)

func TestCodes(t *testing.T) {
	ctx := context.Background()
	pool := testdb.New(t)
	if _, err := pool.Exec(ctx, `CREATE TABLE codes (id uuid PRIMARY KEY, who uuid NOT NULL, code_hash bytea NOT NULL, attempts int NOT NULL DEFAULT 0,
		used_at timestamptz, expires_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT clock_timestamp())`); err != nil {
		t.Fatal(err)
	}
	st, now := Store{Table: "codes", Owner: "who"}, time.Now()
	do := func(commit bool, f func(tx pgx.Tx) error) {
		t.Helper()
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if err := f(tx); err != nil {
			t.Fatal(err)
		}
		if commit {
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	issue := func(who uuid.UUID) (code string, ok bool) {
		t.Helper()
		do(true, func(tx pgx.Tx) (err error) { code, ok, err = st.Issue(ctx, tx, who, now); return })
		return
	}
	check := func(who uuid.UUID, code string, at time.Time, commit bool) (ok bool) {
		t.Helper()
		do(commit, func(tx pgx.Tx) (err error) { ok, err = st.Check(ctx, tx, who, code, at); return })
		return
	}
	wrong := func(code string) string { // differs from code for sure
		if code[0] == '0' {
			return "1" + code[1:]
		}
		return "0" + code[1:]
	}

	a, b := uuid.New(), uuid.New()
	old, _ := issue(a)
	code, ok := issue(a)
	if !ok || len(code) != 6 {
		t.Fatal(code, ok)
	}
	if old != code && check(a, old, now, true) {
		t.Fatal("an earlier code still works")
	}
	if check(b, code, now, true) || check(a, code, now.Add(TTL+time.Second), true) {
		t.Fatal("worked for someone else, or after it expired")
	}
	if !check(a, code, now, false) || !check(a, code, now, true) {
		t.Fatal("a rolled-back check used the code up")
	}
	if check(a, code, now, true) {
		t.Fatal("worked twice")
	}

	code, _ = issue(b)
	for range Attempts {
		if check(b, wrong(code), now, true) {
			t.Fatal("a wrong code worked")
		}
	}
	if check(b, code, now, true) {
		t.Fatal("no limit on guesses")
	}
	for range PerHour - 1 {
		if _, ok := issue(b); !ok {
			t.Fatal("limited too early")
		}
	}
	if _, ok := issue(b); ok {
		t.Fatal("no hourly limit")
	}
	if _, err := pool.Exec(ctx, `UPDATE codes SET created_at = created_at - interval '2 hours'`); err != nil {
		t.Fatal(err)
	}
	for range PerDay - PerHour {
		if _, ok := issue(b); !ok {
			t.Fatal("limited too early")
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE codes SET created_at = created_at - interval '2 hours'`); err != nil {
		t.Fatal(err)
	}
	if _, ok := issue(b); ok {
		t.Fatal("no daily limit")
	}
}

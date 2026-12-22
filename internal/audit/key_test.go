package audit

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tntrock/secure-exchange/internal/db/testdb"
	"github.com/tntrock/secure-exchange/internal/sxcrypto"
)

var testKeys = ring("1")

func b64(n byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{n}, 32))
}

// ring has the master keys named in ids; the last one is active.
func ring(ids string) *sxcrypto.Keyring {
	spec := ""
	for _, c := range ids {
		if spec != "" {
			spec += ","
		}
		spec += string(c) + ":" + b64(byte(c))
	}
	k, err := sxcrypto.ParseKeyring(spec, int(ids[len(ids)-1]-'0'))
	if err != nil {
		panic(err)
	}
	return k
}

func appendN(t *testing.T, l *Log, n int) {
	t.Helper()
	for i := range n {
		if err := l.Append(context.Background(), ev(i)); err != nil {
			t.Fatal(err)
		}
	}
}

func report(t *testing.T, l *Log) Report {
	t.Helper()
	r, err := l.Verify(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// attack is someone who can write to the database but has no master key: drops the rules, applies sql, and
// recomputes the whole chain the only way they can, as plain SHA-256 rows.
func attack(t *testing.T, pool *pgxpool.Pool, sql string, v int) {
	t.Helper()
	ctx := context.Background()
	if _, err := pool.Exec(ctx, `DROP RULE IF EXISTS audit_no_update ON audit_log; DROP RULE IF EXISTS audit_no_delete ON audit_log; `+sql); err != nil {
		t.Fatal(err)
	}
	var all []Entry
	if err := (&Log{pool: pool}).Each(ctx, Filter{}, func(e Entry) error { all = append(all, e); return nil }); err != nil {
		t.Fatal(err)
	}
	prev := make([]byte, 32)
	for _, e := range all {
		d, _ := json.Marshal(e.Event.Detail)
		h := chain(prev, canonical(e.At, e.Event, d))
		if _, err := pool.Exec(ctx, `UPDATE audit_log SET prev_hash = $2, hash = $3, v = $4 WHERE id = $1`, e.ID, prev, h, v); err != nil {
			t.Fatal(err)
		}
		prev = h
	}
}

func TestRecomputedChainIsFound(t *testing.T) {
	for _, v := range []int{vPlain, vMAC} {
		pool := testdb.New(t)
		l := New(pool, testKeys)
		appendN(t, l, 3)
		attack(t, pool, `UPDATE audit_log SET actor_id = 'someone-else' WHERE id = 2`, v)
		if r := report(t, New(pool, testKeys)); r.BadID != 1 {
			t.Fatalf("v=%d: %+v", v, r)
		}
	}
}

// Rows of v1.1 and earlier stay valid; from the switch on, a plain row is not.
func TestOldRowsThenKeyed(t *testing.T) {
	pool := testdb.New(t)
	ctx := context.Background()
	appendN(t, New(pool, testKeys), 3)
	attack(t, pool, `DELETE FROM audit_key`, vPlain) // now it looks like a v1.1 database

	l := New(pool, testKeys)
	appendN(t, l, 2)
	if r := report(t, l); r != (Report{Checked: 5}) {
		t.Fatalf("%+v", r)
	}
	if _, err := pool.Exec(ctx, `UPDATE audit_log SET v = 1 WHERE id = 5`); err != nil {
		t.Fatal(err)
	}
	if r := report(t, l); r.BadID != 5 {
		t.Fatalf("%+v", r)
	}
	// an older version still running leaves out v: refused, not appended as a plain row
	if _, err := pool.Exec(ctx, `INSERT INTO audit_log (at, actor_type, actor_id, ip, user_agent, action, target_type, target_id, result, prev_hash, hash)
		VALUES (now(), '', '', '', '', '', '', '', '', '', '')`); err == nil {
		t.Fatal("row without a version accepted")
	}
}

func TestKeySurvivesRotation(t *testing.T) {
	pool := testdb.New(t)
	appendN(t, New(pool, ring("1")), 2)
	if _, err := sxcrypto.RotateAll(context.Background(), pool, ring("12")); err != nil {
		t.Fatal(err)
	}
	l := New(pool, ring("2")) // the old master key is gone
	appendN(t, l, 1)
	if r := report(t, l); r != (Report{Checked: 3}) {
		t.Fatalf("%+v", r)
	}
	other := New(pool, ring("3"))
	if err := other.Append(context.Background(), ev(0)); err == nil {
		t.Fatal("appended without the key")
	}
	if _, err := other.Verify(context.Background()); err == nil {
		t.Fatal("verified without the key")
	}
}

func TestAnchor(t *testing.T) {
	ctx := context.Background()
	for name, sql := range map[string]string{
		"tail deleted":  `DELETE FROM audit_log WHERE id > 2`,
		"all deleted":   `DELETE FROM audit_log`,
		"back to plain": `DELETE FROM audit_key`,
	} {
		t.Run(name, func(t *testing.T) {
			pool := testdb.New(t)
			l := New(pool, testKeys)
			l.AnchorFile = filepath.Join(t.TempDir(), "anchor.json")
			step := func(want int64) {
				t.Helper()
				if id, err := l.StepAnchor(ctx); err != nil || id != want {
					t.Fatalf("lost %d, %v; want %d", id, err, want)
				}
			}
			step(0) // empty log
			appendN(t, l, 3)
			step(0)
			appendN(t, l, 1)
			step(0)
			if r := report(t, l); r != (Report{Checked: 4}) {
				t.Fatalf("%+v", r)
			}
			if name == "back to plain" {
				attack(t, pool, sql, vPlain)
			} else if _, err := pool.Exec(ctx, `DROP RULE audit_no_delete ON audit_log; `+sql); err != nil {
				t.Fatal(err)
			}
			if r := report(t, l); r.LostID != 4 {
				t.Fatalf("%+v", r)
			}
			step(4)
			appendN(t, l, 5) // later rows do not cover it up
			step(4)
			var got int64
			c, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			l.RunAnchor(c, time.Minute, func(_ context.Context, id int64) error { got = id; cancel(); return nil })
			if got != 4 {
				t.Fatalf("reported %d", got)
			}
		})
	}
}

func TestAnchorUnreadable(t *testing.T) {
	l := New(testdb.New(t), testKeys)
	l.AnchorFile = filepath.Join(t.TempDir(), "anchor.json")
	appendN(t, l, 1)
	if err := os.WriteFile(l.AnchorFile, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := l.StepAnchor(context.Background()); err == nil {
		t.Fatal("damaged anchor overwritten")
	}
	if _, err := l.Verify(context.Background()); err == nil {
		t.Fatal("damaged anchor ignored")
	}
	l.AnchorFile = filepath.Join(t.TempDir(), "missing", "anchor.json")
	if _, err := l.StepAnchor(context.Background()); err == nil {
		t.Fatal("write into a missing directory")
	}
}

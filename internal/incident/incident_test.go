package incident

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"

	"github.com/tntrock/secure-exchange/internal/db/testdb"
)

func TestKind(t *testing.T) {
	for _, tc := range []struct {
		q         Query
		kind, val string
		bad       bool
	}{
		{q: Query{Person: " A@X.com "}, kind: "person", val: "a@x.com"},
		{q: Query{IP: "::ffff:10.0.0.1"}, kind: "ip", val: "10.0.0.1"},
		{q: Query{File: "報告書"}, kind: "file", val: "報告書"},
		{q: Query{File: "報告"}, bad: true},
		{q: Query{File: "abc", Person: "a@x.com"}, bad: true},
		{q: Query{IP: "10.0.0"}, bad: true},
		{bad: true},
	} {
		k, v, err := tc.q.Kind()
		if k != tc.kind || v != tc.val || (err != nil) != tc.bad {
			t.Fatalf("%+v: %q %q %v", tc.q, k, v, err)
		}
	}
}

func TestFind(t *testing.T) {
	pool, ctx := testdb.New(t), context.Background()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	owner, file, share, rcpt := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO users (id, email, display_name, role) VALUES ($1, 'own@x.com', '', 'staff')`, owner)
	exec(`INSERT INTO files (id, owner_id, name, content_type, size, sha256, wrapped_dek, key_id, storage_key) VALUES ($1::uuid, $2, 'Plan', 'x', 1, '\xabcd', '', 1, $1::text)`, file, owner)
	exec(`INSERT INTO shares (id, owner_id, token_hash, token_sealed, allow_download, watermark, expires_at) VALUES ($1, $2, 't', '', true, false, now() + interval '1 day')`, share, owner)
	exec(`INSERT INTO share_files VALUES ($1, $2)`, share, file)
	exec(`INSERT INTO share_recipients (id, share_id, email) VALUES ($1, $2, 'r@y.com')`, rcpt, share)
	exec(`INSERT INTO view_traces (code, file_id, share_id, recipient_id, ip) VALUES ('C', $1, $2, $3, '1.2.3.4')`, file, share, rcpt)
	exec(`INSERT INTO audit_log (at, actor_type, actor_id, ip, user_agent, action, target_type, target_id, result, prev_hash, hash, v)
		SELECT now(), 'recipient', $1, '1.2.3.4', '', 'file.view', 'file', $2, 'ok', '', '', 1 FROM generate_series(1, 201)`, rcpt.String(), file.String())

	r, err := Find(ctx, pool, Query{File: "ABCD"}) // by hash
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Files) != 1 || len(r.Shares) != 1 || len(r.Accounts) != 1 || len(r.Events) != maxRows || !r.Truncated {
		t.Fatalf("%d files %d shares %d accounts %d events %v", len(r.Files), len(r.Shares), len(r.Accounts), len(r.Events), r.Truncated)
	}
	if rc := r.Shares[0].Recipients; len(rc) != 1 || rc[0].ViewedAt == nil || rc[0].DownloadedAt != nil {
		t.Fatalf("%+v", rc)
	}
	if ev := r.Events[0]; ev.Actor != "r@y.com" || ev.File != "Plan" {
		t.Fatalf("%+v", ev)
	}
	// a shared space is found by who is or was in it, by a file in it, and by the address something was fetched from
	ven, space, inSpace := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO users (id, email, display_name, role) VALUES ($1, 'ven@y.com', '', 'vendor')`, ven)
	exec(`INSERT INTO workspaces (id, name, owner_id, allow_download, watermark, expires_at) VALUES ($1, 'Bridge', $2, false, false, now() + interval '1 day')`, space, owner)
	exec(`INSERT INTO workspace_members (workspace_id, user_id, role) VALUES ($1, $2, 'manager')`, space, owner)
	exec(`INSERT INTO files (id, owner_id, name, content_type, size, sha256, wrapped_dek, key_id, storage_key, workspace_id, uploaded_by) VALUES ($1::uuid, $2, 'Draft', 'x', 1, '', '', 1, $1::text, $3, $2)`, inSpace, owner, space)
	exec(`INSERT INTO view_traces (code, file_id, workspace_id, user_id, ip) VALUES ('D', $1, $2, $3, '5.6.7.8')`, inSpace, space, ven)
	for _, q := range []Query{{Person: "own@x.com"}, {Person: "ven@y.com"}, {File: "draft"}, {IP: "5.6.7.8"}} {
		r, err := Find(ctx, pool, q)
		if err != nil || len(r.Spaces) != 1 {
			t.Fatalf("%+v: %+v %v", q, r, err)
		}
		if s := r.Spaces[0]; s.ID != space || !s.Active || s.OwnerEmail != "own@x.com" || len(s.Members) != 1 || len(s.Got) != 1 || s.Got[0] != "ven@y.com" {
			t.Fatalf("%+v: %+v", q, s)
		}
	}
	if r, err := Find(ctx, pool, Query{File: "Plan"}); err != nil || len(r.Spaces) != 0 {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := Find(ctx, pool, Query{}); !errors.Is(err, ErrQuery) {
		t.Fatal(err)
	}
	pool.Close()
	if _, err := Find(ctx, pool, Query{IP: "1.2.3.4"}); err == nil {
		t.Fatal("no error from a closed pool")
	}
}

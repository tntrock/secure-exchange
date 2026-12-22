package share

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestReplace(t *testing.T) {
	e, ctx := setup(t), context.Background()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := e.pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	v1, v2, v3, other := e.file(t, e.owner, false), e.file(t, e.owner, false), e.file(t, e.owner, false), e.file(t, e.owner, false)
	exec(`DELETE FROM file_previews`)
	with := func(f uuid.UUID, download bool) func(*CreateInput) {
		return func(in *CreateInput) { in.FileIDs, in.AllowDownload = []uuid.UUID{f}, download }
	}
	live, _ := e.newShare(t, with(v1, true), "a@y.com")
	gone, _ := e.newShare(t, with(v1, true), "a@y.com")
	if err := e.svc.Revoke(ctx, e.owner.ID, gone.ID); err != nil {
		t.Fatal(err)
	}
	on := func(sh *Share) uuid.UUID {
		t.Helper()
		got, err := e.svc.AdminGet(ctx, sh.ID)
		if err != nil || len(got.Files) != 1 {
			t.Fatalf("%+v %v", got, err)
		}
		return got.Files[0].ID
	}
	bad := func(cur, next uuid.UUID, want string) {
		t.Helper()
		if _, err := e.svc.Replace(ctx, e.owner.ID, nil, cur, next); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("got %v, want %q", err, want)
		}
	}
	ok := func(cur, next uuid.UUID, version, shares int) {
		t.Helper()
		if r, err := e.svc.Replace(ctx, e.owner.ID, nil, cur, next); err != nil || r.Version != version || len(r.Shares) != shares {
			t.Fatalf("%+v %v", r, err)
		}
	}
	stranger := e.user(t, "eve@x.com", "Eve")
	if _, err := e.svc.Replace(ctx, stranger.ID, nil, v1, v2); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	bad(v1, v1, "file: invalid")
	bad(v1, e.file(t, e.owner, true), "not found")
	bad(v1, e.file(t, stranger, false), "not found")
	exec(`UPDATE files SET scan_status = 'infected' WHERE id = $1`, v2)
	bad(v1, v2, "not_scanned")
	exec(`UPDATE files SET scan_status = 'none' WHERE id = $1`, v2)

	ok(v1, v2, 2, 1)
	if on(live) != v2 || on(gone) != v1 { // a revoked share keeps the record of what it had
		t.Fatal(on(live), on(gone))
	}
	bad(v1, v3, ErrNotCurrent.Error())
	ok(v2, v3, 3, 1)
	ok(v3, v1, 1, 1) // back to the first
	if on(live) != v1 {
		t.Fatal(on(live))
	}
	ok(v1, v3, 3, 1)
	bad(other, v1, "file: invalid") // a version of something else
	in := e.input(t)
	in.Emails, in.FileIDs, in.AllowDownload = []string{"a@y.com"}, []uuid.UUID{v2}, true
	var ve *ValidationError
	if _, err := e.svc.Create(ctx, e.owner, in); !errors.As(err, &ve) || ve.Code != "not_found" { // earlier versions cannot be shared
		t.Fatal(err)
	}

	// a view-only share: no file that can never be shown, but one still being prepared is fine
	exec(`UPDATE shares SET allow_download = false WHERE id = $1`, live.ID)
	exec(`INSERT INTO file_previews (file_id, kind, status) VALUES ($1, 'none', 'unsupported')`, other)
	bad(v3, other, "not_previewable")
	exec(`UPDATE file_previews SET status = 'pending' WHERE file_id = $1`, other)

	// the size rule holds for the share as it will be
	exec(`UPDATE files SET size = 100 WHERE id = $1`, other)
	exec(`UPDATE site_rules SET max_share_bytes = 99`)
	bad(v3, other, "too_large")
	if on(live) != v3 {
		t.Fatal("a refused replacement changed the share")
	}
	exec(`UPDATE site_rules SET max_share_bytes = 0`)
	ok(v3, other, 4, 1)
}

// Whatever step the database fails at, the old version stays the current one everywhere.
func TestReplaceDatabaseFailure(t *testing.T) {
	ctx := context.Background()
	for _, breakIt := range []string{
		`ALTER TABLE site_rules RENAME TO gone`,
		`ALTER TABLE shares RENAME COLUMN revoked_at TO gone`,
		`ALTER TABLE file_previews RENAME TO gone`,
		`ALTER TABLE files ADD CONSTRAINT no CHECK (superseded_at IS NULL)`,
		`ALTER TABLE share_files ADD CONSTRAINT no CHECK (file_id IS NULL) NOT VALID`,
		`CREATE FUNCTION no() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE ''no''; END'; CREATE TRIGGER no BEFORE DELETE ON share_files EXECUTE FUNCTION no()`,
	} {
		e := setup(t)
		v1, v2 := e.file(t, e.owner, false), e.file(t, e.owner, false)
		e.newShare(t, func(in *CreateInput) { in.FileIDs, in.AllowDownload = []uuid.UUID{v1}, true }, "a@y.com")
		if _, err := e.pool.Exec(ctx, breakIt); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.Replace(ctx, e.owner.ID, nil, v1, v2); err == nil {
			t.Fatal("no error after", breakIt)
		}
		var on uuid.UUID
		var series int
		if err := e.pool.QueryRow(ctx, `SELECT (SELECT file_id FROM share_files), (SELECT count(*) FROM files WHERE series_id IS NOT NULL)`).Scan(&on, &series); err != nil || on != v1 || series != 0 {
			t.Fatal(breakIt, on, series, err)
		}
	}
}

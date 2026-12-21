package share

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
)

func (e *env) names(t *testing.T, id uuid.UUID) []uuid.UUID {
	t.Helper()
	sh, err := e.svc.Get(context.Background(), e.owner.ID, id)
	if err != nil {
		t.Fatal(err)
	}
	var out []uuid.UUID
	for _, f := range sh.Files {
		out = append(out, f.ID)
	}
	return out
}

func wantCode(t *testing.T, err error, field, code string) {
	t.Helper()
	var ve *ValidationError
	if !errors.As(err, &ve) || ve.Field != field || ve.Code != code {
		t.Errorf("got %v, want %s/%s", err, field, code)
	}
}

func TestUpdate(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	in := e.input(t)
	sh, err := e.svc.Create(ctx, e.owner, in)
	if err != nil {
		t.Fatal(err)
	}
	old, repl := in.FileIDs[0], e.file(t, e.owner, false)
	mails := count(t, e, `SELECT count(*) FROM mail_outbox`)
	five := 5
	later := e.now.Add(20 * 24 * time.Hour)

	ch, err := e.svc.Update(ctx, e.owner.ID, sh.ID, UpdateInput{FileIDs: []uuid.UUID{repl, repl}, ExpiresAt: later, MaxViews: &five})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ch.FilesAdded, []uuid.UUID{repl}) || !slices.Equal(ch.FilesRemoved, []uuid.UUID{old}) ||
		ch.ExpiresAt == nil || !ch.MaxViewsSet || *ch.MaxViews != 5 {
		t.Fatalf("%+v", ch)
	}
	got, _ := e.svc.Get(ctx, e.owner.ID, sh.ID)
	if !got.ExpiresAt.Equal(later) || got.MaxViews == nil || *got.MaxViews != 5 || !slices.Equal(e.names(t, sh.ID), []uuid.UUID{repl}) {
		t.Fatalf("%+v", got)
	}
	if n := count(t, e, `SELECT count(*) FROM mail_outbox`); n != mails {
		t.Fatal("update sent mail")
	}

	// the same state again changes nothing; back to unlimited does
	same := UpdateInput{FileIDs: []uuid.UUID{repl}, ExpiresAt: later, MaxViews: &five}
	if ch, err := e.svc.Update(ctx, e.owner.ID, sh.ID, same); err != nil || !ch.None() {
		t.Fatal(ch, err)
	}
	same.MaxViews = nil
	if ch, err := e.svc.Update(ctx, e.owner.ID, sh.ID, same); err != nil || !ch.MaxViewsSet || ch.MaxViews != nil {
		t.Fatal(ch, err)
	}

	// someone else's share does not exist
	if _, err := e.svc.Update(ctx, e.user(t, "eve@x.com", "").ID, sh.ID, same); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestUpdateRefusals(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	in := e.input(t)
	sh, err := e.svc.Create(ctx, e.owner, in)
	if err != nil {
		t.Fatal(err)
	}
	other := e.user(t, "other@x.com", "")
	zero, huge := 0, maxViewsCap+1
	for _, c := range []struct {
		name, field, code string
		mod               func(*UpdateInput)
	}{
		{"no files", "file_ids", "required", func(u *UpdateInput) { u.FileIDs = nil }},
		{"too many files", "file_ids", "too_many", func(u *UpdateInput) {
			for range maxFiles + 1 {
				u.FileIDs = append(u.FileIDs, uuid.New())
			}
		}},
		{"another owner's file", "file_ids", "not_found", func(u *UpdateInput) { u.FileIDs = append(u.FileIDs, e.file(t, other, false)) }},
		{"deleted file", "file_ids", "not_found", func(u *UpdateInput) { u.FileIDs = append(u.FileIDs, e.file(t, e.owner, true)) }},
		{"infected file", "file_ids", "not_scanned", func(u *UpdateInput) {
			f := e.file(t, e.owner, false)
			if _, err := e.pool.Exec(ctx, `UPDATE files SET scan_status = 'infected' WHERE id = $1`, f); err != nil {
				t.Fatal(err)
			}
			u.FileIDs = append(u.FileIDs, f)
		}},
		{"no expiry", "expires_at", "required", func(u *UpdateInput) { u.ExpiresAt = time.Time{} }},
		{"expiry too soon", "expires_at", "out_of_range", func(u *UpdateInput) { u.ExpiresAt = e.now.Add(time.Minute) }},
		{"expiry too far", "expires_at", "out_of_range", func(u *UpdateInput) { u.ExpiresAt = e.now.AddDate(0, 0, 31) }},
		{"no views", "max_views", "out_of_range", func(u *UpdateInput) { u.MaxViews = &zero }},
		{"too many views", "max_views", "out_of_range", func(u *UpdateInput) { u.MaxViews = &huge }},
	} {
		// a valid change alongside must not be saved either
		u := UpdateInput{FileIDs: slices.Clone(in.FileIDs), ExpiresAt: e.now.Add(48 * time.Hour)}
		c.mod(&u)
		_, err := e.svc.Update(ctx, e.owner.ID, sh.ID, u)
		t.Run(c.name, func(t *testing.T) { wantCode(t, err, c.field, c.code) })
	}
	got, _ := e.svc.Get(ctx, e.owner.ID, sh.ID)
	if !got.ExpiresAt.Equal(in.ExpiresAt) || got.MaxViews != nil || !slices.Equal(e.names(t, sh.ID), in.FileIDs) {
		t.Fatalf("a refused update left traces: %+v", got)
	}
}

// Rules tightened after a share was made bind only what the update changes.
func TestUpdateUnderTighterRules(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	in := e.input(t)
	in.ExpiresAt = e.now.Add(20 * 24 * time.Hour)
	sh, err := e.svc.Create(ctx, e.owner, in)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(ctx, `UPDATE site_rules SET share_max_days = 3, max_share_bytes = 7, forbid_download = true`); err != nil {
		t.Fatal(err)
	}
	extra := e.file(t, e.owner, false) // 5 bytes, like the first: together over the 7 allowed
	u := UpdateInput{FileIDs: append(slices.Clone(in.FileIDs), extra), ExpiresAt: in.ExpiresAt}
	_, err = e.svc.Update(ctx, e.owner.ID, sh.ID, u)
	wantCode(t, err, "file_ids", "too_large")
	u.FileIDs = []uuid.UUID{extra} // fits, but downloads are banned now and it has no preview yet
	_, err = e.svc.Update(ctx, e.owner.ID, sh.ID, u)
	wantCode(t, err, "file_ids", "preview_pending")
	if _, err := e.pool.Exec(ctx, `INSERT INTO file_previews (file_id, kind, status) VALUES ($1, 'pages', 'ready')`, extra); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Update(ctx, e.owner.ID, sh.ID, u); err != nil {
		t.Fatal("unchanged expiry beyond today's limit must not block a file swap:", err)
	}
	u.ExpiresAt = e.now.Add(10 * 24 * time.Hour)
	_, err = e.svc.Update(ctx, e.owner.ID, sh.ID, u)
	wantCode(t, err, "expires_at", "out_of_range")
}

func TestUpdateExpiredAndRevoked(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	in := e.input(t)
	sh, err := e.svc.Create(ctx, e.owner, in)
	if err != nil {
		t.Fatal(err)
	}
	e.now = in.ExpiresAt.Add(time.Hour)
	five := 5
	u := UpdateInput{FileIDs: in.FileIDs, ExpiresAt: in.ExpiresAt, MaxViews: &five}
	if _, err := e.svc.Update(ctx, e.owner.ID, sh.ID, u); !errors.Is(err, ErrExpired) {
		t.Fatal(err)
	}
	u.ExpiresAt = e.now.Add(24 * time.Hour)
	if _, err := e.svc.Update(ctx, e.owner.ID, sh.ID, u); err != nil {
		t.Fatal("extending an expired share:", err)
	}
	if err := e.svc.Revoke(ctx, e.owner.ID, sh.ID); err != nil {
		t.Fatal(err)
	}
	u.ExpiresAt = e.now.Add(48 * time.Hour)
	if _, err := e.svc.Update(ctx, e.owner.ID, sh.ID, u); !errors.Is(err, ErrRevoked) {
		t.Fatal(err)
	}
}

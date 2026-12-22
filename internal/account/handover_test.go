package account

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestHandover(t *testing.T) {
	e := setup(t)
	ann, bob, eve := e.local("ann@x.com", "staff"), e.local("bob@x.com", "staff"), e.local("eve@x.com", "staff")
	ven := e.vendor("ven@x.com")
	own := func(owner uuid.UUID) (file uuid.UUID) {
		file = uuid.New()
		e.exec(`INSERT INTO files (id, owner_id, name, content_type, size, sha256, wrapped_dek, key_id, storage_key) VALUES ($1::uuid,$2,'f','x',10,'','',1,$1::text)`, file, owner)
		e.exec(`INSERT INTO uploads (id, owner_id, name, content_type, size, wrapped_dek, key_id, hash_state) VALUES ($1,$2,'u','x',10,'',1,'')`, uuid.New(), owner)
		e.exec(`INSERT INTO shares (id, owner_id, token_hash, token_sealed, allow_download, watermark, expires_at) VALUES ($1::uuid,$2,$1::text::bytea,'',true,false,now()+interval '1 day')`, uuid.New(), owner)
		e.exec(`INSERT INTO upload_requests (id, owner_id, token_hash, token_sealed, expires_at, max_files, max_total_bytes) VALUES ($1::uuid,$2,$1::text::bytea,'',now()+interval '1 day',1,1)`, uuid.New(), owner)
		return file
	}
	own(ann.ID)
	gone := own(ann.ID)
	e.exec(`UPDATE files SET deleted_at = now() WHERE id = $1`, gone)
	own(eve.ID)
	space := uuid.New()
	e.exec(`INSERT INTO workspaces (id, name, owner_id, allow_download, watermark, expires_at) VALUES ($1,'w',$2,true,false,now()+interval '1 day')`, space, ann.ID)
	e.exec(`INSERT INTO workspace_members (workspace_id, user_id, role) VALUES ($1,$2,'manager'), ($1,$3,'viewer')`, space, ann.ID, bob.ID)
	e.exec(`UPDATE users SET created_by = $2 WHERE id = $1`, ven, ann.ID)

	invited := len(e.mails()) // the vendor's own invitation
	bad := func(from, to uuid.UUID, want string) {
		t.Helper()
		if _, err := e.svc.Handover(ctx, from, to); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("got %v, want %q", err, want)
		}
	}
	bad(ann.ID, bob.ID, ErrState.Error()) // still active
	e.exec(`UPDATE users SET disabled = true WHERE id = $1`, ann.ID)
	bad(ann.ID, ann.ID, "to: invalid")
	bad(ann.ID, uuid.New(), "to: invalid")
	bad(ann.ID, ven, "to: invalid")
	bad(uuid.New(), bob.ID, ErrNotFound.Error())
	e.exec(`UPDATE users SET disabled = true WHERE id = $1`, bob.ID)
	bad(ann.ID, bob.ID, "to: invalid")
	e.exec(`UPDATE users SET disabled = false WHERE id = $1`, bob.ID)
	if len(e.mails()) != invited {
		t.Fatal("mail for a refused handover")
	}

	want := Holdings{Files: 1, Bytes: 10, Shares: 2, Requests: 2, Vendors: 1, Spaces: 1}
	if h, err := e.svc.Holdings(ctx, ann.ID); err != nil || h != want {
		t.Fatalf("%+v %v", h, err)
	}
	if h, err := e.svc.Handover(ctx, ann.ID, bob.ID); err != nil || h != want {
		t.Fatalf("%+v %v", h, err)
	}
	if h, _ := e.svc.Holdings(ctx, ann.ID); !h.empty() {
		t.Fatalf("left behind: %+v", h)
	}
	if h, _ := e.svc.Holdings(ctx, bob.ID); h != want {
		t.Fatalf("%+v", h)
	}
	if h, _ := e.svc.Holdings(ctx, eve.ID); h.Files != 1 || h.Shares != 1 {
		t.Fatalf("a third person's data moved: %+v", h)
	}
	var members string // the new owner manages the space, the old one is out of it
	if err := e.svc.pool.QueryRow(ctx, `SELECT string_agg(user_id::text || role, ',') FROM workspace_members`).Scan(&members); err != nil || members != bob.ID.String()+"manager" {
		t.Fatal(members, err)
	}
	var uploads int
	if err := e.svc.pool.QueryRow(ctx, `SELECT count(*) FROM uploads WHERE owner_id = $1`, bob.ID).Scan(&uploads); err != nil || uploads != 2 {
		t.Fatal(uploads, err)
	}
	if m := e.mails()[invited:]; len(m) != 1 || m[0].To != "bob@x.com" || !strings.Contains(m[0].Body, "Name ann@x.com") {
		t.Fatalf("%+v", m)
	}
	if _, err := e.svc.Handover(ctx, ann.ID, bob.ID); err != nil || len(e.mails()) != invited+1 { // nothing left: no second mail
		t.Fatal(err, len(e.mails()))
	}
	if _, err := e.svc.Holdings(ctx, uuid.New()); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

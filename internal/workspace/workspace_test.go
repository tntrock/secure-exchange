package workspace

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tntrock/secure-exchange/internal/auth"
	"github.com/tntrock/secure-exchange/internal/db/testdb"
	"github.com/tntrock/secure-exchange/internal/mail"
	"github.com/tntrock/secure-exchange/internal/rules"
	"github.com/tntrock/secure-exchange/internal/sxcrypto"
)

var ctx = context.Background()

type env struct {
	*testing.T
	svc                     *Service
	pool                    *pgxpool.Pool
	ann, bob, adm, ven, out *auth.User
}

func setup(t *testing.T) *env {
	t.Helper()
	pool := testdb.New(t)
	key := make([]byte, 32)
	rand.Read(key)
	kr, err := sxcrypto.ParseKeyring("1:"+base64.StdEncoding.EncodeToString(key), 1)
	if err != nil {
		t.Fatal(err)
	}
	rs := rules.New(pool, 1<<40)
	if err := rs.Seed(ctx, 30); err != nil {
		t.Fatal(err)
	}
	e := &env{T: t, pool: pool, svc: New(pool, mail.NewOutbox(pool, kr, &mail.Recorder{}), rs, "https://x")}
	users := auth.NewUsers(pool, kr)
	mk := func(email, name, role string) *auth.User {
		u, err := users.Create(ctx, email, name, role, "password-12345")
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	e.ann, e.bob, e.adm = mk("ann@x.com", "Ann", "staff"), mk("bob@x.com", "", "staff"), mk("adm@x.com", "Adm", "admin")
	e.ven, e.out = mk("ven@acme.com", "Vic", "vendor"), mk("out@other.com", "Oz", "vendor")
	org := uuid.New()
	e.exec(`INSERT INTO vendor_orgs (id, name) VALUES ($1, 'Acme')`, org)
	e.exec(`UPDATE users SET vendor_org_id = $1 WHERE id = $2`, org, e.ven.ID)
	e.exec(`UPDATE site_rules SET workspaces = 'staff'`)
	return e
}

func (e *env) exec(sql string, args ...any) {
	e.Helper()
	if _, err := e.pool.Exec(ctx, sql, args...); err != nil {
		e.Fatal(err)
	}
}

func input() Input { return Input{Name: " Bridge ", ExpiresAt: time.Now().Add(48 * time.Hour)} }

func (e *env) space() uuid.UUID {
	e.Helper()
	id, err := e.svc.Create(ctx, e.ann, input())
	if err != nil {
		e.Fatal(err)
	}
	return id
}

func (e *env) open(u *auth.User, id uuid.UUID) *Access {
	e.Helper()
	a, err := e.svc.Open(ctx, u, id)
	if err != nil {
		e.Fatal(err)
	}
	return a
}

func (e *env) add(id uuid.UUID, u *auth.User, role string) {
	e.Helper()
	if _, err := e.svc.SetMember(ctx, e.open(e.ann, id), strings.ToUpper(u.Email), role); err != nil {
		e.Fatal(err)
	}
}

func (e *env) refused(want string, err error) {
	e.Helper()
	if err == nil || !strings.Contains(err.Error(), want) {
		e.Fatalf("got %v, want %q", err, want)
	}
}

func (e *env) file(space uuid.UUID, by *auth.User, scan string) uuid.UUID {
	e.Helper()
	id := uuid.New()
	e.exec(`INSERT INTO files (id, owner_id, name, content_type, size, sha256, wrapped_dek, key_id, storage_key, workspace_id, uploaded_by, scan_status)
		VALUES ($1::uuid,$2,$3,'x',10,'','',1,$1::text,$4,$5,$6)`, id, e.ann.ID, by.Email, space, by.ID, scan)
	return id
}

func TestCreateAndRules(t *testing.T) {
	e := setup(t)
	id := e.space()
	if a := e.open(e.ann, id); a.Name != "Bridge" || !a.CanManage() || !a.CanWrite() || !a.Download || a.Marked {
		t.Fatalf("%+v", a)
	}
	bad := func(want string, mod func(*Input)) {
		t.Helper()
		in := input()
		mod(&in)
		_, err := e.svc.Create(ctx, e.ann, in)
		e.refused(want, err)
		e.refused(want, e.svc.Update(ctx, e.open(e.ann, id), in))
	}
	bad("name: required", func(i *Input) { i.Name = " \n" })
	bad("name: too_many", func(i *Input) { i.Name = strings.Repeat("字", 121) })
	bad("description: too_many", func(i *Input) { i.Description = strings.Repeat("a", 2001) })
	bad("expires_at: out_of_range", func(i *Input) { i.ExpiresAt = time.Now() })
	bad("expires_at: out_of_range", func(i *Input) { i.ExpiresAt = time.Now().AddDate(0, 0, 366) })
	for who, want := range map[string][3]bool{"off": {false, false, false}, "admins": {false, true, false}, "staff": {true, true, false}} {
		e.exec(`UPDATE site_rules SET workspaces = $1`, who)
		for i, u := range []*auth.User{e.ann, e.adm, e.ven} {
			if _, err := e.svc.Create(ctx, u, input()); (err == nil) != want[i] || err != nil && !errors.Is(err, ErrForbidden) {
				t.Fatal(who, u.Role, err)
			}
		}
	}
	e.exec(`UPDATE site_rules SET workspaces = 'off'`)
	for u, want := range map[*auth.User]bool{e.ann: true, e.bob: false, e.ven: false} {
		if ok, err := e.svc.Relevant(ctx, u); err != nil || ok != want {
			t.Fatal(u.Email, ok, err)
		}
	}
	e.open(e.ann, id) // turning creation off does not close what exists
}

func TestMembers(t *testing.T) {
	e := setup(t)
	id := e.space()
	for _, u := range []*auth.User{e.bob, e.adm, e.ven} { // not even an administrator gets in without being a member
		_, err := e.svc.Open(ctx, u, id)
		e.refused(ErrNotFound.Error(), err)
	}
	e.add(id, e.bob, Member)
	e.add(id, e.ven, Viewer)
	e.add(id, e.ven, Member) // a changed role: no second mail
	var mails int
	if err := e.pool.QueryRow(ctx, `SELECT count(*) FROM mail_outbox`).Scan(&mails); err != nil || mails != 2 {
		t.Fatal(mails, err)
	}
	ann, bob, ven := e.open(e.ann, id), e.open(e.bob, id), e.open(e.ven, id)
	set := func(want string, a *Access, email, role string) {
		t.Helper()
		_, err := e.svc.SetMember(ctx, a, email, role)
		e.refused(want, err)
	}
	set("not allowed", bob, "out@other.com", Viewer)
	set("role: invalid", ann, "bob@x.com", "boss")
	set("email: not_found", ann, "nobody@x.com", Viewer)
	set("role: vendor_manager", ann, "ven@acme.com", Manager)
	set("role: owner", ann, "ann@x.com", Viewer)
	e.exec(`UPDATE site_rules SET domain_block = '{other.com}'`)
	set("email: domain_blocked", ann, "out@other.com", Viewer)
	e.exec(`UPDATE site_rules SET domain_block = '{acme.com}'`)
	_, err := e.svc.Open(ctx, e.ven, id)
	e.refused(ErrBlocked.Error(), err)
	e.exec(`UPDATE site_rules SET domain_block = '{}'`)
	e.exec(`UPDATE users SET disabled = true WHERE id = $1`, e.out.ID)
	set("email: not_found", ann, "out@other.com", Viewer)

	// a vendor learns names and companies, no addresses
	list, err := e.svc.Members(ctx, ven)
	if err != nil || len(list) != 3 {
		t.Fatal(list, err)
	}
	for _, p := range list {
		if strings.Contains(p.Name+p.Email, "@") {
			t.Fatalf("a vendor sees %+v", p)
		}
		if p.Vendor && p.Name != "Acme" {
			t.Fatalf("%+v", p)
		}
	}
	if list, err = e.svc.Members(ctx, ann); err != nil || list[2].Name != "Acme · Vic" || list[2].Email != "ven@acme.com" || !list[2].Active || !list[0].Owner {
		t.Fatalf("%+v %v", list, err)
	}

	e.refused("not allowed", e.svc.RemoveMember(ctx, ven, e.bob.ID))
	e.refused("role: owner", e.svc.RemoveMember(ctx, ann, e.ann.ID))
	e.refused("not found", e.svc.RemoveMember(ctx, ann, e.out.ID))
	if err := e.svc.RemoveMember(ctx, ven, e.ven.ID); err != nil { // leaving
		t.Fatal(err)
	}
	if err := e.svc.RemoveMember(ctx, ann, e.bob.ID); err != nil {
		t.Fatal(err)
	}
	for _, u := range []*auth.User{e.bob, e.ven} {
		if _, err := e.svc.Open(ctx, u, id); !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
		if l, err := e.svc.List(ctx, u); err != nil || len(l) != 0 {
			t.Fatal(l, err)
		}
	}
	e.exec(`INSERT INTO users (id, email, display_name, role, auth_source, approval) SELECT gen_random_uuid(), 'm'||i||'@x.com', '', 'staff', 'local', 'approved' FROM generate_series(1,200) i`)
	e.exec(`INSERT INTO workspace_members SELECT $1, id, 'viewer' FROM users WHERE email LIKE 'm%@x.com' LIMIT 199`, id)
	set("email: too_many", ann, "bob@x.com", Viewer)
}

// Who may download, and what is marked: staff who work on the files get them as they are.
func TestDownloadAndWatermark(t *testing.T) {
	e := setup(t)
	id := e.space()
	e.add(id, e.bob, Member)
	e.add(id, e.ven, Member)
	check := func(u *auth.User, download, marked bool) {
		t.Helper()
		if a := e.open(u, id); a.Download != download || a.Marked != marked {
			t.Fatalf("%s: %v %v", u.Email, a.Download, a.Marked)
		}
	}
	check(e.ven, true, false)
	e.exec(`UPDATE workspaces SET watermark = true`)
	check(e.bob, true, false)
	check(e.ven, true, true)
	e.add(id, e.bob, Viewer)
	check(e.bob, false, true)
	e.exec(`UPDATE workspaces SET watermark = false, allow_download = true`)
	check(e.bob, true, false)
	e.exec(`UPDATE site_rules SET forbid_download = true, force_watermark = true`)
	check(e.bob, true, false) // the site rules are about people outside
	check(e.ven, false, true)
}

func TestEnd(t *testing.T) {
	e := setup(t)
	id := e.space()
	e.add(id, e.bob, Member)
	e.add(id, e.ven, Member)
	bob := e.open(e.bob, id)
	e.refused("not allowed", e.svc.End(ctx, bob))
	e.refused("not allowed", e.svc.Update(ctx, bob, input()))
	if err := e.svc.End(ctx, e.open(e.ann, id)); err != nil {
		t.Fatal(err)
	}
	_, err := e.svc.Open(ctx, e.ven, id) // at once
	e.refused(ErrEnded.Error(), err)
	if l, err := e.svc.List(ctx, e.ven); err != nil || len(l) != 0 {
		t.Fatal(l, err)
	}
	ann := e.open(e.ann, id)
	if l, err := e.svc.List(ctx, e.ann); err != nil || len(l) != 1 || !l[0].Ended || ann.CanWrite() || !ann.Download {
		t.Fatalf("%+v %v", l, err)
	}
	_, err = e.svc.SetMember(ctx, ann, "out@other.com", Viewer)
	e.refused("not allowed", err)
	if err := e.svc.Update(ctx, ann, input()); err != nil { // a new end date brings it back
		t.Fatal(err)
	}
	e.open(e.ven, id)
	e.svc.now = func() time.Time { return time.Now().Add(49*time.Hour + Grace) }
	_, err = e.svc.Open(ctx, e.bob, id)
	e.refused(ErrEnded.Error(), err)
	if a := e.open(e.ann, id); !a.CanManage() || a.CanWrite() { // managers can still extend or delete it
		t.Fatalf("%+v", a)
	}
}

func TestFiles(t *testing.T) {
	e := setup(t)
	id, elsewhere := e.space(), e.space()
	e.add(id, e.bob, Member)
	e.add(id, e.ven, Member)
	ann, bob, ven := e.open(e.ann, id), e.open(e.bob, id), e.open(e.ven, id)
	old, cur := e.file(id, e.bob, "none"), e.file(id, e.ven, "clean")
	e.exec(`UPDATE files SET series_id = $1 WHERE id IN ($1, $2)`, old, cur)
	e.exec(`UPDATE files SET superseded_at = now() WHERE id = $1`, old)
	e.exec(`UPDATE files SET version = 2 WHERE id = $1`, cur)
	pending := e.file(id, e.ven, "pending")
	other := e.file(elsewhere, e.ann, "none")

	list := func(a *Access, want ...uuid.UUID) []File {
		t.Helper()
		l, err := e.svc.Files(ctx, a)
		if err != nil || len(l) != len(want) {
			t.Fatalf("%+v %v", l, err)
		}
		return l
	}
	if l := list(ann, cur); l[0].Uploader != "Acme · Vic" || l[0].Versions != 2 || l[0].Mine || l[0].Version != 2 {
		t.Fatalf("%+v", l)
	}
	list(ven, pending, cur)                                                                                         // a file being scanned shows for its uploader only
	if l, err := e.svc.Versions(ctx, ven, cur); err != nil || len(l) != 2 || !l[0].Current || l[1].Uploader != "" { // Bob has no name, only an address
		t.Fatalf("%+v %v", l, err)
	}
	if l, err := e.svc.Versions(ctx, ann, other); err != nil || len(l) != 0 {
		t.Fatal(l, err)
	}

	for _, c := range []struct {
		a    *Access
		next uuid.UUID
		ok   bool
	}{{ven, pending, true}, {bob, pending, false}, {bob, old, true}, {bob, cur, false}, {ann, other, false}} {
		if ok, err := e.svc.CanReplace(ctx, c.a, c.next); err != nil || ok != c.ok {
			t.Fatal(c.next, ok, err)
		}
	}

	if tags, err := e.svc.SetTags(ctx, bob, cur, []string{" a ", "a", "", "b\nc"}); err != nil || strings.Join(tags, "|") != "a|b c" {
		t.Fatal(tags, err)
	}
	_, err := e.svc.SetTags(ctx, bob, pending, nil)
	e.refused("not found", err)
	_, err = e.svc.SetTags(ctx, bob, cur, []string{strings.Repeat("x", 41)})
	e.refused("tags: too_long", err)
	_, err = e.svc.SetTags(ctx, bob, cur, strings.Split("1,2,3,4,5,6,7,8,9,10,11", ","))
	e.refused("tags: too_many", err)

	del := func(a *Access, f uuid.UUID) (int, error) {
		k, err := e.svc.Delete(ctx, a, f)
		return len(k), err
	}
	_, err = del(ven, cur) // would take Bob's version with it
	e.refused("not allowed", err)
	_, err = del(ann, other)
	e.refused("not found", err)
	if n, err := del(bob, old); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if n, err := del(ven, pending); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if n, err := del(ann, cur); err != nil || n != 1 {
		t.Fatal(n, err)
	}

	e.add(id, e.bob, Viewer)
	bob = e.open(e.bob, id)
	_, err = e.svc.Versions(ctx, bob, cur)
	e.refused("not allowed", err)
	_, err = e.svc.SetTags(ctx, bob, cur, nil)
	e.refused("not allowed", err)
	_, err = del(bob, cur)
	e.refused("not allowed", err)
	if ok, err := e.svc.CanReplace(ctx, bob, old); ok || err != nil {
		t.Fatal(ok, err)
	}
	if !strings.Contains(bob.Granted(), "superseded_at") || strings.Contains(ann.Granted(), "superseded_at") {
		t.Fatal("viewers only get current versions")
	}
	if string(ann.ViewKey([]byte("s"))) == string(e.open(e.ann, elsewhere).ViewKey([]byte("s"))) || AccessFrom(WithAccess(ctx, ann)) != ann || AccessFrom(ctx) != nil {
		t.Fatal("access")
	}
}
